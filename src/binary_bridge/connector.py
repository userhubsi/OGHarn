import re
import logging
import json
from collections import defaultdict, ChainMap
from itertools import chain

from .definitions import Function, BaseType, GenericType, fuzz_buffer_arg
from .type_orchestrator import LocalTypeOrchestrator
from ghydra.client.http_client import GhidraHTTPClient
from ghydra.client.exceptions import GhidraAPIError, GhidraConnectionError

from binary_bridge import definitions

log = logging.getLogger(__name__)

class GhidraBridge:
    def __init__(self, client: GhidraHTTPClient, orchestrator: LocalTypeOrchestrator):
        self.client = client
        self.orchestrator = orchestrator

        # State Storage
        self.types: dict[str, GenericType] = {definitions.opaque_struct_ctx.name: definitions.opaque_struct_ctx}
        self.api_functions: dict[str, GenericType] = dict()
        self.internal_functions: dict[str, GenericType] = dict()
        self.macros: dict[str, int] = dict()
        self.enums: dict[str, dict[str, int]] = dict()
        self.fps: dict[str, GenericType] = dict()
        self.aliases = dict()
        self.text_bounds = (0, 0)
        self.call_graph = defaultdict(list)

    def _request(self, method: str, endpoint: str, **kwargs):
        log.debug(f"{method} request to {endpoint}")
        # Dispatch to the correct client method
        client_func = getattr(self.client, method.lower())
        response = client_func(endpoint=endpoint, **kwargs)
        if not response.get("success", False):
            raise GhidraAPIError(f"Request to '{endpoint}' reported failure.")
        return response.get("result")
    
    def _set_text_segment_bounds(self) -> tuple[int, int]:
        segments = self._request("GET", "segments") or []
        for segment in segments:
            if segment["name"] == ".text":
                self.text_bounds = int(segment["start"], 16), int(segment["end"], 16)
    
    def _sync_struct_definitions(self):
        response = self._request("GET", "structs") or []

        # First pass to handle references
        for struct in response:
            self.types[struct["name"]] = GenericType(name=struct["name"], base_type=BaseType.STRUCT,)

        # Second pass to resolve fields
        for struct in response:
            info = self._request("GET", struct["_links"]["self"]["href"])
            for field in info.get("fields", []):
                self.types[struct["name"]].fields.append((field["type"], self.resolve_type(field["type"])))
    
    def _sync_functions(self):
        """
        Populate the functions field with engine.functions.

        Creates one function per export symbol. Only export symbols are
        considered, since they define the public API of the library.
        """
        # Get export symbols
        try:
            response = self._request("GET", "symbols/exports")
            exports: set[str] = {symbol["name"] for symbol in response}

            # get functions
            response = self._request("GET", "functions")
            
            # filter export functions and fetch more info
            function: dict
            for function in response:
                if function["name"].startswith("_"): # compiler, linker and stdlib internals
                    continue
                if not(self.text_bounds[0] <= int(function["address"], 16) < self.text_bounds[1]): # stubs
                    continue
                

                # Get function info
                info = self._request("GET", function["_links"]["self"]["href"])

                # Add to function member
                new_function = Function(
                        addr=info["address"],
                        name=info["name"],
                        mult_args=[self.resolve_type(p["dataType"]) for p in info["parameters"]],
                        mult_ret=self.resolve_type(info["returnType"])
                    )
                # possible allocator
                if function["name"] in exports: # internal functions
                    self.api_functions[info["name"]] = new_function
                else:
                    self.internal_functions[info["name"]] = new_function

        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to fetch functions for program. {e}")
            return
        
    def _build_call_graph(self):
        log.info("Building reference graph")
        for name, function in chain(self.api_functions.items(), self.internal_functions.items()):
            references = self._request("GET", "xrefs", params={"from_addr": function.addr, "type": "UNCONDITIONAL_CALL"}).get("references", [])
            for ref in references:
                ref_name = ref["to_function"]["name"]
                if ref_name != name and (ref_name in self.api_functions.keys() or ref_name in self.internal_functions.keys()):
                    self.call_graph[name].append(ref_name)

    def load_program(self, program_path: str):
        """Opens the binary in ghidra and collects internal state"""
        log.info(f"Opening program: {program_path}")
        self._request("POST", "project/open", data=json.dumps({"path": program_path}))

        # Trigger internal analysis
        #self._request("POST", "analysis/run", data=json.dumps({"background": False}))
        
        # Populate initial metadata
        self._set_text_segment_bounds()
        self._sync_struct_definitions()
        self._sync_functions()
        self._build_call_graph()

    def resolve_type(self, decl_str: str) -> 'GenericType':
        if decl_str in self.types:
            return self.types[decl_str]
        
        # POINTER | ARRAY
        pointer_type_pattern = r"^\s*(?P<type>\w+)\s*(?P<suffix>(\[\d+\]|\*)+)$"
        pointer_type_match = re.match(pointer_type_pattern, decl_str)
        if pointer_type_match:
            type_name: str = pointer_type_match.group("type")
            suffix: str = pointer_type_match.group("suffix")

            indirection_pattern: str = r"\s*(\*|\[[^\]]*\])\s*"
            indirection_list = re.split(indirection_pattern, suffix)
            # clean the list from empty strings caused by the split
            indirection_list = [i for i in indirection_list if i]

            # Extract indirection
            indirection: str = indirection_list[-1]
            remaining_indirection_list: list[str] = indirection_list[:-1]
            remaining_type: str = type_name + "".join(remaining_indirection_list)

            # Get indirection type
            indirection_type_pattern: str = r"^\[u(?P<length>\d+)\]$"
            array_match = re.match(indirection_type_pattern, indirection)
            length = int(array_match.group("length")) if array_match else None

            new_type = GenericType(
                name = indirection,
                base_type = BaseType.ARRAY if array_match else BaseType.POINTER,
                pointee = self.resolve_type(remaining_type),
                array_count= length
            )
        else:
            # PRIMITIVE
            new_type = GenericType( name=decl_str, base_type=BaseType.PRIMITIVE)

        self.types[decl_str] = new_type
        return new_type
    
    def enrich_functions_with_results(self):
        results = {'register_tm_clones': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'frame_dummy': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_GetErrorPtr': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_IsString': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_GetStringValue': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_IsNumber': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_GetNumberValue': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_Version': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_InitHooks': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_Delete': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_SetNumberHelper': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [2], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_free': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_strdup': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [2], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_SetValuestring': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'buffer_skip_whitespace': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'parse_value': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'skip_utf8_bom': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_New_Item': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_ParseWithLengthOpts': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'cJSON_ParseWithOpts': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'cJSON_Parse': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_ParseWithLength': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'print_value': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'print': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [3], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_Print': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_PrintUnformatted': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_PrintBuffered': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_PrintPreallocated': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}, {'index': 3, 'type': 'size'}]},
            'cJSON_GetArraySize': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'get_array_item': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'cJSON_GetArrayItem': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': []},
            'get_object_item': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}, {'index': 3, 'type': 'size'}]},
            'cJSON_GetObjectItem': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_GetObjectItemCaseSensitive': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_HasObjectItem': {'function_role': 'PROCESSING', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'add_item_to_array': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_AddItemToArray': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'add_item_to_object': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [3], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_AddItemToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [3], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_AddItemToObjectCS': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [3], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'create_reference': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'cJSON_AddItemReferenceToArray': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'cJSON_AddItemReferenceToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [3], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}, {'index': 2, 'type': 'size'}]},
            'cJSON_CreateNull': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_AddNullToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_CreateTrue': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_AddTrueToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_CreateFalse': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': []},
            'cJSON_AddFalseToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}]},
            'cJSON_CreateBool': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'flag'}]},
            'cJSON_AddBoolToObject': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}, {'index': 3, 'type': 'flag'}]},
            'cJSON_CreateNumber': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_AddNumberToObject': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 3, 'type': 'buffer'}]},
            'cJSON_CreateString': {'function_role': 'SETUP', 'produces_state': True, 'consumes_state_args': [], 'fuzzable_params': [{'index': 1, 'type': 'buffer'}]},
            'cJSON_AddStringToObject': {'function_role': 'SETUP', 'produces_state': False, 'consumes_state_args': [1], 'fuzzable_params': [{'index': 2, 'type': 'buffer'}, {'index': 3, 'type': 'buffer'}]},
            'call_weak_fn': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []},
            'deregister_tm_clones': {'function_role': 'AUXILIARY', 'produces_state': False, 'consumes_state_args': [], 'fuzzable_params': []}
        }
        all_functions = ChainMap(self.api_functions, self.internal_functions)
        for name, function in all_functions.items():
            analysis_result = results[name]
            # apply function category
            match analysis_result["function_role"]:
                case "SETUP":
                    function.category = definitions.Function.Category.SETUP
                case "PROCESSING":
                    function.category = definitions.Function.Category.PROCESSING
                case "AUXILIARY":
                    function.category = definitions.Function.Category.AUXILIARY
                case _:
                    function.category = definitions.Function.Category.PROCESSING

            # apply state producing result
            if analysis_result["produces_state"]:
                function.mult_ret = definitions.opaque_struct_ctx_ptr

            # apply state args
            for arg in analysis_result["consumes_state_args"]:
                function.mult_args[arg - 1] = definitions.opaque_struct_ctx_ptr # TODO: maybe adjust arg - 1, LLM returns 1 for first arg instead of 0.

            # apply fuzzable params
            flags = [p for p in analysis_result["fuzzable_params"] if p["type"] == "flag"]
            buffers = [p for p in analysis_result["fuzzable_params"] if p["type"] == "buffer"]
            flag_counter = 0
            buffer_counter = 0

            fuzz_args: dict = {}
            for param in analysis_result["fuzzable_params"]:
                argindex = param["index"] - 1 # TODO: maybe adjust arg - 1, LLM returns 1 for first arg instead of 0.
                arg_obj = function.mult_args[argindex]
                
                # Determine if void cast is required
                void_cast = (arg_obj.base_type == "void")
                match param["type"]:
                    case "flag":
                        value = f"(int)fuzzData[{flag_counter}]" # use one byte per flag, NOTE: this blindfolds the fuzzer, but more complex logic is left to future work.
                        flag_counter += 1
                    case "buffer":
                        base_ptr = f"(fuzzData + {len(flags)})"
                        # if multiple buffers exist, split data evenly.
                        if len(buffers) > 1:
                            split_size = f"((size - {len(flags)}) / {len(buffers)})"
                            base_ptr = f"({base_ptr} + ({split_size} * {buffer_counter}))"
                            buffer_counter += 1
                        value = f"(void *){base_ptr}" if void_cast else base_ptr
                    case "size":
                        if len(buffers) > 1:
                            value = f"((size - {len(flags)}) / {len(buffers)})"
                        else:
                            value = f"(size - {len(flags)})"
                    case _:
                        log.warning(f"Failed to apply fuzz_parameter {param} to {function.name}. Defaulting to 'fuzzData'.\nThis will likely cause errors in harnesses with this function.")
                        value = "fuzzData"
                fuzz_arg = fuzz_buffer_arg(
                    type=arg_obj,
                    value=value,
                    argnum=argindex,
                    void_cast=void_cast
                )
                fuzz_args[argindex] = fuzz_arg
            
            function.fuzz_args = fuzz_args

    def enrich_functions(self):
        log.info("Enriching function definitions with LLM.")
        visited = set()
        post_order_list = []

        for start_name in chain(self.api_functions, self.internal_functions):
            if start_name in visited:
                continue
            stack = [(start_name, False)]
            while stack:
                current_name, is_expanded = stack.pop()
                if is_expanded:
                    post_order_list.append(current_name)
                else:
                    if current_name in visited:
                        continue
                    visited.add(current_name)
                    stack.append((current_name, True))
                    for callee_name in self.call_graph[current_name]:
                        if callee_name not in visited:
                            stack.append((callee_name, False))

        all_functions = ChainMap(self.api_functions, self.internal_functions)
        i = 1
        for name in post_order_list:
            function: definitions.Function = all_functions[name]
            log.debug(f"Querying the orchestrator for function '{name}'")
            signature, ccode = self.get_function_context(function.addr)
            log.debug(f"{i} / {len(all_functions)}: {name} (decompile length: {len(ccode)})")
            i += 1

            for attempt in range(3):
                analysis_result = self.orchestrator.analyze_function(name, signature, ccode, self.call_graph[name])
                if analysis_result:
                    break
            else:
                log.warning(f"Skipping function '{name}' — LLM failed after 3 attempts.")
                function.category = definitions.Function.Category.AUXILIARY
                continue

            # apply function category
            match analysis_result["function_role"]:
                case "SETUP":
                    function.category = definitions.Function.Category.SETUP
                case "PROCESSING":
                    function.category = definitions.Function.Category.PROCESSING
                case "AUXILIARY":
                    function.category = definitions.Function.Category.AUXILIARY
                case _:
                    function.category = definitions.Function.Category.PROCESSING

            # apply state producing result
            if analysis_result["produces_state"]:
                function.mult_ret = definitions.opaque_struct_ctx_ptr

            # apply state args
            for arg in analysis_result["consumes_state_args"]:
                function.mult_args[arg - 1] = definitions.opaque_struct_ctx_ptr # TODO: maybe adjust arg - 1, LLM returns 1 for first arg instead of 0.

            # apply fuzzable params
            flags = [p for p in analysis_result["fuzzable_params"] if p["type"] == "flag"]
            buffers = [p for p in analysis_result["fuzzable_params"] if p["type"] == "buffer"]
            flag_counter = 0
            buffer_counter = 0

            fuzz_args: dict = {}
            for param in analysis_result["fuzzable_params"]:
                argindex = param["index"] - 1 # TODO: maybe adjust arg - 1, LLM returns 1 for first arg instead of 0.
                arg_obj = function.mult_args[argindex]
                
                # Determine if void cast is required
                void_cast = (arg_obj.base_type == "void")
                match param["type"]:
                    case "flag":
                        value = f"(int)fuzzData[{flag_counter}]" # use one byte per flag, NOTE: this blindfolds the fuzzer, but more complex logic is left to future work.
                        flag_counter += 1
                    case "buffer":
                        base_ptr = f"(fuzzData + {len(flags)})"
                        # if multiple buffers exist, split data evenly.
                        if len(buffers) > 1:
                            split_size = f"((size - {len(flags)}) / {len(buffers)})"
                            base_ptr = f"({base_ptr} + ({split_size} * {buffer_counter}))"
                            buffer_counter += 1
                        value = f"(void *){base_ptr}" if void_cast else base_ptr
                    case "size":
                        if len(buffers) > 1:
                            value = f"((size - {len(flags)}) / {len(buffers)})"
                        else:
                            value = f"(size - {len(flags)})"
                    case _:
                        log.warning(f"Failed to apply fuzz_parameter {param} to {function.name}. Defaulting to 'fuzzData'.\nThis will likely cause errors in harnesses with this function.")
                        value = "fuzzData"
                fuzz_arg = fuzz_buffer_arg(
                    type=arg_obj,
                    value=value,
                    argnum=argindex,
                    void_cast=void_cast
                )
                fuzz_args[argindex] = fuzz_arg
            
            function.fuzz_args = fuzz_args

        for name, f in self.orchestrator.functions.items():
            print(name)
            print(f)
            print()

    def extractArtifacts(self):
        self.enrich_functions_with_results()
        function_list: list[Function] = [f for f in self.api_functions.values()]
        return function_list, self.macros, self.enums, self.fps, self.aliases
    
    def get_function_context(self, address: str) -> tuple[str, str]:
        """
        Fetches the function signature and decompiled C code for a given function address.
        Used to build the prompt for the local LLM.
        """
        try:
            # 1. Get the function metadata to extract the signature
            info = self._request("GET", f"functions/{address}")
            signature = info.get("signature", "")

            # 2. Get the decompiled C code
            decomp_res = self._request("GET", f"functions/{address}/decompile")
            ccode = decomp_res.get("decompiled", "")

            return signature, ccode
            
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to extract context for function at {address}: {e}")
            return "", ""
    
    def retype_variable(self, function_address: str, variable_name: str, new_type: str) -> bool:
        """
        Applies a recovered struct type (or any type) to a specific variable within a function.
        """
        try:
            patch_payload = {"type": new_type}
            endpoint = f"functions/{function_address}/variables/{variable_name}"
            
            self._request("PATCH", endpoint, data=json.dumps(patch_payload))
            log.info(f"Successfully retyped '{variable_name}' to '{new_type}' at {function_address}.")
            return True
            
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to retype '{variable_name}' in function {function_address}: {e}")
            return False

    def run_llm_analysis(self):
        """Iterates through exported functions and enriches them via LLM."""
        for function in self.api_functions.values():
            # Get context and prompt LLM
            sig, code = self.get_function_context(function.addr)
            analysis_result = self.orchestrator.analyze_function(function.name, sig, code)