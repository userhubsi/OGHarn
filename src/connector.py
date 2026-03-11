import re
import logging
from definitions import Function
import json
from dataclasses import dataclass, field
from ghydra.client.http_client import GhidraHTTPClient
from ghydra.client.exceptions import GhidraAPIError, GhidraConnectionError
from enum import Enum, auto


log = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = "8192"
DEFAULT_TIMEOUT = 30

class TypeProbeError(Exception):
    """Raised when the Ghidra server fails to probe a type's size"""
    pass

class BaseType(Enum):
    PRIMITIVE = auto()
    POINTER = auto()
    STRUCT = auto()
    ARRAY = auto()

@dataclass
class GenericType:
    name: str  # Full name: "char *", "int" ...
    base_type: BaseType
    pointee: BaseType = None
    
    # Memory Layout
    size: int = 0  # Size in Bytes

    # Logic Flags
    is_const: bool = False

    # Struct Traversal
    fields: list[tuple[str, 'GenericType']] = field(default_factory=list)

    # Array Info
    array_count: int = None

    # Function Info
    returnty: 'GenericType' = None
    args: list['GenericType'] = field(default_factory=list)
            

class Connector():
    def __init__(self, program_path: str, host=DEFAULT_HOST, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT):
        self.client: GhidraHTTPClient = GhidraHTTPClient(host, port, timeout)
        self.type_orchestrator = LocalTypeOrchestrator()

        self.use_type_orchestrator = True

        self.types: dict[str, GenericType] = dict()
        self.functions: dict[str, GenericType] = dict()
        self.macros: dict[str, int] = dict()
        self.enums: dict[str, dict[str, int]] = dict()
        self.fps: dict[str, GenericType] = dict()

        # Dummy members
        self.aliases = dict()

        # Open Program
        self.open_and_analyze(program_path)

        # initialize defaults
        try:
            self.addr_width = 8
            #self.addr_width = self._probe_type_size("void *")
        except TypeProbeError:
            log.critical("Failed to determine address width.")
            return
        self._populate_struct_types()
        self.textlow, self.texthigh = self._get_text_segment_bounds()

    def open_and_analyze(self, program_path: str):
        try:
            self._request("POST", "project/open", data=json.dumps({"path": program_path}))
            
            # NOTE: This currently fails in GHYDRA. Hopefully some time in the future this will work.
            # Server still responds with success.
            self._request("POST", "analysis/run", data=json.dumps({"background": "False"}))
        except Exception as e:
            log.critical(f"Failed to open '{program_path}' in loded ghidra project: {e}")
            exit()

    def _request(self, method: str, endpoint: str, **kwargs):
        """Unified request handler"""
        log.debug(f"{method} request to {endpoint}")

        # Dispatch to the correct client method
        client_func = getattr(self.client, method.lower())
        response = client_func(endpoint=endpoint, **kwargs)

        if not response.get("success", False):
            raise GhidraAPIError(f"Request to '{endpoint}' reported failure.")

        return response.get("result")


    def _probe_type_size(self, ty: str):
        struct_name = "TypeProbe_Temp"
        struct_created = False
        
        try: 
            # 1. Create tmp struct
            self._request("POST", "structs/create", data=json.dumps({"name": struct_name}))
            struct_created = True

            # 2. Add types to tmp struct
            self._request("POST", "structs/addfield", data=json.dumps({
                "struct": struct_name, "fieldName": ty, "fieldType": ty
            }))

            # 3. Read struct 
            response = self._request("GET", "structs", params={"name": struct_name})
            struct_field = response.get("fields")[0]
            return struct_field.get("length", 0)

        except (GhidraConnectionError, GhidraAPIError) as e:
            log.debug(f"Failed to probe type `{ty}`: {e}")
            raise TypeProbeError(f"Could not determine size for '{ty}'") from e

        finally:
            # 4. Delete struct if created successfully
            if struct_created:
                try:
                    self._request("POST", "structs/delete", data=json.dumps({"name": struct_name}))
                except:
                    log.error(f"Failed to delete temp struct.")


    def _populate_struct_types(self):
        response = self._request("GET", "structs")
        if response is None:
            log.critical("Failed to populate structs.")
            return

        # Register all structs
        for struct_info in response:
            struct = GenericType(
                name=struct_info["name"],
                base_type=BaseType.STRUCT,
                size=struct_info["size"],
                )
            self.types[struct.name] = struct

        # Update all struct fields
        for struct_info in response:
            struct_name = struct_info["name"]
            detail_response = self._request("GET", struct_info["_links"]["self"]["href"])
            if detail_response is None:
                log.error(f"Failed to populate fields for struct `{struct_info["name"]}`.")
                continue
            for field_info in detail_response["fields"]:
                ty = field_info["type"]
                field = (ty, self.str_to_type(ty))
                self.types[struct_name].fields.append(field)


    def str_to_type(self, decl_str: str) -> 'GenericType':
        # Unknown Type: Create new one
        if decl_str not in self.types:
            log.debug(f"Fetching type: {decl_str}")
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

                self.types[decl_str] = GenericType(
                    name = indirection,
                    base_type = BaseType.ARRAY if array_match else BaseType.POINTER,
                    pointee = self.str_to_type(remaining_type),
                    size = self.addr_width,
                    array_count= length,
                )
                return self.types[decl_str]

            # PRIMITIVE

            # try:
            #     size = self._probe_type_size(decl_str)
            # except TypeProbeError:
            #     log.warning(f"Failed to determine size for type `{decl_str}`!\n  -> defaulting to {self.addr_width}.")
            #     size = self.addr_width
            size = self.addr_width # We do not actually need this

            self.types[decl_str] = GenericType(
                name=decl_str,
                base_type=BaseType.PRIMITIVE,
                size=size
            )

        return self.types[decl_str]

    def _get_text_segment_bounds(self) -> tuple[int, int]:
        """Fetches the start and end addresses of the .text segment."""
        try:
            segments = self._request("GET", "segments")
            for seg in segments:
                if seg["name"] == ".text":
                    return int(seg["start"], 16), int(seg["end"], 16)
        except Exception as e:
            log.warning(f"Failed to fetch segments: {e}")
        
        return 0, 0 # Fallback
    
    def get_functions(self):
        """
        Populate the functions field with engine.functions.

        Creates one function per export symbol. Only export symbols are
        considered, since they define the public API of the library.
        """
        # Get export symbols
        try:
            response = self._request("GET", "symbols/exports")
            exports: set[str] = {symbol["name"] for symbol in response}

            # Get functions
            response = self._request("GET", "functions")
            
            # Filter export functions and fetch more info
            function: dict
            i = 0
            for function in response:
                # no export function
                if not function["name"] in exports:
                    continue

                # skip compiler, linker, and standard library internal functions
                if function["name"].startswith("_"):
                    continue
                
                # export function
                try:
                    # refine with Type Orchestrator
                    function_addr = int(function["address"], 16)
                    if self.use_type_orchestrator and function_addr >= self.textlow and function_addr < self.texthigh:
                        log.info(f"Querying the Type Orchestrator for function '{function["name"]}'")
                        print(f"Querying the Type Orchestrator for function '{function["name"]}': {i}/{len(response)}")
                        old_signature, old_decompile = self.get_function_context(function["address"])
                        self.type_orchestrator.analyze_function(function["name"], old_signature, old_decompile)
                    i += 1

                    function_details = self._request("GET", function["_links"]["self"]["href"])
                    name = function_details["name"]
                    returnty = self.str_to_type(function_details["returnType"])
                    args: list['GenericType'] = [self.str_to_type(p["dataType"]) for p in function_details["parameters"]]

                except (GhidraAPIError, GhidraConnectionError) as e:
                    log.error(f"Network error fetching details for function '{function["name"]}'")
                    continue

                except TypeProbeError:
                    log.error(f"Type resolution failed for function '{name}'")
                    continue

                self.functions[name] = Function(
                        name=name,
                        mult_args=args,
                        mult_ret=returnty
                    )
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to fetch functions for program.")
            return


    def extractArtifacts(self):
        self.get_functions()

        function_list: list[Function] = [f for f in self.functions.values()]

        return function_list, self.macros, self.enums, self.fps, self.aliases
    
    def get_function_context(self, address: str) -> tuple[str, str]:
        """
        Fetches the function signature and decompiled C code for a given function address.
        Used to build the prompt for the local LLM.
        """
        try:
            # 1. Get the function metadata to extract the signature
            func_details = self._request("GET", f"functions/{address}")
            signature = func_details.get("signature", "")

            # 2. Get the decompiled C code
            decomp_res = self._request("GET", f"functions/{address}/decompile")
            ccode = decomp_res.get("decompiled", "")

            return signature, ccode
            
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to extract context for function at {address}: {e}")
            return "", ""
    
    def apply_struct_from_llm(self, llm_json: dict) -> bool:
        """
        Takes validated JSON from the LLM, builds the struct in Ghidra via the API,
        and registers the new type in the connector's internal memory.
        """
        struct_name = llm_json.get("struct_name")
        if not struct_name:
            log.error("LLM JSON missing 'struct_name' field.")
            return False
            
        try:
            # 1. Create the base struct in Ghidra
            create_payload = {
                "name": struct_name,
                "category": "/auto_recovered",
                "description": "Recovered by LLM analysis"
            }
            self._request("POST", "structs/create", data=json.dumps(create_payload))
            
            # 2. Populate the fields
            for field_data in llm_json.get("fields", []):
                field_payload = {
                    "struct": struct_name,
                    "fieldName": field_data.get("name"),
                    "fieldType": field_data.get("type"),
                    "offset": field_data.get("offset"),
                    "comment": "LLM inferred"
                }
                # We ignore individual field failures so partial structs can still be built
                try:
                    self._request("POST", "structs/addfield", data=json.dumps(field_payload))
                except GhidraAPIError as e:
                    log.warning(f"Failed to add field '{field_data.get('name')}' to '{struct_name}': {e}")
            
            log.info(f"Successfully built struct '{struct_name}' in Ghidra.")

            # 3. Add to internal Connector state immediately
            struct_details = self._request("GET", "structs", params={"name": struct_name})
            if struct_details:
                new_struct = GenericType(
                    name=struct_details["name"],
                    base_type=BaseType.STRUCT,
                    size=struct_details.get("size", 0)
                )
                
                for field_info in struct_details.get("fields", []):
                    ty = field_info["type"]
                    new_struct.fields.append((ty, self.str_to_type(ty)))

                self.types[struct_name] = new_struct

            return True

        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to apply struct '{struct_name}' from LLM: {e}")
            return False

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


from openai import OpenAI

class LocalTypeOrchestrator:
    def __init__(self, model_id="codestral:22b"):
        self.model_id = model_id

        # Stores recovered structs. 
        # Format: {"struct_name": [{"offset": 0, "name": "field0", "type": "dword"}, ...]}
        self.structs: dict[str, list[dict]] = {}
        
        # Stores the updated function signatures.
        # Format: {"function_name": "cJSON_Item * cJSON_CreateObject(void)"}
        self.functions: dict[str, str] = {}


        self.client = OpenAI(
            base_url="http://host.orbstack:11434/v1", 
            api_key="ollama",
            default_headers={
                "Host": "localhost",
                "Origin": "http://localhost:11434"
            }
        )

    def analyze_function(self, function_name: str, signature: str, ccode: str) -> dict:
        """
        Analyzes a single function using a local LLM to infer struct definitions
        and update the function's signature.
        """
        # 1. Build the candidate structs block from current state
        candidate_structs_block = self._format_known_structs()

        # 2. Construct the prompt exactly as requested
        prompt = f"""You are an expert reverse engineer analyzing a C library.

### CURRENT KNOWN STRUCTS
{candidate_structs_block if candidate_structs_block else "None identified yet."}

### TARGET FUNCTION INTERFACE
Signature: {signature}

### DECOMPILED CODE
{ccode}

### INSTRUCTIONS
1. Analyze the decompiled code to identify if any pointer arithmetic implies the use of a struct.
2. Determine the action: CREATE (new struct), EXTEND (add fields to a known struct), MATCH (uses known struct, no new fields), or NONE.
3. Classify the variable's role in the function: is it the return value, a specific argument, or a local variable?
4. Output STRICTLY in the JSON schema below.
5. CRITICAL JSON RULE: The offset field in the JSON must be a base-10 integer. Do NOT use hexadecimal (e.g., use 32, not 0x20).
6. **STRICT TYPE NAMING:** In the "type" field of the JSON, you MUST use valid C types. 
   - Use 'char*', 'void*', or 'struct Name*' for pointers.
   - Use 'int', 'uint32_t', 'double', 'long', etc.
   - DO NOT use descriptive words like "pointer", "array", or "string".

### EXPECTED JSON SCHEMA
{{
  "action": "CREATE" | "EXTEND" | "MATCH" | "NONE",
  "struct_name": "NameOfStruct",
  "variable_name": "pvVar1",
  "variable_role": "return_value" | "argument_1" | "argument_2" | "local_variable",
  "new_fields": [
    {{"offset": 8, "name": "next_node", "type": "pointer"}}
  ]
}}

If a function uses offsets that overlap with a known struct but the logic (e.g., hooks vs. data nodes) is entirely different, you MUST choose CREATE and give it a unique name.

### YOUR JSON RESPONSE:
"""

        # 3. Call your local model (You will link this to your actual LLM calling logic)
        raw_response = self._query_local_llm(prompt)
        
        # 4. Parse the JSON safely
        result = self._parse_json_safely(raw_response)
        if not result:
            log.error(f"Failed to extract valid JSON for {function_name}")
            return {}

        # 5. Process the action (Update the 'structs' dict)
        action = result.get("action", "NONE")
        struct_name = result.get("struct_name")
        new_fields = result.get("new_fields", [])

        if action == "CREATE" and struct_name:
            self.structs[struct_name] = new_fields
            log.info(f"Created new struct: {struct_name}")
            
        elif action == "EXTEND" and struct_name:
            if struct_name in self.structs:
                # Merge fields, avoiding duplicate offsets
                existing_offsets = {f["offset"] for f in self.structs[struct_name]}
                for field in new_fields:
                    if field["offset"] not in existing_offsets:
                        self.structs[struct_name].append(field)
                
                # Sort fields by offset to keep it clean
                self.structs[struct_name].sort(key=lambda x: x["offset"])
                log.info(f"Extended struct: {struct_name}")
            else:
                log.warning(f"LLM tried to EXTEND {struct_name}, but it doesn't exist. Creating instead.")
                self.structs[struct_name] = new_fields

        # 6. Process the Signature (Update the 'functions' dict)
        role = result.get("variable_role")
        if role and struct_name and role != "local_variable" and action != "NONE":
            updated_signature = self._update_signature_string(signature, role, struct_name)
            self.functions[function_name] = updated_signature
            log.info(f"Updated signature for {function_name}: {updated_signature}")
        else:
            # If no changes to the boundary, just store the original
            if function_name not in self.functions:
                self.functions[function_name] = signature

        return result
    
    # --- Helper Methods ---

    def _format_known_structs(self) -> str:
        """Formats the currently known structs into a readable C-like string for the prompt."""
        if not self.structs:
            return ""
        
        blocks = []
        for name, fields in self.structs.items():
            block = f"struct {name} {{\n"
            for f in fields:
                block += f"    {f['type']} {f['name']}; // offset {f['offset']}\n"
            block += "};"
            blocks.append(block)
        return "\n\n".join(blocks)

    def _parse_json_safely(self, text: str) -> dict:
        """Strips markdown formatting that local models often add around JSON."""
        try:
            # Find the first { and the last }
            start = text.find('{')
            end = text.rfind('}')
            if start != -1 and end != -1:
                json_str = text[start:end+1]
                return json.loads(json_str)
            return {}
        except json.JSONDecodeError as e:
            log.error(f"JSON Parsing error: {e}")
            return {}

    def _update_signature_string(self, signature: str, role: str, struct_name: str) -> str:
        """Replaces the correct part of the C signature based on the LLM's role classification."""
        new_type = f"{struct_name} *"
        
        if role == "return_value":
            # Match everything before the function name and replace it
            # e.g., "void * cJSON_CreateObject(void)" -> "cJSON_Item * cJSON_CreateObject(void)"
            return re.sub(r'^[\w\s\*]+(?=\s+\w+\()', f"{new_type} ", signature, count=1)
            
        elif role.startswith("argument_"):
            try:
                # Extract the 1-based index (e.g., "argument_1" -> 1)
                arg_index = int(role.split("_")[1])
                
                # Split signature into return/name and arguments
                match = re.match(r'([^\(]+\()([^\)]+)(\).*)', signature)
                if match:
                    prefix, args_str, suffix = match.groups()
                    args = [arg.strip() for arg in args_str.split(',')]
                    
                    if arg_index <= len(args):
                        # Replace the type of the target argument, keeping the variable name if it exists
                        old_arg = args[arg_index - 1]
                        arg_parts = old_arg.split()
                        
                        if len(arg_parts) > 1 and not old_arg.endswith('*'):
                            var_name = arg_parts[-1] # The last word is usually the param name
                            args[arg_index - 1] = f"{new_type}{var_name}"
                        else:
                            args[arg_index - 1] = new_type # Just replace the whole thing if no clear name
                            
                        return f"{prefix}{', '.join(args)}{suffix}"
            except Exception as e:
                log.error(f"Regex error updating signature: {e}")
                
        return signature # Fallback: return unchanged if parsing fails

    def _query_local_llm(self, prompt: str) -> str:
        """
        Uses the OpenAI client connected to Ollama to get the JSON response.
        """
        try:
            # We enforce a low temperature for strict JSON adherence
            response = self.client.chat.completions.create(
                model=self.model_id,
                messages=[
                    {"role": "system", "content": "You are a precise, JSON-only reverse engineering assistant. You do not output markdown, pleasantries, or explanations. You only output valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0,
            )
            print(self.structs)
            return response.choices[0].message.content
        except Exception as e:
            log.error(f"LLM query failed during struct analysis: {e}")
            print(self.structs)
            return "{}"