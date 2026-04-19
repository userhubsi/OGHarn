from operator import call
import re
import logging
import json
from collections import defaultdict, ChainMap
from itertools import chain
from copy import deepcopy

from .definitions import (
    Function,
    BaseType,
    GenericType,
    fuzz_buffer_arg,
    FunctionContext,
    opaque_struct_ctx,
    opaque_struct_ctx_ptr,
)
from ghydra.client.http_client import GhidraHTTPClient
from ghydra.client.exceptions import GhidraAPIError, GhidraConnectionError

log = logging.getLogger(__name__)
logging.getLogger("urllib3").setLevel(logging.WARNING)

class GhidraBridge:
    def __init__(self, client: GhidraHTTPClient):
        self.client = client

        # State Storage
        self.types: dict[str, GenericType] = {opaque_struct_ctx.name: opaque_struct_ctx}
        self.api_functions: dict[str, Function] = dict()
        self.internal_functions: dict[str, Function] = dict()
        self.macros: dict[str, int] = dict()
        self.enums: dict[str, dict[str, int]] = dict()
        self.fps: dict[str, GenericType] = dict()
        self.aliases = dict()
        self.text_bounds = (0, 0)
        self.call_graph = defaultdict(list)
        self.reverse_call_graph = defaultdict(list)

    @property
    def all_functions(self) -> dict[str, Function]:
        return ChainMap(self.api_functions, self.internal_functions)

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
            self.types[struct["name"]] = GenericType(
                name=struct["name"],
                base_type=BaseType.STRUCT,
            )

        # Second pass to resolve fields
        for struct in response:
            info = self._request("GET", struct["_links"]["self"]["href"])
            for field in info.get("fields", []):
                self.types[struct["name"]].fields.append(
                    (field["type"], self.resolve_type(field["type"]))
                )

    def _sync_functions(self):
        """
        Populate the functions field with engine.functions.

        Creates one function per export symbol. Only export symbols are
        considered, since they define the public API of the library.
        """
        # Get export symbols
        try:
            response = self._request("GET", "symbols/exports", params={"limit": 1000})
            exports: set[str] = {symbol["name"] for symbol in response}

            # get functions
            response = self._request("GET", "functions", params={"limit": 1000})

            # filter export functions and fetch more info
            function: dict
            for function in response:
                if function["name"].startswith(
                    "_"
                ):  # compiler, linker and stdlib internals
                    continue
                if not (
                    self.text_bounds[0]
                    <= int(function["address"], 16)
                    < self.text_bounds[1]
                ):  # stubs
                    continue

                # Get function info
                info = self._request("GET", function["_links"]["self"]["href"])

                # Add to function member
                new_function = Function(
                    addr=info["address"],
                    name=info["name"],
                    mult_args=[
                        self.resolve_type(p["dataType"]) for p in info["parameters"]
                    ],
                    mult_ret=self.resolve_type(info["returnType"]),
                )
                # possible allocator
                if function["name"] in exports:  # internal functions
                    self.api_functions[info["name"]] = new_function
                else:
                    self.internal_functions[info["name"]] = new_function

        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"Failed to fetch functions for program. {e}")
            return

    def _build_call_graph(self):
        log.info("Building reference graph")
        for name, function in chain(
            self.api_functions.items(), self.internal_functions.items()
        ):
            references = self._request(
                "GET",
                "xrefs",
                params={"limit": 1000, "from_addr": function.addr, "type": "UNCONDITIONAL_CALL"},
            ).get("references", [])
            for ref in references:
                ref_name = ref["to_function"]["name"]
                if ref_name != name and (
                    ref_name in self.api_functions.keys()
                    or ref_name in self.internal_functions.keys()
                ):
                    self.call_graph[name].append(ref_name)

            for caller, callees in self.call_graph.items():
                for callee in callees:
                    self.reverse_call_graph[callee].append(caller)

    def load_program(self, program_path: str):
        """Opens the binary in ghidra and collects internal state"""
        log.info(f"Opening program: {program_path}")
        self._request("POST", "project/open", data=json.dumps({"path": program_path}))

        # Trigger internal analysis
        # self._request("POST", "analysis/run", data=json.dumps({"background": False}))

        # Populate initial metadata
        self._set_text_segment_bounds()
        self._sync_struct_definitions()
        self._sync_functions()
        self._build_call_graph()

    def resolve_type(self, decl_str: str) -> "GenericType":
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
                name=indirection,
                base_type=BaseType.ARRAY if array_match else BaseType.POINTER,
                pointee=self.resolve_type(remaining_type),
                array_count=length,
            )
        else:
            # PRIMITIVE
            new_type = GenericType(name=decl_str, base_type=BaseType.PRIMITIVE)

        self.types[decl_str] = new_type
        return new_type

    def extractArtifacts(self):
        function_list: list[Function] = [deepcopy(f) for f in self.api_functions.values()]
        return function_list, self.macros, self.enums, self.fps, self.aliases

    def get_function_context(self, name: str) -> FunctionContext:
        """
        Fetches the function signature and decompiled C code for a given function address.
        Used to build the prompt for the local LLM.
        """
        try:
            address = self.all_functions[name].addr

            # 1. Get the function metadata to extract the signature
            info = self._request("GET", f"functions/{address}")
            signature = info.get("signature", "")
            name = info.get("name", "")

            # 2. Get the decompiled C code
            decomp_res = self._request("GET", f"functions/{address}/decompile")
            decompiled = decomp_res.get("decompiled", "")

            return FunctionContext(name, signature, decompiled, self.call_graph[name], self.reverse_call_graph[name])

        except (GhidraAPIError, GhidraConnectionError, IndexError) as e:
            log.error(f"Failed to extract context for function at {address}: {e}")
            raise RuntimeError(
                f"Failed to extract context for function at {address}: {e}"
            )
        
    def rename_function(self, name, new_name):
        """Rename a function in the loaded ghidra project"""
        try:
            address = self.internal_functions[name].addr
            self._request("PATCH", f"functions/{address}", data={"name": new_name})
            func = self.internal_functions.pop(name)
            func.name = new_name
            self.internal_functions[new_name] = func
        except IndexError:
            log.warning(f"Could not rename non-internal function '{name}'")
        except (GhidraAPIError, GhidraConnectionError, IndexError) as e:
            log.warning(f"Failed to rename function '{name}': {e}")
