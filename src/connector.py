import bridge_mcp_hydra as hydra
import re
import logging
from definitions import Function
import json
import requests
from dataclasses import dataclass, field
from types import SimpleNamespace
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
            for function in response:
                # no export function
                if not function["name"] in exports:
                    continue

                # skip compiler, linker, and standard library internal functions
                if function["name"].startswith("_"):
                    continue
                
                # export function
                try:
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