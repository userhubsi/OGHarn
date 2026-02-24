import bridge_mcp_hydra as hydra
import re
import logging
import engine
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
    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT):
        self.client: GhidraHTTPClient = GhidraHTTPClient(host, port, timeout)
        self.types: dict[str, GenericType] = dict()
        self.functions: dict[str, GenericType] = dict()

        # initialize defaults
        self.addr_width = self._probe_type_size("void *")
        self._populate_struct_types()

    def _get(self, endpoint: str, params: dict = None):
        """
        Easy way to get results from GET requests to the Ghidra Server.

        :param str endpoint: endpoint of the Ghidra Server
        :param str params: params for the GET request
        :return: result of the GET request.
        :rtype: dict | list (depending on the request), None on Failure
        """
        log.debug(f"GET request to {endpoint}")
        response = self.client.get(endpoint=endpoint, params=params)
        try: 
            if response.get("success", False):
                return response.get("result", None)
            log.error(f"GET request to endpoint '{endpoint}' failed.")
            return None
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"GET request to endpoint '{endpoint}' failed: {e}")
            return None

    def _post(self, endpoint: str, data: dict):
        """
        Easy way to get results from POST requests to the Ghidra Server.

        :param str endpoint: endpoint of the Ghidra Server
        :param dict data: dict representing data for the POST request
        :return: result of the GET request.
        :rtype: dict | list (depending on the request), None on Failure
        """
        log.debug(f"POST request to {endpoint}")
        response = self.client.post(endpoint=endpoint, data=json.dumps(data))
        try: 
            if response.get("success", False):
                return response.get("result", None)
            log.error(f"POST request to endpoint '{endpoint}' failed.")
            return None
        except (GhidraAPIError, GhidraConnectionError) as e:
            log.error(f"POST request to endpoint '{endpoint}' failed: {e}")
            return None

    def _populate_struct_types(self):
        response = self._get("structs")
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
            detail_response = self._get(struct_info["_links"]["self"]["href"])
            if detail_response is None:
                log.error(f"Failed to populate fields for struct `{struct_info["name"]}`.")
                continue
            for field_info in detail_response["fields"]:
                ty = field_info["type"]
                field = (ty, self.str_to_type(ty))
                self.types[struct_name].fields.append(field)


    def _probe_type_size(self, ty: str):
        struct_name = "TypeProbe_Temp"
        
        try: 
            # 1. Create tmp struct
            data = {
                "name": struct_name,
                "description": "Temporary struct to probe type sizes"
            }
            response = self._post(endpoint="structs/create", data=data)
            if response is None:
                raise GhidraConnectionError("endpoint: structs/create")
            
            # 2. Add types to tmp struct
            data = {
                "struct": struct_name,
                "fieldName": ty,
                "fieldType": ty,
            }
            response = self._post("structs/addfield", data=data)
            if response is None:
                raise GhidraConnectionError("endpoint: structs/addfield")

            # 3. Read struct 
            response = self._get("structs", params={"name": struct_name})
            if response is None:
                raise GhidraConnectionError("endpoint: structs")
            struct_field = response.get("fields")[0]
            ty_size = struct_field.get("length", 0)
        except (GhidraConnectionError, GhidraAPIError) as e:
            log.error(f"Failed to probe type `{ty}`: {e}")
            return -1
        finally:
            # 4. Delete struct
            response = self._post("structs/delete", data={"name": struct_name})
            if response is None:
                log.warning(f"Failed to delete temp struct.")
        
        # 5. Return size of probed type
        return ty_size


    def str_to_type(self, decl_str: str) -> 'GenericType':
        # Unknown Type: Create new one
        if decl_str not in self.types:
            log.info(f"Fetching type: {decl_str}")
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
                indirection_type_pattern: str = r"^\[(?P<length>\d+)\]$"
                array_match = re.match(indirection_type_pattern, indirection)
                length = int(array_match.group("length")) if array_match else None

                self.types[decl_str] = GenericType(
                    name = indirection,
                    base_type = BaseType.ARRAY if array_match else BaseType.POINTER,
                    pointee = self.str_to_type(remaining_type),
                    size = self.addr_width,
                    array_count= length,
                )

            # PRIMITIVE
            size = self._probe_type_size(decl_str)
            if size < 0:
                log.warning(f"Failed to determine size for type `{decl_str}`!\n  -> defaulting to {self.addr_width}.")
                size = self.addr_width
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
        response = self._get("symbols/export")
        if response is None:
            log.critical("Failed to fetch export symbols!")
            return
        exports: list[str] = [symbol["name"] for symbol in response]

        # Get functions
        response = self._get("functions")
        if response is None:
            log.critical("Failed to fetch functions!")
            return
        
        # Filter export functions and fetch more info
        function: dict
        for function in response:
            if function["name"] in exports:
                function_details = self._get(function["_links"]["self"]["href"])
                if function_details is None:
                    log.error(f"Could not create function `{function["name"]}`: Failed to fetch details!")
                    continue

                name = function_details["name"]
                returnty = self.str_to_type(function_details["returnType"])
                args: list['GenericType'] = []
                for param in function_details["parameters"]:
                    args.append(self.str_to_type(param["dataType"]))

                self.functions[name] = engine.Function(
                        name=name,
                        mult_args=args,
                        mult_ret=returnty
                    )