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
    FUNCTION_PTR = auto()
    UNKNOWN = auto()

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
    # A list of tuples: (field_name, GenericType)
    fields: list = field(default_factory=list)

    # Array Info
    array_count: int = None
            

class Connector():
    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, timeout=DEFAULT_TIMEOUT):
        self.client: GhidraHTTPClient = GhidraHTTPClient(host, port, timeout)
        self.structs: dict[str:GenericType] = dict()
        self.addr_width = 0

        # initialize defaults
        self.addr_width = self._probe_type("void *")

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
            log.error(f"GET request to endpoint '{endpoint}' failed: {e.with_traceback}")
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
            log.error(f"POST request to endpoint '{endpoint}' failed: {e.with_traceback}")
            return None

    def _probe_type(self, ty: str):
        struct_name = "TypeProbe_Temp"
        
        try: 
            # 1. Create tmp struct
            data = {
                "name": struct_name,
                "description": "Temporary struct to probe type sizes"
            }
            response = self._post(endpoint="structs/create", data=data)
            if response is None:
                log.critical("Failed to initialize builtin types!")
                return
            
            # 2. Add types to tmp struct
            data = {
                "struct": struct_name,
                "fieldName": ty,
                "fieldType": ty,
            }
            response = self._post("structs/addfield", data=data)
            if response is None:
                log.warning(f"Failed to probe type '{ty}'.")
                return None

            # 3. Read struct 
            response = self._get("structs", params={"name": struct_name})
            if response is None:
                log.warning(f"Failed to probe type: '{ty}'.")
                return None
            struct_field = response.get("fields")[0]
            ty_size = struct_field.get("length", 0)
        except:
            log.error(f"Failed to probe type `{ty}`. Defaulting to addr_width ({self.addr_width}).")
            return self.addr_width
        finally:
            # 4. Delete struct
            response = self._post("structs/delete", data={"name": struct_name})
            if response is None:
                log.warning(f"Failed to delete temp struct.")
        
        # 5. Return size of probed type
        return ty_size


    def str_to_type(self, decl_str: str) -> 'GenericType':
        pointer_type_pattern = r"^\s*(?P<type>\w+)\s*(?P<suffix>.*)$"
        pointer_type_match = re.match(pointer_type_pattern, decl_str)

        # 1. POINTER TYPE
        if pointer_type_match:
            type_name: str = pointer_type_match.group("type")
            suffix: str = pointer_type_match.group("suffix")

            indirection_pattern: str = r"\s*(\*|\[[^\]]*\])\s*"
            indirection_list = re.match(indirection_pattern, suffix)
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

            return  GenericType(
                name = indirection,
                base_type = BaseType.ARRAY if array_match else BaseType.POINTER,
                pointee = self.str_to_type(remaining_type),
                size = self.addr_width,
                array_count= length,
            )
        # 2. PRIMITIVE TYPE
        else:
            # A) Struct Type:
            if decl_str in self.structs:
                return self.structs[decl_str]

            # B) BuiltIn Type
            elif decl_str in self.builtins:
                return self.builtins[decl_str]

            # C) Default to int
            else:
                log.error(f"Could not find type {decl_str}! Treat it as `unknown`.")
                return self.builtins["unknown"]
            

    def _init_structs(self):
        response = self.client.get("structs")
        if not response.get("success", False):
            log.warning("Failed to get structs")
            return

        result: list[dict] = response.get("result")
        for struct_info in result:
            detail_response = self.client.get(struct_info["_links"]["self"]["href"])

            if not detail_response.get("success", False):
                log.waring(f"Failed to get detailed info about struct '{struct_info["name"]}'")
                continue
            
            detail_struct_info: dict = detail_response["result"]

            struct = GenericType(
                name=struct_info["name"],
                base_type=BaseType.STRUCT,
                size=struct_info["size"],
                # TODO: struct fields
                )
            
            for field_info in detail_struct_info["fields"]:
                field = (
                    field_info["name"],
                    GenericType(
                        )
                    )
                struct.fields.append()