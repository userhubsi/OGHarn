from enum import Enum, auto
from dataclasses import dataclass, field


@dataclass
class FunctionContext:
    name: str
    signature: str
    decompiled: str
    callees: list[str]
    callers: list[str]


class BaseType(Enum):
    PRIMITIVE = auto()
    POINTER = auto()
    STRUCT = auto()
    ARRAY = auto()


@dataclass
class GenericType:
    name: str  # Full name: "char *", "int" ...
    base_type: BaseType
    pointee: "GenericType" = None

    # Logic Flags
    is_const: bool = False

    # Struct Traversal
    fields: list[tuple[str, "GenericType"]] = field(default_factory=list)

    # Array Info
    array_count: int = None

    # Function Info
    returnty: "GenericType" = None
    args: list["GenericType"] = field(default_factory=list)


class Function:
    class Category(Enum):
        AUXILIARY = "AUXILIARY"
        SETUP = "SETUP"
        PROCESSING = "PROCESSING"

    def __init__(self, name, mult_args, mult_ret, category="processing", addr=None):
        self.addr = addr
        self.name = name
        self.category = category
        self.mult_args = mult_args
        self.mult_ret = mult_ret
        self.dependencies = []
        self.reverseDependencies = []
        self.ret_status_check = "no-check", None
        self.potential_arguments = [set() for i in range(0, len(self.mult_args))]
        self.fuzz_args = dict()
        self.flag_values: dict[int, list[int]] = {}

    def addDependency(self, dependency):
        self.dependencies.append(dependency)

    def addReverseDependency(self, dependency):
        self.reverseDependencies.append(dependency)

    def __str__(self):
        retstring = self.name + "\nDependencies:\n"
        for dep in self.dependencies:
            retstring += str(dep) + "\n"
        return retstring[:-1]


class fuzz_buffer_arg:
    def __init__(self, type, value, argnum, void_cast):
        self.type = type
        self.value = value
        self.argnum = argnum
        self.void_cast = void_cast

    def __str__(self):
        return f"buf arg: {self.value} arg num: {self.argnum}"


# Opaque Struct
opaque_struct_ctx = GenericType(name="opaque_struct_ctx", base_type=BaseType.STRUCT)
opaque_struct_ctx_ptr = GenericType(
    name="*", base_type=BaseType.POINTER, pointee=opaque_struct_ctx
)

# Fuzzing-relevant types
generic_char_ptr = GenericType(
    name="*", base_type=BaseType.POINTER, pointee=GenericType(
        name="char", base_type=BaseType.PRIMITIVE
    )
)
generic_size_t = GenericType(name="size_t", base_type=BaseType.PRIMITIVE)
generic_int = GenericType(name="int", base_type=BaseType.PRIMITIVE)
