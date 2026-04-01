from binary_bridge.definitions import BaseType, GenericType, Function, fuzz_buffer_arg
import cfile as C
import shutil
from copy import deepcopy
import random
import string
import subprocess
import time
import pathlib
import os
import sys
import logging

"""Represents a function contained in the header file of an api:
    -name represents the name of the function
    -args represents the ordered arguments and their types that the function expects
    -retType represents the return type of the function
    -statusCheck represents whether the variable this function is set to needs to be compared with another value after the function call
    -statusCheckComparison represents the value the variable should be compared with if the statusCheck parameter is true"""

log = logging.getLogger(__name__)


class APIfunctions:
    def __init__(self):
        self.auxiliaryFunctions = dict()
        self.setupFunctions = dict()
        self.processingFunctions = dict()
        self.classFunctions = dict()

    def addAuxiliaryFunction(self, name, mult_args, mult_ret):
        self.auxiliaryFunctions[name] = Function(name, mult_args, mult_ret, "auxiliary")
        return self.auxiliaryFunctions[name]

    def addSetupFunction(self, name, mult_args, mult_ret):
        self.setupFunctions[name] = Function(name, mult_args, mult_ret, "setup")
        return self.setupFunctions[name]

    def addProcessingFunction(self, name, mult_args, mult_ret):
        self.processingFunctions[name] = Function(
            name, mult_args, mult_ret, "processing"
        )
        return self.processingFunctions[name]

    def getAllFunctions(self):
        retList = []
        for aux in self.auxiliaryFunctions:
            retList.append(self.auxiliaryFunctions[aux])
        for setup in self.setupFunctions:
            retList.append(self.setupFunctions[setup])
        for proc in self.processingFunctions:
            retList.append(self.processingFunctions[proc])
        return retList

    def getFunction(self, funcName):
        if funcName in self.auxiliaryFunctions:
            return self.auxiliaryFunctions[funcName]
        if funcName in self.setupFunctions:
            return self.setupFunctions[funcName]
        if funcName in self.processingFunctions:
            return self.processingFunctions[funcName]

    def initFunctions(self):
        return [
            func.name for func in self.getAllFunctions() if "INIT" in func.name.upper()
        ]

    def removeFunction(self, funcName):
        if funcName in self.initFunctions:
            del self.initFunctions[funcName]
        if funcName in self.auxiliaryFunctions:
            del self.auxiliaryFunctions[funcName]
        if funcName in self.setupFunctions:
            del self.setupFunctions[funcName]
        if funcName in self.processingFunctions:
            del self.processingFunctions[funcName]


"""Represents a sequence of function calls"""


class Sequence:
    def __init__(self):
        self.sequenceMembers = []
        self.variablesToInitialize = dict()
        self.hardCodedVariablesUsed = dict()
        self.functionsCalled = dict()
        self.functionCount = 0
        self.effectiveness = 0
        self.bitmap = set()
        self.cCode = None
        self.fuzzDataUsed = False
        self.functionPointerDeclarations = dict()
        self.func_targeted = False
        self.setupLen = None
        self.uninteresting_setup = False
        self.seedCov = dict()
        self.uses_size_arg = False

    """Update the dictionary for class function calls"""

    def updateVariablesToInitialize(self, updateDict):
        for var in updateDict:
            self.variablesToInitialize[var] = deepcopy(updateDict[var])

    """Create a new key for the function name"""

    def initializeDictionaryMember(self, currFunc):
        if currFunc not in self.variablesToInitialize:
            self.variablesToInitialize[currFunc] = []

    def add_aux_calls(self, aux_sequence):
        for info in aux_sequence:
            member, variables_to_initialize, hardcoded_values = info
            self.sequenceMembers.append(member)
            self.initializeDictionaryMember(member.name)
            for variable in variables_to_initialize:
                self.variablesToInitialize[member.name].append(variable)
            for value in hardcoded_values:
                self.hardCodedVariablesUsed[value[0]] = value

    def __str__(self):
        retstring = "Call Sequence: "
        for seqmem in self.sequenceMembers:
            retstring += str(seqmem)
        retstring += "\nVariables to initialize: " + str(self.variablesToInitialize)
        return retstring


"""Represents a single function call in a sequence"""


class SequenceMember:
    def __init__(self, name, args):
        self.name = name
        self.args = args
        self.checks = []

    def __str__(self):
        retstring = self.name + "("
        if len(self.args):
            for arg in self.args:
                retstring += arg.value + ", "
            retstring = retstring[:-2] + ")"
        else:
            retstring += ")"
        return retstring

    def __repr__(self):
        return str(self)


class literal_arg:
    def __init__(self, value):
        self.value = value

    def __eq__(self, other):
        return self.value == other.value

    def __hash__(self):
        return hash(self.value)


class predefined_arg:
    def __init__(self, value):
        self.value = value


class define_new_val_arg:
    def __init__(self, value, definition, name):
        self.value = value
        self.definition = definition
        self.name = name

    def __eq__(self, other):
        if isinstance(other, define_new_val_arg):
            return self.definition == other.definition
        return False

    def __hash__(self):
        return hash(self.definition)


class ResolvedType:
    def __init__(self):
        self.base_type = None
        self.pointers = 0
        self.const = False
        self.consumes_fuzz = (False, None, None)
        self.internal_type = None
        self.explore_recurse = True  # small setting for self referential data types
        self.typedef_pointers = 0  # keeps track of underlying typedef pointers. ex: typedef obj* objp -- objp would have 1 underlying typedef pointer. This helps when setting struct properties
        self.is_opaque: bool = False

    def __str__(self):
        return f"base type: {self.base_type} pointers: {self.pointers} const: {self.const} consumes_fuzz: {self.consumes_fuzz} underlying pointers: {self.typedef_pointers}"


class function_pointer_arg:
    def __init__(self, value, definition):
        self.value = value
        self.definition = definition


class fuzz_struct_arg:
    def __init__(self, type, buf_props, size_props, argnum):
        self.type = type
        self.buf_props = buf_props
        self.size_props = size_props
        self.argnum = argnum

    def __str__(self):
        return f"struct art: buf props: {self.buf_props} len props: {self.size_props} argnum: {self.argnum}"


"""Static class that allows checking for compatibility of various types and functions"""


class CheckCompatibility:
    def __init__(self, connection, mult_aliases, enums, target_func, allow_consts):
        self.buffer_types = [
            "char",
            "unsigned char",
            "signed char",
            "void",
            "int",
            "uint8_t",
            "int8_t",
            "byte",
            "undefined1",
        ]
        self.connection = connection
        self.mult_aliases = mult_aliases
        self.enums = enums
        self.target_func = target_func
        self.allow_consts = allow_consts
        self.initializeIntAlias()
        self.initializeCharAlias()
        self.type_map = {}
        self.map_types()
        self.clean_aliases()

    # avoids repetitive alias representations
    def clean_aliases(self):
        new_aliases = self.mult_aliases.copy()
        for alias in new_aliases:
            revised_list = set()
            name_mapping = set()
            for types in new_aliases[alias]:
                if not isinstance(types, str):
                    new_arg = ResolvedType()
                    self.init_mult_type(types, new_arg)
                    if (
                        new_arg.base_type != alias
                        and new_arg.base_type not in name_mapping
                    ):
                        name_mapping.add(new_arg.base_type)
                revised_list.add(types)
            new_aliases[alias] = revised_list
        self.mult_aliases.update(new_aliases)

    def map_types(self):
        lines = open(
            f"{pathlib.Path(os.path.realpath(__file__)).parent.parent}/extras/mult-to-c-types.txt",
            "r",
        ).readlines()
        for line in lines:
            split_line = line.split("=")
            self.type_map[split_line[0].strip()] = split_line[1].strip()

    def initializeIntAlias(self):
        if "int" not in self.mult_aliases:
            self.mult_aliases["int"] = set()
        intlist = ["unsigned int", "uint32_t", "int32_t", "dword", "undefined4"]
        for intval in intlist:
            self.mult_aliases["int"].add(intval)
            if intval not in self.mult_aliases:
                self.mult_aliases[intval] = set(["int"])
            else:
                self.mult_aliases[intval].add("int")

        if "long" not in self.mult_aliases:
            self.mult_aliases["long"] = set()
        longlist = ["unsigned long", "uing64_t", "int64_t", "qword", "undefined8"]
        for longval in longlist:
            self.mult_aliases["long"].add(longval)
            if longval not in self.mult_aliases:
                self.mult_aliases[longval] = set(["long"])
            else:
                self.mult_aliases[longval].add("long")

    def initializeCharAlias(self):
        if "char" not in self.mult_aliases:
            self.mult_aliases["char"] = set()
        strlist = [
            "unsigned char",
            "signed char",
            "uint8_t",
            "int8_t",
            "byte",
            "undefined1",
        ]
        for strval in strlist:
            self.mult_aliases["char"].add(strval)
            if strval not in self.mult_aliases:
                self.mult_aliases[strval] = set(["char"])
            else:
                self.mult_aliases[strval].add("char")

    def checkrets(self, functions):
        for func in functions:
            check = None
            if func.mult_ret.pointers:
                check = "isnot-null"
            elif func.mult_ret == "bool":
                check = "isnot-false"
            elif func.mult_ret == "void":
                check = "-"
            elif (
                self.check_builtin_type_compatibility(func.mult_ret, "int", "dummy")
                or self.check_builtin_type_compatibility(func.mult_ret, "long", "dummy")
                or self.check_builtin_type_compatibility(
                    func.mult_ret, "size_t", "dummy"
                )
            ):
                check = "EXAMINE"
            else:
                check = "-"

            return f"{func.name}, {func.mult_ret.base_type + ('*' * func.mult_ret.pointers)}, {check}"

    def convert_function_types(self, func: Function):
        mult_ret = ResolvedType()
        func.mult_ret = self.init_mult_type(func.mult_ret, mult_ret)

        mult_args = []
        for arg in func.mult_args:
            mult_arg_obj = ResolvedType()
            mult_arg_obj = self.init_mult_type(arg, mult_arg_obj)
            mult_args.append(mult_arg_obj)
        func.mult_args = mult_args

    def classify_function(self, api_functions, func):
        # function attributes
        native_types = True
        argindex = 0
        fuzz_args = dict()
        consumes_buf = False
        mult_args = []
        mult_ret = ResolvedType()

        # create return
        mult_ret = self.init_mult_type(func.mult_ret, mult_ret)

        # create params
        for param in func.mult_args:
            mult_arg_obj = ResolvedType()
            mult_arg_obj = self.init_mult_type(param, mult_arg_obj)
            mult_args.append(mult_arg_obj)

            if mult_arg_obj.base_type not in self.type_map:
                native_types = False

            consumes_input, buf_props, size_props = (
                mult_arg_obj.consumes_fuzz
            )  # set in init_mult_type

            # only care about potentially setting string fields of structs when we're targeting a specific func
            if consumes_input:
                fuzz_arg = None

                # primitive pointer
                if not buf_props:
                    consumes_buf = True
                    aliases = self.get_aliases(mult_arg_obj)
                    void_base = False
                    for a in aliases:
                        if type(a) is not str and a.base_type == "void":
                            void_base = True
                    fuzz_arg = fuzz_buffer_arg(
                        mult_arg_obj,
                        self.check_fuzz_compatible(mult_arg_obj).value,
                        argindex,
                        void_base,
                    )
                # struct
                else:
                    fuzz_arg = fuzz_struct_arg(
                        mult_arg_obj, buf_props, size_props, argindex
                    )
                fuzz_args[argindex] = fuzz_arg
            argindex += 1

        if len(fuzz_args):
            if consumes_buf:
                setup_func = api_functions.addSetupFunction(
                    func.name, mult_args, mult_ret
                )
                setup_func.fuzz_args = fuzz_args
            else:
                proc_func = api_functions.addProcessingFunction(
                    func.name, mult_args, mult_ret
                )
                proc_func.fuzz_args = fuzz_args
            return
        if native_types:
            api_functions.addAuxiliaryFunction(func.name, mult_args, mult_ret)
            return
        api_functions.addProcessingFunction(func.name, mult_args, mult_ret)

    def determine_enum_status(self, enum_name):
        successKeywords = ["SUCCESS", "OK", "VALID", "SUCCEED"]
        failureKeywords = ["UNSUCCESS", "INVALID", "ERROR", "NOTOK", "FAIL", "NULL"]
        value = None
        currcomparison = None
        for val in self.enums[enum_name]:
            if any(x in val.upper() for x in successKeywords):
                if not any(x in val.upper() for x in failureKeywords):
                    return ("!=", val)
            # checking for enum values that contain failure keyword if no "successful" enum vals exist
            if any(x in val.upper() for x in failureKeywords):
                value = val
                currcomparison = "=="
        return currcomparison, value

    def determine_status_check(self, function):
        # status checks hold (operator, value)
        # loop through all arguments of a function. If all arguments are const we don't care about status checks.
        all_const_args = True
        arg_index = 0
        for arg in function.mult_args:
            if not arg.const:
                all_const_args = False
            arg_index += 1
        # determine if a status check on the returned value must be made
        if function.mult_ret.pointers:
            function.ret_status_check = ("!", None)
        elif self.check_builtin_type_compatibility(function.mult_ret, "bool", "dummy"):
            function.ret_status_check = (None, None)
        elif (
            self.check_builtin_type_compatibility(function.mult_ret, "int", "dummy")
            or self.check_builtin_type_compatibility(function.mult_ret, "long", "dummy")
            or self.check_builtin_type_compatibility(
                function.mult_ret, "size_t", "dummy"
            )
        ) and not all_const_args:
            function.ret_status_check = ("<", "0")
        elif function.mult_ret.base_type in self.enums:
            if status := self.determine_enum_status(function.mult_ret.base_type):
                function.ret_status_check = status

    # Categorize and set status checks for each function
    def process_functions(
        self, api_functions: APIfunctions, function_list: list[Function], blacklist
    ):
        for func in function_list:
            if func.name in blacklist:
                continue
            log.debug(f"Processing func {func.name}")
            # self.classify_function(api_functions, func)
            self.convert_function_types(func)
            match func.category:
                case Function.Category.AUXILIARY:
                    api_functions.auxiliaryFunctions[func.name] = func
                case Function.Category.SETUP:
                    api_functions.setupFunctions[func.name] = func
                case Function.Category.PROCESSING:
                    api_functions.processingFunctions[func.name] = func
                case _:
                    raise ValueError(f"Function {func.name} has no category set")

        for function in api_functions.getAllFunctions():
            self.determine_status_check(function)

    #  base_type, pointers, const, consumes_fuzz, internal_type
    def init_mult_type(self, curr_type: GenericType, mult_type_obj):
        # Save a reference to the generic type wrapper instead of the raw AST
        mult_type_obj.internal_type = curr_type

        # Handle Const Qualifier
        if curr_type.is_const:
            mult_type_obj.const = True

        # CASE 1: Pointer
        if curr_type.base_type == BaseType.POINTER:
            mult_type_obj.pointers += 1
            # Recurse down to the pointee
            return self.init_mult_type(curr_type.pointee, mult_type_obj)

        # CASE 2: Array
        # Arrays decay to pointers in most fuzzing contexts, logic similar to original ArrayType
        elif curr_type.base_type == BaseType.ARRAY:
            mult_type_obj.pointers += 1
            return self.init_mult_type(curr_type.pointee, mult_type_obj)

        # CASE 3: Primitive (int, char, void, etc.)
        elif curr_type.base_type == BaseType.PRIMITIVE:
            mult_type_obj.base_type = curr_type.name

            # Check if this is a buffer (e.g., char* or void*)
            # Note: pointers were incremented in previous recursive calls
            is_buffer_type = mult_type_obj.base_type in self.buffer_types
            has_pointers = mult_type_obj.pointers > 0

            mult_type_obj.consumes_fuzz = (
                is_buffer_type and has_pointers,
                None,
                None,
            )
            return mult_type_obj

        # CASE 4: Struct (Record)
        elif curr_type.base_type == BaseType.STRUCT:
            mult_type_obj.base_type = curr_type.name

            # Mark structs with no fields as opaque (incomplete types)
            if not curr_type.fields:
                mult_type_obj.is_opaque = True

            # Logic to scan struct fields for potential fuzzing targets (buffers/sizes)
            if mult_type_obj.explore_recurse:
                buffer_field = []
                size_field = []

                for field_name, field_type in curr_type.fields:
                    # Create a temporary multiplier object for the field
                    new_mult_arg = ResolvedType()
                    new_mult_arg.explore_recurse = (
                        False  # Usually don't recurse deeply into nested structs
                    )

                    # Recurse to analyze the field type
                    new_mult_arg = self.init_mult_type(field_type, new_mult_arg)

                    consumer, buf, size = new_mult_arg.consumes_fuzz

                    # Check if the field is a direct buffer (char *)
                    if consumer and not buf and not size:
                        buffer_field.append((field_name, new_mult_arg))

                    # Check if the field is a potential size variable (int/size_t)
                    # Note: We pass "size" as the variable name to check compatibility
                    elif self.check_builtin_type_compatibility(
                        new_mult_arg, "int", "size"
                    ):
                        size_field.append((field_name, new_mult_arg))

                # If this struct contains buffers we can fuzz, mark it
                if len(buffer_field):
                    mult_type_obj.consumes_fuzz = (True, buffer_field, size_field)
                    return mult_type_obj

            return mult_type_obj

        # Fallback for unhandled types (Function Pointers, etc.)
        else:
            mult_type_obj.base_type = "unhandled_" + curr_type.name
            return mult_type_obj

    def resolve_type(self, curr_type):
        if curr_type.base_type in self.type_map:
            return self.type_map[curr_type.base_type] + "*" * curr_type.pointers
        else:
            return curr_type.base_type + "*" * curr_type.pointers

    # update any aliases to include typedefs found through init_mult_type
    def update_aliases(self, base_type, internal_type):
        if base_type in self.mult_aliases:
            if internal_type not in self.mult_aliases[base_type]:
                self.mult_aliases[base_type].add(internal_type)
        else:
            self.mult_aliases[base_type] = set()
            self.mult_aliases[base_type].add(internal_type)

    # return a list of either multiplier_arg or string
    def get_aliases(self, base_type):
        final_aliases = [base_type]
        alias_queue = []
        if isinstance(base_type, str):
            alias_queue.append(base_type)
        else:
            # multiplier_arg obj
            alias_queue.append(base_type.base_type)
        visited = []
        while len(alias_queue):
            curr_name = alias_queue.pop()
            if curr_name not in visited:
                visited.append(curr_name)
                if curr_name in self.mult_aliases:
                    for alias in self.mult_aliases[curr_name]:
                        if isinstance(alias, str):
                            final_aliases.append(alias)
                            alias_queue.append(alias)
                        else:
                            mult_arg_obj = ResolvedType()
                            mult_arg_obj.explore_recurse = False
                            mult_arg_obj = self.init_mult_type(alias, mult_arg_obj)
                            alias_queue.append(mult_arg_obj.base_type)
                            final_aliases.append(mult_arg_obj)
        return final_aliases

    def check_fuzz_compatible(self, type):
        type_aliases = self.get_aliases(type)
        for type_alias in type_aliases:
            if isinstance(type_alias, str):
                type_base, type_pointers = type_alias, 0
            else:
                type_base, type_pointers = (
                    type_alias.base_type,
                    type_alias.pointers,
                )
            if type_pointers:
                # if type compatible with character_s or is of type void*, compatible with
                for base_fuzz_type in self.buffer_types:
                    if self.check_builtin_type_compatibility(
                        type_alias, base_fuzz_type, "fuzzData"
                    ):
                        return predefined_arg("&" * (type_pointers - 1) + "fuzzData")
                    else:
                        extras = "&" * (type_pointers - 1)
                        if type_base == "void":
                            extras = "(void*)" + extras
                            return predefined_arg(extras + "fuzzData")

        return None

    def check_builtin_type_compatibility(self, dest, builtin_type, variable_name):
        dest_aliases = self.get_aliases(dest)
        builtin_aliases = self.get_aliases(builtin_type)
        for dest_val in dest_aliases:
            for builtin_val in builtin_aliases:
                dest_type_name = ""
                if isinstance(dest_val, str):
                    dest_type_name, dest_pointers = dest_val, 0
                else:
                    dest_type_name, dest_pointers = (
                        dest_val.base_type,
                        dest_val.pointers,
                    )
                if not isinstance(builtin_val, str):
                    builtin_val = builtin_val.base_type
                if dest_type_name == builtin_val:
                    if dest_pointers > 0:
                        return ("&" * dest_pointers) + variable_name
                    return variable_name
        return False

    def check_type_compatibility(self, dest, source, variable_name, function_arg):
        # keeps track of any dereferences or pointers that already exist
        # trying to figure out type of argument passed to previous function.
        # If the function contains a deref, we know the original type had one more pointer.
        # if it contains a ref, we know the original type is the # arg ptrs - 1
        refs = 0
        if variable_name.startswith("&"):
            refs = -1
        elif variable_name.startswith("*"):
            refs = variable_name.count("*")
        variable_name = (
            variable_name.replace("(void*)", "").replace("&", "").replace("*", "")
        )  # stripping any extra derefs/refs
        # if source is const, don't want to include it as a dependency
        if (not function_arg or not source.const) or self.allow_consts:
            # aliases are either to a mx.ast object or builtin type
            dest_aliases = self.get_aliases(dest)
            source_aliases = self.get_aliases(source)
            for dest_val in dest_aliases:
                for source_val in source_aliases:
                    dest_name = dest_val
                    source_name = source_val
                    if isinstance(dest_val, str):
                        dest_pointers = dest.pointers
                    else:
                        # changed from dest_val pointers to dest.pointers
                        dest_name, dest_pointers = (
                            dest_val.base_type,
                            dest.pointers,
                        )
                    if isinstance(source_val, str):
                        source_pointers = source.pointers
                    else:
                        source_name, source_pointers = (
                            source_val.base_type,
                            source.pointers,
                        )
                    if dest_name == source_name and len(dest_name) > 1:
                        add_void = (
                            "(void" + ("*" * dest_pointers) + ")"
                            if dest_name == "void"
                            else ""
                        )  # casting types to void * if needed
                        if dest_pointers > (source_pointers + refs):
                            # if the destination has more ptrs than the original type passed to the prev function, create a reference to the original type
                            return (
                                add_void
                                + "&" * (dest_pointers - (source_pointers + refs))
                                + variable_name
                            )
                        elif dest_pointers < (source_pointers + refs):
                            # if the original type passed into the function has more ptrs than the destination argument, dereference it.
                            return (
                                add_void
                                + "*" * ((source_pointers + refs) - dest_pointers)
                                + variable_name
                            )
                        return add_void + variable_name
        return False

    def check_function_compatibility(
        self, previous_function_args, dest, previous_function, previous_function_count
    ):
        # check return value:
        compatible_values = set()
        source = previous_function.mult_ret
        if decl := self.check_type_compatibility(
            dest, source, f"{previous_function.name}val{previous_function_count}", False
        ):
            compatible_values.add(decl)
        arg_counter = 0
        for param in previous_function.mult_args:
            if not isinstance(previous_function_args[arg_counter], literal_arg):
                decl = self.check_function_arg_compatibility(
                    param, dest, previous_function_args[arg_counter], False
                )
                if len(decl):
                    compatible_values.update(decl)
            arg_counter += 1
        return compatible_values

    def check_function_arg_compatibility(
        self, source, dest, variable_name, restrict_const
    ):
        compatible_values = set()
        # aliases are either to a mx.ast object or builtin type
        source_aliases = self.get_aliases(source)
        for alias in source_aliases:
            # looping through all aliases to account for case where pointer is aliased to non pointer
            if isinstance(alias, str):
                source_counter = 0
            else:
                source_counter = alias.pointers
            # arguments that can be passed between functions should be pointers
            if source_counter:
                if compatible := self.check_type_compatibility(
                    dest, source, variable_name, restrict_const
                ):
                    compatible_values.add(compatible)
        return compatible_values

    """Check if the type of an argument or return type are native to c"""

    def definedType(self, arg):
        return arg.base_type in self.type_map


"""Provides the functionality for converting a sequence to a C harness"""


class ConvertToC:
    def __init__(
        self,
        sequence,
        includes,
        hardcodedvars,
        functions,
        read_from_buffer,
        compatibility,
        add_define_to_harness,
    ):
        self.sequence = sequence
        self.includes = includes
        self.hardcodedvars = hardcodedvars
        self.functions = functions
        self.read_from_buffer = read_from_buffer
        self.file = C.cfile("program.c")
        self.compatibility = compatibility
        self.add_define_to_harness = add_define_to_harness
        self.type_to_val = {}
        self.map_type_to_val()

    def map_type_to_val(self):
        lines = open(
            f"{pathlib.Path(os.path.realpath(__file__)).parent.parent}/extras/type-to-val.txt",
            "r",
        ).readlines()
        for line in lines:
            split_line = line.split("=")
            self.type_to_val[split_line[0].strip()] = split_line[1].strip()

    """Driver for converting the sequence to a C file"""

    def Convert(self):
        self.write_includes()
        self.write_ghidra_typedefs()
        self.write_declarations()
        self.mainFunc()
        self.buildBody()
        return self.file

    """Adds the include statements to the file"""

    def write_includes(self):
        if self.add_define_to_harness:
            self.file.code.append(C.line(self.add_define_to_harness))

        for x in self.includes:
            self.file.code.append(C.line("#include " + x))
        self.file.code.append(C.blank())

    """Adds typedefs for ghidra types"""

    def write_ghidra_typedefs(self):
        self.file.code.append(C.line("// --- Ghidra Type Definitions ---"))
        self.file.code.append(C.line("typedef uint8_t byte;"))
        self.file.code.append(C.line("typedef uint8_t undefined1;"))
        self.file.code.append(C.line("typedef uint16_t undefined2;"))
        self.file.code.append(C.line("typedef uint32_t undefined4;"))
        self.file.code.append(C.line("typedef uint64_t undefined8;"))
        self.file.code.append(C.line("typedef uint64_t undefined;"))
        self.file.code.append(C.line("typedef uint32_t dword;"))
        self.file.code.append(C.line("typedef uint64_t qword;"))
        self.file.code.append(C.line("typedef unsigned int uint;"))
        self.file.code.append(C.line("typedef unsigned long ulong;"))
        self.file.code.append(C.blank())

        # Forward declare inferred structs
        self.file.code.append(C.line("// --- Inferred Struct Definitions ---"))
        blacklist_structs = {
            "FILE",
            "lconv",
            "tm",
            "timeval",
            "DIR",
            "dirent",
            "EVP_PKEY_CTX",
            "Elf64_Dyn_AARCH64",
            "Elf64_Ehdr",
            "Elf64_Phdr",
            "Elf64_Rela",
            "Elf64_Shdr",
            "Elf64_Sym",
            "GnuBuildId",
            "eh_frame_hdr",
            "evp_pkey_ctx_st",
            "fde_table_entry",
        }
        self.file.code.append(C.blank())

        for type_name, generic_type in self.compatibility.connection.types.items():
            if type_name in blacklist_structs:
                continue
            if generic_type.base_type == BaseType.STRUCT:
                self.file.code.append(
                    C.line(f"typedef struct {type_name} {type_name};")
                )

    """Adds the forward declarations for Ghidra extracted artifacts"""

    def write_declarations(self):
        self.file.code.append(C.line("// --- Forward Declaratinos from Ghidra"))

        for func in self.functions.getAllFunctions():
            # 1. return
            ret_type = self.compatibility.resolve_type(func.mult_ret)
            if func.mult_ret.internal_type.base_type == BaseType.STRUCT:
                ret_type = "struct " + ret_type

            # 2. arguments
            args = []
            for arg in func.mult_args:
                arg_type = self.compatibility.resolve_type(arg)
                if arg.internal_type.base_type == BaseType.STRUCT:
                    arg_type = "struct " + arg_type
                args.append(arg_type)

            arg_str = ", ".join(args) if args else "void"

            # 3. Write declaration to C file
            self.file.code.append(C.line(f"extern {ret_type} {func.name}({arg_str});"))
        self.file.code.append(C.blank())

    """adds the main function declaration to the file"""

    def mainFunc(self):
        # adding any function pointers that need to be declared
        for fp in self.sequence.functionPointerDeclarations:
            self.file.code.append(self.sequence.functionPointerDeclarations[fp])
        self.file.code.append(
            C.function(
                "main",
                "int",
            )
            .add_param(C.variable("argc", "int"))
            .add_param(C.variable("argv[]", "char", pointer=1))
        )

    """Builds the body within the main function. This is where the sequence of function calls occur"""

    def buildBody(self):
        funcDict = dict()
        body = C.block(innerIndent=3)
        for func in self.functions.getAllFunctions():
            funcDict[func.name] = 1
        if self.read_from_buffer:
            self.addReadFromBuffer(body)
        else:
            self.passFileArg(body)
        self.defineConstants(body)
        self.buildFuncVariables(body)
        for func in self.sequence.sequenceMembers:
            function = self.functions.getFunction(func.name)
            currCall = C.fcall(func.name)
            if "overload" in func.name:
                currCall = C.fcall(func.name[: func.name.index("overload")])
            argindex = 0
            for args in func.args:
                currVal = args.value
                currCall.add_arg(currVal)
                argindex += 1
            func2call = C.statement(currCall)
            func2statement = func2call.__str__()[:-1]
            name = ""
            if not self.compatibility.resolve_type(function.mult_ret) == "void":
                name = func.name + "val" + str(funcDict[func.name])
                funcDict[func.name] += 1
                type = self.compatibility.resolve_type(function.mult_ret)
                if function.mult_ret.internal_type.base_type == BaseType.STRUCT:
                    type = "struct " + type
                varname = C.variable(name, type)
                func2statement = varname.__str__() + " = " + func2statement
            self.addArgChecks(
                body, func.args
            )  # adding pre-check for arguments that dereference a pointer
            self.addPrefixChecks(body, function, func.args)
            body.append(C.statement(func2statement))
            self.addChecks(body, function, name)
        body.append(C.statement("return 0"))
        self.file.code.append(body)

    def addArgChecks(self, body, args):
        argindex = 0
        for param in args:
            if (
                param.value.startswith("*") and not param.value == "NULL"
            ):  # dereferencing another pointer
                body.append(
                    f'\tif(!{param.value}){{\n\t\tfprintf(stderr, "err");\n\t\texit(0);\t}}'
                )  # adding a check to make sure dereferenced value is not NULL
            argindex += 1

    def addPrefixChecks(self, body, function, args):
        argindex = 0
        for arg in function.mult_args:
            if (not arg.const) and arg.pointers > 1:
                argument_param = args[argindex]
                if not isinstance(argument_param, predefined_arg):
                    continue
                name = args[argindex].value.strip("*").strip("&")
                if name == "NULL":
                    continue
                body.append(
                    f'\tif(!{name}){{\n\t\tfprintf(stderr, "err");\n\t\texit(0);\t}}'
                )
            argindex += 1

    def addChecks(self, body, function, name):
        operator, val = function.ret_status_check
        if operator == "no-check":
            return
        if not val:
            # accounting for if(!val) or simple if(val) case
            operator = operator if operator else ""
            body.append(
                f'\tif({operator}{name}){{\n\t\tfprintf(stderr, "err");\n\t\texit(0);\t}}'
            )
        else:
            variable_name = name
            if operator == "<":
                variable_name = "(int)" + variable_name
            body.append(
                f'\tif({variable_name} {operator} {val}){{\n\t\tfprintf(stderr, "err");\n\t\texit(0);\t}}'
            )

    """Defines the constant variables in the file """

    def defineConstants(self, body):
        for var in self.sequence.hardCodedVariablesUsed:
            h = self.sequence.hardCodedVariablesUsed[var]
            body.append(C.line(h[2] + " " + h[0] + " = " + h[1] + ";"))
        body.append("")

    """Declares and initializes the variables specifically defined for a function call"""

    def buildFuncVariables(self, body):
        variableList = self.sequence.variablesToInitialize
        for var in variableList:
            argCounter = 0
            for variable in variableList[var]:
                if variable[1] is None:
                    buffer_types = ["char*", "uint8_t*", "void*", "Bytef*"]
                    if any(buf in variable[0] for buf in buffer_types):
                        name = variable[2]
                        decl = f"{variable[0]} {name}[256];\n"  # If reading from filename, set a buffer size of 256
                        if self.read_from_buffer:
                            decl = f"{variable[0]} {name}[size+1];\n"  # If reading from buffer, set the size to size of read-in buffer
                        mem = f'\tsprintf({name}, "/tmp/{str("".join(random.choices(string.ascii_lowercase + string.digits, k=5)))}");'
                        varInitialization = decl + mem
                    elif variable[0] not in self.type_to_val:
                        name = variable[2]
                        decl = f"{variable[0]} {name};\n"
                        mem = f"\tmemset(&{name}, 0, sizeof({name}));\n"
                        varInitialization = decl + mem
                    else:
                        if variable[0] == "void":
                            varInitialization = variable[0] + " " + variable[2] + ";"
                        else:
                            varInitialization = (
                                variable[0]
                                + " "
                                + variable[2]
                                + " = "
                                + self.getVal(variable[0])
                                + ";"
                            )
                    body.append(C.line(varInitialization))
                else:
                    varInitialization = variable[1]
                    body.append(C.line(varInitialization))
                argCounter += 1

    def addReadFromBuffer(self, body):
        body.append(
            """\tFILE *f;
    char *fuzzData = NULL;
    long size;

    if(argc < 2)
        exit(0);

    f = fopen(argv[1], "rb");
    if(f == NULL)
        exit(0);

    fseek(f, 0, SEEK_END);

    size = ftell(f);
    rewind(f);

    if(size < 1) 
        exit(0);

    fuzzData = (char*)malloc((size_t)size+1);
    if(fuzzData == NULL)
        exit(0);

    if(fread(fuzzData, (size_t)size, 1, f) != 1)
        exit(0);
    fuzzData[size] = \'\\0\';"""
        )

    def passFileArg(self, body):
        body.append("   char *fuzzData = argv[1];")

    """Returns a "dummy" value to set a variable to"""

    def getVal(self, arg):
        if arg in self.type_to_val:
            return self.type_to_val[arg]
        return "NULL"


class Dependency:
    def __init__(
        self,
        otherfunctionName,
        currFunctionIndex,
        otherFunctionIndex,
        objectName,
        funcName,
        typeCode,
    ):
        self.otherfunctionName = otherfunctionName
        self.currFunctionIndex = currFunctionIndex
        self.otherFunctionIndex = otherFunctionIndex
        self.objectName = objectName
        self.funcName = funcName
        self.typeCode = typeCode

    def __str__(self):
        return f"""Function Name: {self.otherfunctionName},Current Function's Argument #: {self.currFunctionIndex}, Other Function's Argument #: {self.otherFunctionIndex}, Class Object Name: {self.objectName}, Class Object Function: {self.funcName}, Dependency Code: {self.typeCode}"""


"""Provides the functionality for building the dependencies the algorithm is based on"""


class BuildDependencies:
    def __init__(self, functions, compatibility):
        self.functions = functions
        self.compatibility = compatibility

    def buildDependencies(self):
        self.buildAuxiliaryDependencies()
        self.buildSetupDependencies()
        self.buildProcessingDependencies()

    def buildAuxiliaryDependencies(self):
        for function in self.functions.auxiliaryFunctions:
            func = self.functions.auxiliaryFunctions[function]
            for posterior_func in self.functions.setupFunctions:
                posterior_func = self.functions.setupFunctions[posterior_func]
                self.addDependencies(func, posterior_func)
            for posterior_func in self.functions.processingFunctions:
                posterior_func = self.functions.processingFunctions[posterior_func]
                self.addDependencies(func, posterior_func)

    def buildSetupDependencies(self):
        for function in self.functions.setupFunctions:
            func = self.functions.setupFunctions[function]
            for posterior_func in self.functions.setupFunctions:
                posterior_func = self.functions.setupFunctions[posterior_func]
                if func.name != posterior_func.name:
                    self.addDependencies(func, posterior_func)
            for posterior_func in self.functions.processingFunctions:
                posterior_func = self.functions.processingFunctions[posterior_func]
                self.addDependencies(func, posterior_func)

    def buildProcessingDependencies(self):
        for function in self.functions.processingFunctions:
            func = self.functions.processingFunctions[function]
            for posterior_func in self.functions.processingFunctions:
                posterior_func = self.functions.processingFunctions[posterior_func]
                if func.name != posterior_func.name:
                    self.addDependencies(func, posterior_func)
            for posterior_func in self.functions.setupFunctions:
                posterior_func = self.functions.setupFunctions[posterior_func]
                self.addDependencies(func, posterior_func)

    def buildTargetDependencies(self, target_func):
        target_function = self.functions.getFunction(target_func)
        keep_functions = set()
        keep_functions.add(target_function.name)
        function_queue = [target_function]
        while len(function_queue):
            curr_func = function_queue.pop(0)
            for rev_dep in curr_func.reverseDependencies:
                if rev_dep.otherfunctionName not in keep_functions:
                    keep_functions.add(rev_dep.otherfunctionName)
                    function_queue.append(
                        self.functions.getFunction(rev_dep.otherfunctionName)
                    )

        function_queue = [target_function]
        while len(function_queue):
            curr_func = function_queue.pop(0)
            for dep in curr_func.dependencies:
                if dep.otherfunctionName not in keep_functions:
                    keep_functions.add(dep.otherfunctionName)
                    function_queue.append(
                        self.functions.getFunction(dep.otherfunctionName)
                    )
                    for rev_dep in self.functions.getFunction(
                        dep.otherfunctionName
                    ).reverseDependencies:
                        keep_functions.add(rev_dep.otherfunctionName)

        for func in self.functions.getAllFunctions():
            if func.name not in keep_functions and not func.category == "init":
                self.functions.removeFunction(func.name)
        return self.functions

    def addDependencies(self, func, posterior_func):
        # add both ways mean we add both a dependency and a reverse dependency for the given function.
        # We toggle this off to account for the rare case in which we want to call a processing function before a setup function while we're determining setup routines.
        addBothWays = True
        if posterior_func.category == "setup" and func.category == "processing":
            addBothWays = False
        post_arg_index = 0
        for post_arg in posterior_func.mult_args:
            if self.compatibility.check_type_compatibility(
                post_arg, func.mult_ret, "dummy", False
            ):
                if addBothWays:
                    func.addDependency(
                        Dependency(
                            posterior_func.name, post_arg_index, -1, None, None, 2
                        )
                    )
                posterior_func.addReverseDependency(
                    Dependency(func.name, -1, post_arg_index, None, None, 2)
                )
            arg_index = 0
            for arg in func.mult_args:
                if self.compatibility.check_function_arg_compatibility(
                    arg, post_arg, "dummy", True
                ):
                    if addBothWays:
                        func.addDependency(
                            Dependency(
                                posterior_func.name,
                                post_arg_index,
                                arg_index,
                                None,
                                None,
                                3,
                            )
                        )
                    posterior_func.addReverseDependency(
                        Dependency(func.name, arg_index, post_arg_index, None, None, 3)
                    )
                arg_index += 1
            post_arg_index += 1


class CompileHarness:
    def __init__(
        self,
        input_dir,
        output_dir,
        functions,
        hardcodedVars,
        includes,
        read_from_buffer,
        debug,
        compatibility,
        allow_stderr,
        target_func,
        execute_static_version,
        allow_lincov,
        add_define_to_harness,
    ):
        # constructor arguments
        self.input_dir = input_dir
        self.output_dir = output_dir
        self.functions = functions
        self.hardcodedVars = hardcodedVars
        self.includes = includes
        self.read_from_buffer = read_from_buffer
        self.debug = debug
        self.compatibility = compatibility
        self.allow_stderr = allow_stderr
        self.target_func = target_func
        self.execute_static_version = execute_static_version
        self.allow_lincov = allow_lincov
        self.add_define_to_harness = add_define_to_harness

        # initializing other useful data
        self.successfulSequences = []
        self.routineSequences = []
        self.currIterSuccesses = []  # list to temporarily hold successful harnesses before they're optimized
        self.success = 0
        self.currIterSequences = {}
        self.failed = 0
        self.maxTuplesCaptured = 0
        self.globalBitmap = set()
        self.func_targets = 0
        self.targetSequences = []

        # stat tracking
        self.currTime = time.time()
        self.minute = 0
        self.totalFunctions = set()
        self.failedComp = 0
        self.failedCrash = 0
        self.failedCov = 0
        if debug:
            open(f"{self.output_dir}/debug-info/log_successful.txt", "w")
            open(f"{self.output_dir}/debug-info/log_failed.txt", "w")
            open(f"{self.output_dir}/debug-info/log_setup_routines.txt", "w")

    def checkSequence(self, sequence):
        newHarness = ConvertToC(
            sequence,
            self.includes,
            self.hardcodedVars,
            self.functions,
            self.read_from_buffer,
            self.compatibility,
            self.add_define_to_harness,
        )
        currentHarness = open(f"{self.output_dir}/gen/harness.c", "w")
        convertedHarness = str(newHarness.Convert())
        sequence.cCode = convertedHarness
        currentHarness.write(convertedHarness)
        currentHarness.close()

        # stat tracking
        newTime = time.time()
        if (newTime - self.currTime) / 60 > self.minute:
            statFile = open(f"{self.output_dir}/debug-info/log_stats", "a")
            statFile.write(
                f"{self.minute}, {self.success + self.failedComp + self.failedCov + self.failedCrash}, {self.success}, {self.failedComp}, {self.failedCov}, {self.failedCrash}, {len(self.globalBitmap)}, {len(self.totalFunctions)}\n"
            )
            statFile.close()
            self.minute += 1
        retval = self.compileHarness(sequence)
        return retval

    # there are some cases where the behavior of the library under test differs depending on if it is compiled statically or dynamically. This functionality just compiles the harness statically and checks if it crashes on any inputs
    def compileHarnessStatic(self, sequence):
        proc = subprocess.run(
            f"cd {self.input_dir} && OUT={self.output_dir}/gen make harness_static",
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            shell=True,
        )
        subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
        if not proc.returncode:
            seeds = os.listdir(f"{self.input_dir}/seeds_validcp")
            invalidSeeds = os.listdir(f"{self.input_dir}/seeds_invalidcp")
            for seed in seeds:
                try:
                    proc = subprocess.run(
                        f"cd {self.input_dir} && OUT={self.output_dir}/gen SEED={self.input_dir}/seeds_validcp/{seed} make showmap_static",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        shell=True,
                        timeout=5,
                    )
                    subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
                    shutil.copytree(
                        f"{self.input_dir}/seeds_valid",
                        f"{self.input_dir}/seeds_validcp",
                        dirs_exist_ok=True,
                    )
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: crashed on file: {seed} err - {proc.stdout}\n",
                        )
                except UnicodeDecodeError:
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: crashed on file: {seed} err - {proc.stdout}\n",
                        )
                except subprocess.CalledProcessError:
                    # catch exception where we terminate OGHarn while a subprocess is running
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: process called error: {seed} err - {proc.stdout}\n",
                        )
                    continue
                except subprocess.TimeoutExpired:
                    self.failedCrash += 1
                    return 1, "Process timed out\n"
            for seed in invalidSeeds:
                try:
                    proc = subprocess.run(
                        f"cd {self.input_dir} && OUT={self.output_dir}/gen SEED={self.input_dir}/seeds_invalidcp/{seed} make showmap_static",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        shell=True,
                        timeout=5,
                    )
                    subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
                    shutil.copytree(
                        f"{self.input_dir}/seeds_invalid",
                        f"{self.input_dir}/seeds_invalidcp",
                        dirs_exist_ok=True,
                    )
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: crashed on file: {seed} err- {proc.stdout}\n",
                        )
                except UnicodeDecodeError:
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: crashed on file: {seed} err - {proc.stdout}\n",
                        )
                    continue
                except subprocess.CalledProcessError:
                    # catch exception where we terminate OGHarn while a subprocess is running
                    if proc.returncode:
                        self.failedCrash += 1
                        return (
                            proc.returncode,
                            f"Static Execution: process called error: {seed} err - {proc.stdout}\n",
                        )
                    continue
                except subprocess.TimeoutExpired:
                    self.failedCrash += 1
                    return 1, "Process timed out\n"
            return 0, ""
        else:
            return 1, "Static Compilation: " + proc.stderr

    def compileHarness(self, sequence):
        if self.execute_static_version:
            exit_code, result = self.compileHarnessStatic(sequence)
            if exit_code:
                return result
        proc = subprocess.run(
            f"cd {self.input_dir} && OUT={self.output_dir}/gen make harness",
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            shell=True,
        )
        subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
        if not proc.returncode:
            totalBitmap = set()
            seeds = os.listdir(f"{self.input_dir}/seeds_validcp")
            invalidSeeds = os.listdir(f"{self.input_dir}/seeds_invalidcp")
            seedMaps = []
            unique_cov = False
            const_increase_amount = -1
            const_increase = True
            for seed in seeds:
                try:
                    proc = subprocess.run(
                        f"cd {self.input_dir} && OUT={self.output_dir}/gen SEED={self.input_dir}/seeds_validcp/{seed} make showmap_qasan",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        shell=True,
                        timeout=5,
                    )
                    subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
                    shutil.copytree(
                        f"{self.input_dir}/seeds_valid",
                        f"{self.input_dir}/seeds_validcp",
                        dirs_exist_ok=True,
                    )
                    if proc.returncode:
                        self.failedCrash += 1
                        return f"crashed on file: {seed} err - {proc.stdout}\n"
                    if (not len(proc.stderr)) or self.allow_stderr:
                        currBitmap = self.getBitmap(
                            open(f"{self.output_dir}/gen/tempfile", "r")
                        )
                        # only need to check if we're gaining unique coverage if no other seed inputs have demonstrated that.
                        if seed in sequence.seedCov:
                            if const_increase_amount < 0:
                                const_increase_amount = len(
                                    currBitmap.difference(sequence.seedCov[seed])
                                )
                            if (
                                len(currBitmap.difference(sequence.seedCov[seed]))
                                != const_increase_amount
                            ):
                                const_increase = False
                        sequence.seedCov[seed] = currBitmap
                        if not unique_cov:
                            unique_cov = unique_cov or any(
                                [len(currBitmap ^ bmap) > 5 for bmap in seedMaps]
                            )
                            seedMaps.append(currBitmap)
                        totalBitmap = totalBitmap.union(currBitmap)
                except UnicodeDecodeError:
                    if proc.returncode:
                        self.failedCrash += 1
                        return f"crashed on file: {seed} err - {proc.stdout}\n"
                    # If the standard error spits out some random bytes a decoding exception can occur. If we don't care about the standard error then we leave this
                    if self.allow_stderr:
                        currBitmap = self.getBitmap(
                            open(f"{self.output_dir}/gen/tempfile", "r")
                        )
                        if seed in sequence.seedCov:
                            if const_increase_amount < 0:
                                const_increase_amount = len(
                                    currBitmap.difference(sequence.seedCov[seed])
                                )
                            if (
                                len(currBitmap.difference(sequence.seedCov[seed]))
                                != const_increase_amount
                            ):
                                const_increase = False
                        sequence.seedCov[seed] = currBitmap
                        if not unique_cov:
                            unique_cov = unique_cov or any(
                                [len(currBitmap ^ bmap) > 5 for bmap in seedMaps]
                            )
                            seedMaps.append(currBitmap)
                        totalBitmap = totalBitmap.union(currBitmap)
                    shutil.copytree(
                        f"{self.input_dir}/seeds_valid",
                        f"{self.input_dir}/seeds_validcp",
                        dirs_exist_ok=True,
                    )
                    continue
                except subprocess.CalledProcessError:
                    if proc.returncode:
                        self.failedCrash += 1
                        return f"crashed on file: {seed} err - {proc.stdout}\n"
                    # catch exception where we terminate OGHarn while a subprocess is running
                    continue
                except subprocess.TimeoutExpired:
                    self.failedCrash += 1
                    return "Process timed out\n"
            if not unique_cov and sequence.setupLen:
                self.failedCov += 1
                return "no unique coverage observed between seeds\n"
            if (const_increase and sequence.setupLen) and not self.allow_lincov:
                self.failedCov += 1
                return "constant coverage increase between seeds\n"
            uninteresting_cov = True
            for seed in invalidSeeds:
                try:
                    proc = subprocess.run(
                        f"cd {self.input_dir} && OUT={self.output_dir}/gen SEED={self.input_dir}/seeds_invalidcp/{seed} make showmap",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        shell=True,
                        timeout=5,
                    )
                    subprocess.run(f"cd {os.getcwd()}", text=True, shell=True)
                    shutil.copytree(
                        f"{self.input_dir}/seeds_invalid",
                        f"{self.input_dir}/seeds_invalidcp",
                        dirs_exist_ok=True,
                    )
                    if proc.returncode:
                        self.failedCrash += 1
                        return f"crashed on file: {seed} err- {proc.stdout}\n"
                    currBitmap = self.getBitmap(
                        open(f"{self.output_dir}/gen/tempfile", "r")
                    )
                    if not len(totalBitmap.intersection(currBitmap)) == len(
                        totalBitmap
                    ):
                        uninteresting_cov = False
                except UnicodeDecodeError:
                    if proc.returncode:
                        self.failedCrash += 1
                        return f"crashed on file: {seed} err - {proc.stdout}\n"
                    shutil.copytree(
                        f"{self.input_dir}/seeds_invalid",
                        f"{self.input_dir}/seeds_invalidcp",
                        dirs_exist_ok=True,
                    )
                    continue
                except subprocess.CalledProcessError:
                    # catch exception where we terminate OGHarn while a subprocess is running
                    continue
                except subprocess.TimeoutExpired:
                    self.failedCrash += 1
                    return "Process timed out\n"
            if uninteresting_cov and "IGNORE_COV" not in os.environ:
                if sequence.setupLen:
                    self.failedCov += 1
                    return "invalid seeds offer no coverage difference\n"
            sequence.uninteresting_setup = uninteresting_cov or (not unique_cov)
            return totalBitmap
        else:
            self.failedComp += 1
            return proc.stderr

    def getBitmap(self, file):
        bmap = set()
        for line in file:
            bmap.add(line.split(":")[0])
        return bmap

    def updateFailedFiles(self, failure_message, cCode):
        self.failed += 1
        if self.debug:
            failedFiles = open(f"{self.output_dir}/debug-info/log_failed.txt", "a")
            failedFiles.write("File #" + str(self.failed) + "\n")
            failedFiles.write(failure_message)
            failedFiles.write(cCode + "\n")
            failedFiles.close()

    def updateSuccessfulFiles(self, effectiveness, cCode):
        successfulFiles = open(f"{self.output_dir}/debug-info/log_successful.txt", "a")
        successfulFiles.write(f"Unique Edges Captured: {str(effectiveness)}\n")
        successfulFiles.write(cCode + "\n")
        successfulFiles.close()

    def updateRoutineFiles(self, effectiveness, cCode):
        routineFile = open(f"{self.output_dir}/debug-info/log_setup_routines.txt", "a")
        routineFile.write("File #" + str(self.success) + "\n")
        routineFile.write(f"Unique Edges Captured: {str(effectiveness)}\n")
        routineFile.write(cCode + "\n")
        routineFile.close()

    def updateDebugLogs(self, localsequence):
        if localsequence.fuzzDataUsed:
            self.successfulSequences.append(localsequence)
            self.maxTuplesCaptured = max(
                self.maxTuplesCaptured, localsequence.effectiveness
            )
            self.success += 1
            if not self.target_func:
                sys.stdout.write(f"updated size of minimized corpus: {self.success}\r")
                sys.stdout.flush()
            elif localsequence.func_targeted:
                self.func_targets += 1
                sys.stdout.write(
                    f"updated size of minimized corpus that targets function: {self.success}\r"
                )
                sys.stdout.flush()
                self.targetSequences.append(localsequence)
            if self.debug:
                self.updateSuccessfulFiles(
                    localsequence.effectiveness, localsequence.cCode
                )
                self.updateTargetFiles(localsequence.effectiveness, localsequence.cCode)

    def finalizeRoutineLogs(self, localsequence):
        if localsequence.fuzzDataUsed:
            # self.routineSequences.append(localsequence)
            self.maxTuplesCaptured = max(
                self.maxTuplesCaptured, localsequence.effectiveness
            )
            self.success += 1
            if not self.target_func:
                sys.stdout.write(
                    f"minimized setup routine corpus size: {self.success} \r"
                )
                sys.stdout.flush()
            elif localsequence.func_targeted:
                self.func_targets += 1
                sys.stdout.write(
                    f"minimized setup routine with target corpus size: {self.func_targets} \r"
                )
                sys.stdout.flush()
                self.targetSequences.append(localsequence)
            if self.debug:
                self.updateRoutineFiles(
                    localsequence.effectiveness, localsequence.cCode
                )

    def updateRoutineLogs(self, localsequence):
        if localsequence.fuzzDataUsed:
            self.routineSequences.append(localsequence)
            self.maxTuplesCaptured = max(
                self.maxTuplesCaptured, localsequence.effectiveness
            )
            if not self.target_func:
                sys.stdout.write(
                    f"successful harnesses generated: {len(self.routineSequences)} \r"
                )
                sys.stdout.flush()
            elif localsequence.func_targeted:
                if localsequence.uninteresting_setup:
                    sys.stdout.write(
                        "Target does not gain interesting coverage, further exploration required\r"
                    )
                    sys.stdout.flush()
                else:
                    sys.stdout.write(
                        f"func successfully targeted {len(self.routineSequences)} time(s)\r"
                    )
                    sys.stdout.flush()
                    self.targetSequences.append(localsequence)
            if self.debug:
                self.updateRoutineFiles(
                    localsequence.effectiveness, localsequence.cCode
                )
                self.updateSuccessfulFiles(
                    localsequence.effectiveness, localsequence.cCode
                )
                self.updateTargetFiles(localsequence.effectiveness, localsequence.cCode)

    def updateTargetFiles(self, effectiveness, cCode):
        if self.targetSequences:
            successfulFiles = open(
                f"{self.output_dir}/debug-info/log_target_func.txt", "a"
            )
            successfulFiles.write(f"Unique Edges Captured: {str(effectiveness)}\n")
            successfulFiles.write(cCode + "\n")
            successfulFiles.close()

    def updateIterativeLogs(self, localsequence):
        if localsequence.fuzzDataUsed:
            self.maxTuplesCaptured = max(
                self.maxTuplesCaptured, localsequence.effectiveness
            )
            self.currIterSuccesses.append(localsequence)
            if not self.target_func:
                sys.stdout.write(
                    f"successful harnesses generated in current iteration: {len(self.currIterSuccesses)} \r"
                )
                sys.stdout.flush()
            elif localsequence.func_targeted:
                self.currIterSuccesses.append(localsequence)
                sys.stdout.write(
                    f"func successfully targeted in current iteration {len(self.currIterSuccesses)} time(s) \r"
                )
                sys.stdout.flush()

    def sumRoutineLog(self):
        if self.debug:
            routineFile = open(
                f"{self.output_dir}/debug-info/log_setup_routines.txt", "a"
            )
            routineFile.write(f"Max edges captured = {self.maxTuplesCaptured}")
            routineFile.close()
