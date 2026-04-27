#!/usr/bin/env python3

import binary_bridge
from binary_bridge import ghidra_bridge
import engine
import harness_builder
import os
import sys
import time
import signal
import yaml
from copy import deepcopy
import shutil
import argparse
import pathlib
import subprocess
import random
import logging
from rich.logging import RichHandler
from ghydra.client.http_client import GhidraHTTPClient
from harness_feedback import HarnessFeedback

log = logging.getLogger(__name__)

class _TimeBudget:
    """Cooperative time budget. Checkpoints call expired() at recursion boundaries."""
    def __init__(self, seconds: float | None):
        self.budget = seconds
        self.start = time.monotonic()

    @property
    def expired(self) -> bool:
        return self.budget is not None and (time.monotonic() - self.start) > self.budget

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start

    @property
    def remaining(self) -> float | None:
        if self.budget is None:
            return None
        return max(0.0, self.budget - self.elapsed)

_finalizing = False


# Dumps all dependencies between functions for debugging purposes
def dump_dependencies(api_funcs):
    dependency_dump = open(
        f"{output_dir}/debug-info/log_potential_dependencies.txt", "w"
    )
    for api_func in api_funcs.getAllFunctions():
        dependency_dump.write(f"Function: {api_func.name}\n")
        for dep in api_func.dependencies:
            dependency_dump.write(f"{dep}\n")
        dependency_dump.write("\n")
    dependency_dump.close()


# Dumps all relevant data in terms of function definitions, aliases, etc.
def dump_definitions(functions, macros, enums, function_pointers, aliases, compatible):
    function_dump = open(f"{output_dir}/debug-info/log_ghidra.txt", "w")

    function_dump.write("\nAuxiliary Functions:\n")
    for api_func in functions.auxiliaryFunctions:
        api_func = functions.auxiliaryFunctions[api_func]
        function_dump.write(
            f"{api_func.mult_ret.base_type + ('*' * api_func.mult_ret.pointers)} {api_func.name}\
({[arg.base_type + ('*' * arg.pointers) for arg in api_func.mult_args]})\
Status Check(operator: {api_func.ret_status_check[0]}, value: {api_func.ret_status_check[1]})\n"
        )

    function_dump.write("\nSetup Functions:\n")
    for api_func in functions.setupFunctions:
        api_func = functions.setupFunctions[api_func]
        function_dump.write(
            f"{api_func.mult_ret.base_type + ('*' * api_func.mult_ret.pointers)} {api_func.name}\
({[arg.base_type + ('*' * arg.pointers) for arg in api_func.mult_args]})\
Status Check(operator: {api_func.ret_status_check[0]}, value: {api_func.ret_status_check[1]})\n"
        )

    function_dump.write("\nProcessing Functions:\n")
    for api_func in functions.processingFunctions:
        api_func = functions.processingFunctions[api_func]
        function_dump.write(
            f"{api_func.mult_ret.base_type + ('*' * api_func.mult_ret.pointers)} {api_func.name}\
({[arg.base_type + ('*' * arg.pointers) for arg in api_func.mult_args]})\
Status Check(operator: {api_func.ret_status_check[0]}, value: {api_func.ret_status_check[1]})\n"
        )

    function_dump.write("\nMacros:\n")
    for macro in macros:
        function_dump.write(f"{macro}\n")

    function_dump.write("\nEnums:\n")
    for enum in enums:
        function_dump.write(f"enum: {enum}\n")
        for val in enums[enum]:
            function_dump.write(f"\t{val}\n")

    function_dump.write("\nFunction Pointers:\n")
    for fp in function_pointers:
        func_def = function_pointers[fp]
        func_res = engine.ResolvedType()
        func_res = compatible.init_mult_type(func_def.call_result_type, func_res)
        func_params = []
        for param in func_def.parameter_types:
            mult_type = engine.ResolvedType()
            mult_type = compatible.init_mult_type(param, mult_type)
            func_params.append(mult_type)

        function_dump.write(
            f"{func_res.base_type + ('*' * func_res.pointers)} {fp}({[arg.base_type + ('*' * arg.pointers) for arg in func_params]})\n"
        )

    function_dump.write("\nTypedef Aliases:\n")
    for alias_name in aliases:
        function_dump.write(f"alias: {alias_name}\n")
        for alias in aliases[alias_name]:
            if isinstance(alias, str):
                function_dump.write(f"\t{alias}\n")
            else:
                arg = engine.ResolvedType()
                arg = compatible.init_mult_type(alias, arg)
                function_dump.write(f"\t{arg.base_type + ('*' * arg.pointers)}\n")


def handle_interrupt(sig, frame):
    log.info(
        f"\nSignal {sig} received. Finalizing harness corpus."
    )
    time.sleep(2)
    _safe_finalize(reason=f"signal {sig}")
    os._exit(0)


def _safe_finalize(reason: str) -> None:
    global _finalizing
    if _finalizing:
        return
    _finalizing = True
    log.info(f"Finalizing: {reason} (elapsed {budget.elapsed:.0f}s)")
    try:
        exit_routine()
    except Exception as e:
        log.warning(f"exit_routine raised during finalize: {e}")


def exit_routine():
    compiler.globalBitmap = set()  # resetting bitmap for edge optimization
    if not args.target_func:
        if len(compiler.successfulSequences):
            final_sequences = (
                compiler.successfulSequences
                + compiler.currIterSuccesses
                + compiler.routineSequences
            )
        else:
            final_sequences = compiler.routineSequences + compiler.currIterSuccesses
    else:
        final_sequences = compiler.targetSequences + compiler.currIterSuccesses

    bestSequences = getBestHarnesses(
        compiler, final_sequences, float("inf"), final_corp=True
    )

    if not os.path.exists(f"{output_dir}/final-harnesses/"):
        os.mkdir(f"{output_dir}/final-harnesses/")
    if not os.path.exists(f"{output_dir}/final-harnesses/bin"):
        os.mkdir(f"{output_dir}/final-harnesses/bin")
    if not os.path.exists(f"{output_dir}/final-harnesses/src"):
        os.mkdir(f"{output_dir}/final-harnesses/src")
    harnessCount = 0
    for harness in bestSequences:
        harnessCount += 1
        currFile = open(
            f"{output_dir}/final-harnesses/src/harness{harnessCount}:{harness.effectiveness}-new-tuples.c",
            "w",
        )
        harnessFile = open(f"{output_dir}/gen/harness.c", "w")
        currFile.write(harness.cCode)
        harnessFile.write(harness.cCode)
        currFile.close()
        harnessFile.close()
        # storing binaries
        subprocess.run(
            f"cd {input_dir} && OUT={output_dir}/gen make harness",
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            shell=True,
        )
        subprocess.run(
            f"mv {output_dir}/gen/harness.out {output_dir}/final-harnesses/bin/harness{harnessCount}.out",
            text=True,
            shell=True,
        )
        compiler.globalBitmap = compiler.globalBitmap.union(harness.bitmap)

    fstr = f"Total coverage captured between {harnessCount} files in {output_dir}/final-harnesses: {len(compiler.globalBitmap)}\n"
    os.write(sys.stdout.fileno(), b"DONE!\n")
    os.write(sys.stdout.fileno(), bytes(fstr, "utf-8"))
    if debug:
        harnessed_function_feedback = open(
            f"{output_dir}/debug-info/log_harnessed_funcs.txt", "w"
        )
        harnessed_function_feedback.write("Unsuccessfully Harnessed Functions\n")
        for unharnessed_func in functions.getAllFunctions():
            if unharnessed_func.name not in argBuilder.harnessed_funcs:
                harnessed_function_feedback.write(f"{unharnessed_func.name}\n")
        harnessed_function_feedback.write("\nSuccessfully Harnessed Functions\n")
        for function in argBuilder.harnessed_funcs:
            harnessed_function_feedback.write(f"{function}\n")

    if os.path.exists(f"{input_dir}/seeds_validcp"):
        shutil.rmtree(f"{input_dir}/seeds_validcp")
    if os.path.exists(f"{input_dir}/seeds_invalidcp"):
        shutil.rmtree(f"{input_dir}/seeds_invalidcp")


def getBestHarnesses(compiler, heap, limit, final_corp=False):
    harnessesToGenerate = []
    currBitmap = compiler.globalBitmap.copy()
    count = 0
    totalHeap = len(heap)
    while count < min(totalHeap, limit):
        diff_dict = {}  # dict that maps diff/coverage gain to list of sequences
        for sequence in heap:
            if sequence.uninteresting_setup:
                if final_corp:
                    continue  # ignore non input-dependent harnesses in final set
                else:
                    diff_dict.setdefault(1, []).append(sequence)
                    continue  # group all sequences with non-unique behavior together
            currDiff = len(sequence.bitmap.difference(currBitmap))
            diff_dict.setdefault(currDiff, []).append(sequence)
        if not len(diff_dict.keys()):
            log.warning("No harnesses with input-dependent coverage found")
            return heap
        max_diff = max(diff_dict.keys())
        if max_diff > 0:
            strongest_sequences = diff_dict[max_diff]
            if (
                len(strongest_sequences) == totalHeap
            ):  # no sequences fully stand out, so just return a subset of them rather than just one
                for seq in (
                    strongest_sequences
                ):  # prioritize harnesses that use size arguments
                    if seq.uses_size_arg:
                        seq.effectiveness = max_diff
                        harnessesToGenerate.append(seq)
                if len(harnessesToGenerate):
                    return harnessesToGenerate
                for seq in random.sample(strongest_sequences, min(totalHeap, 5)):
                    seq.effectiveness = max_diff
                    harnessesToGenerate.append(seq)
                return harnessesToGenerate
            seq_to_add = strongest_sequences[0]
            for seq in strongest_sequences:
                for arg in seq.sequenceMembers[
                    -1
                ].args:  # if the latest function call in the sequence does something with size, prioritize it more
                    if "size" in arg.value:
                        seq_to_add = seq
                        break
            seq_to_add.effectiveness = max_diff
            harnessesToGenerate.append(seq_to_add)
            currBitmap = currBitmap.union(seq_to_add.bitmap)
        else:
            break
        count += 1
    return harnessesToGenerate


def generateHarnesses(sequence, funcName):
    if budget.expired:
        log.info(f"Time budget expired at depth {sequence.functionCount}, "
            f"halting recursion.")
        _safe_finalize(reason="time budget")
        sys.exit(0)
    else:
        log.info(f"Time elapsed: {budget.elapsed:.0f} / {budget.budget:.0f}s")
    MAX_RETRIES_PER_DEPTH = 1
    global argBuilder
 
    retries = 0
    while retries <= MAX_RETRIES_PER_DEPTH:
        compiler.currIterSuccesses = []
        if sequence.functionCount >= numfuncs:
            return
 
        localSequences = []
        currentFunction = functions.getFunction(funcName)
        prevFunctionName = None
        sequence_functions = [mem.name for mem in sequence.sequenceMembers]
        for func in currentFunction.dependencies:
            if func.otherfunctionName != prevFunctionName:
                compiler.currIterSequences = dict()
            if func.otherfunctionName not in sequence_functions:
                harnesses = argBuilder.buildArguments(deepcopy(sequence), func, set())
                # temporarily store and update harnesses generated before optimization
                for harness in harnesses:
                    compiler.updateIterativeLogs(harness)
                localSequences += harnesses
                prevFunctionName = func.otherfunctionName
 
        # --- FEEDBACK CHECK: before selecting best harnesses ---
        reclassified = feedback.check_and_reclassify()
        if reclassified:
            log.info(
                f"Reclassified {reclassified} at depth "
                f"{sequence.functionCount}, rebuilding and retrying"
            )
            # Rebuild the dependency graph with corrected types
            for func in functions.getAllFunctions():
                func.dependencies = []
                func.reverseDependencies = []
            dependencies = engine.BuildDependencies(functions, compatibility)
            dependencies.buildDependencies()
            retries += 1
 
        # No reclassification needed — proceed normally
        bestHarnesses = getBestHarnesses(compiler, localSequences, 10)
        if len(bestHarnesses):
            print("")
        for harness in bestHarnesses:
            compiler.globalBitmap = compiler.globalBitmap.union(harness.bitmap)
            compiler.updateDebugLogs(harness)
        if len(bestHarnesses):
            print("")
        for harness in bestHarnesses:
            generateHarnesses(harness, harness.sequenceMembers[-1].name)
        return  # done with this depth
 

def analyzeHarness(localsequence, heap, compiler, feedback, worker_id=0):
    check = compiler.checkSequence(localsequence, worker_id)
    if type(check) is set:
        if len(check.difference(compiler.globalBitmap)) > 0:
            localsequence.bitmap = check
            with compiler._lock:
                heap.append(localsequence)
                for func in localsequence.sequenceMembers:
                    compiler.totalFunctions.add(func.name)
                feedback.record_success(localsequence)
            return True
        else:
            with compiler._lock:
                compiler.failedCov += 1
                compiler.updateFailedFiles(
                    """Function gains no additional coverage, likely because of
                outputs to the standard error or caught exceptions\n""",
                    localsequence.cCode,
                )
                feedback.record_failure(localsequence, "no additional coverage")
    else:
        with compiler._lock:
            compiler.updateFailedFiles(check, localsequence.cCode)
            feedback.record_failure(localsequence, check)
    return False


def process_config_file(filename):
    try:
        with open(filename, "r") as file:
            loaded_config = yaml.safe_load(file)
        check_blacklist = loaded_config.get("blacklist")
        blacklist = (
            check_blacklist if check_blacklist and len(check_blacklist) else set()
        )

        preamble_seq = (
            loaded_config.get("preamble_seq") if "preamble_seq" in loaded_config else []
        )

        check_arg_keys = loaded_config.get("arg_keys")
        arg_keys = check_arg_keys if check_arg_keys and len(check_arg_keys) else {}

        add_define_to_harness = (
            loaded_config.get("add_define_to_harness")
            if "add_define_to_harness" in loaded_config
            else ""
        )
    except Exception:
        if filename:
            log.warning("WARNING: Reading of config file failed")
        return set(), "", {}, ""

    return set(blacklist), preamble_seq, arg_keys, add_define_to_harness


def begin_harnessing_target(
    argBuilder, functions, compiler, init_sequences, target_function_name
):
    routine_sequences = []
    uninteresting_sequences = []
    potential_setup = False
    target_function = functions.getFunction(target_function_name)
    if target_function:
        potential_setup = len(target_function.fuzz_args) > 0
    if len(preamble_seq) != 0:
        preamble_harnesses = call_preamble_sequence(preamble_seq)
        if not len(preamble_harnesses):
            print("WARNING: Preamble sequence had no successful invocations")
        else:
            print(
                f"Preamble sequence had {len(preamble_harnesses)} successful invocation(s)"
            )
            init_sequences = preamble_harnesses

    # if targeted function is not a potential setup routine, then just move on
    if not potential_setup:
        print(
            "Targeted function does not potentially consume fuzzer-generated data. Beginning to explore other setup routines"
        )
        begin_harnessing(argBuilder, functions, compiler, init_sequences)
        return

    if len(preamble_seq) != 0:
        preamble_harnesses = call_preamble_sequence(preamble_seq)
        if not len(preamble_harnesses):
            print("WARNING: Preamble sequence had no successful invocations")
        else:
            print(
                f"Preamble sequence had {len(preamble_harnesses)} successful invocation(s)"
            )
            init_sequences = preamble_harnesses

    # looping through the different restriction values
    for i in range(1, 4):
        if len(routine_sequences):
            break  # once we're able to successfully call the target function, move on
        argBuilder.current_setup_restrictions = i
        for seq in init_sequences:
            if len(routine_sequences) and args.fast_mode:
                break
            compiler.currIterSequences = dict()
            currSequences = argBuilder.buildSetupFunction(
                deepcopy(seq), target_function_name, set()
            )
            for s in currSequences:
                if s.uninteresting_setup:
                    uninteresting_sequences.append(s)
                else:
                    routine_sequences.append(s)
                    compiler.updateRoutineLogs(s)

    if not len(routine_sequences) and len(uninteresting_sequences):
        routine_sequences = uninteresting_sequences
        print(
            "function successfully targeted, but had no input-dependent coverage, exploring functions that can be called after this"
        )
    bestSequences = getBestHarnesses(compiler, routine_sequences, float("inf"))
    # resetting target sequences and successful sequences to only contain minimized harness corpus
    compiler.targetSequences = []
    compiler.successfulSequences = []
    open(f"{output_dir}/debug-info/log_setup_routines.txt", "w")
    if len(bestSequences):
        print("")
    for seq in bestSequences:
        compiler.globalBitmap = compiler.globalBitmap.union(seq.bitmap)
        compiler.finalizeRoutineLogs(seq)
    if len(bestSequences):
        print("")
    print("Beginning to explore functions that can be called after target function")

    for seq in bestSequences:
        seq.functionCount = 0
        seq.setupLen = len(seq.sequenceMembers)
        generateHarnesses(seq, seq.sequenceMembers[-1].name)

    # if targeted function is not a potential setup routine, then just move on
    print("Beginning to explore other setup routines")
    begin_harnessing(argBuilder, functions, compiler, init_sequences)


def call_preamble_sequence(preamble_sequences):
    current_sequences = [engine.Sequence()]
    for func in preamble_sequences:
        current_sequences = call_preamble(func, current_sequences)
    return current_sequences


def call_preamble(preamble_func, sequences):
    preamble_harnesses = []
    print(f"calling preamble for {preamble_func}")
    for seq in sequences:
        argBuilder.auxiliary_functions = {}
        currSequences = argBuilder.buildInitFunction(
            deepcopy(seq), preamble_func, set()
        )
        for s in currSequences:
            preamble_harnesses.append(s)
    return preamble_harnesses


def begin_harnessing(argBuilder, functions, compiler, init_sequences):
    argBuilder.current_setup_restrictions = 1
    routine_sequences = []
    uninteresting_setup_routines = []
    if len(preamble_seq) != 0:
        preamble_harnesses = call_preamble_sequence(preamble_seq)
        if not len(preamble_harnesses):
            print("WARNING: Preamble sequence had no successful invocations")
        else:
            print(
                f"Preamble sequence had {len(preamble_harnesses)} successful invocation(s)"
            )
            init_sequences = preamble_harnesses

    # --- Restriction level 1: strict buffer types ---
    for seq in init_sequences:
        argBuilder.auxiliary_functions = {}
        if len(routine_sequences) and args.fast_mode:
            break
        for func in functions.setupFunctions:
            if func in preamble_seq:
                continue
            currSequences = argBuilder.buildSetupFunction(deepcopy(seq), func, set())
            for s in currSequences:
                if s.uninteresting_setup:
                    uninteresting_setup_routines.append(s)
                else:
                    routine_sequences.append(s)
                    compiler.updateRoutineLogs(s)

    # --- Restriction level 2: relaxed (void*) casts ---
    if not compiler.func_targets and not len(routine_sequences):
        log.warning(
            "No successful setup routines detected using strict buffer types, moving onto relaxed types"
        )
        argBuilder.current_setup_restrictions = 2  # change how we want to restrict the injection of fuzzing data, this allows (void*) casts
        for seq in init_sequences:
            argBuilder.auxiliary_functions = {}
            if len(routine_sequences) and args.fast_mode:
                break
            for func in functions.setupFunctions:
                if func in preamble_seq:
                    continue
                currSequences = argBuilder.buildSetupFunction(
                    deepcopy(seq), func, set()
                )
                for s in currSequences:
                    if s.uninteresting_setup:
                        uninteresting_setup_routines.append(s)
                    else:
                        routine_sequences.append(s)
                        compiler.updateRoutineLogs(s)

    # --- Restriction level 3: struct property setting ---
    if not compiler.func_targets and not len(routine_sequences):
        log.warning(
            "No successful setup routines detected using relaxed buffer types, moving onto exploring struct properties"
        )
        argBuilder.current_setup_restrictions = 3  # change how we want to restrict the injection of fuzzing data, this allows struct property setting
        for seq in init_sequences:
            if len(routine_sequences) and args.fast_mode:
                break
            for func in functions.setupFunctions:
                currSequences = argBuilder.buildSetupFunction(
                    deepcopy(seq), func, set()
                )
                for s in currSequences:
                    if s.uninteresting_setup:
                        uninteresting_setup_routines.append(s)
                    else:
                        routine_sequences.append(s)
                        compiler.updateRoutineLogs(s)

            for func in functions.processingFunctions:
                currSequences = argBuilder.buildSetupFunction(
                    deepcopy(seq), func, set()
                )
                for s in currSequences:
                    if s.uninteresting_setup:
                        uninteresting_setup_routines.append(s)
                    else:
                        routine_sequences.append(s)
                        compiler.updateRoutineLogs(s)

    if not len(routine_sequences):
        if not len(uninteresting_setup_routines):
            log.warning("No valid setup routines detected")
            exit()
        else:
            log.warning(
                "No setup routines with input-dependent coverage, further exploring function calls\n"
            )
            routine_sequences = uninteresting_setup_routines

    bestSequences = getBestHarnesses(compiler, routine_sequences, float("inf"))
    if len(bestSequences):
        if not compiler.func_targets:
            open(f"{output_dir}/debug-info/log_setup_routines.txt", "w")
        print("")
        for seq in bestSequences:
            compiler.globalBitmap = compiler.globalBitmap.union(seq.bitmap)
            compiler.finalizeRoutineLogs(seq)
        compiler.sumRoutineLog()
        print("")
        log.info(
            "Finished determining setup routines, moving onto additional function calls"
        )
        for seq in bestSequences:
            seq.functionCount = 0
            seq.setupLen = len(seq.sequenceMembers)
            generateHarnesses(seq, seq.sequenceMembers[-1].name)

    log.info("finished harness generation, beginning edge optimization")
    compiler.currIterSuccesses = []
    exit_routine()


if __name__ == "__main__":
    signal.signal(signal.SIGINT, handle_interrupt)
    signal.signal(signal.SIGTERM, handle_interrupt)
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--help", action="help", help="Show this help message and exit")
    parser.add_argument(
        "--input",
        "-i",
        type=str,
        required=True,
        help="Path to directory housing the user-provided Makefile and both seeds_ dirs.",
    )
    parser.add_argument(
        "--ghidra-file",
        "-g",
        type=str,
        required=True,
        help="Path to file inside open ghidra project.",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host address for Ghidra connector",
    )
    parser.add_argument(
        "--port", type=int, default=8192, help="Port for Ghidra connector"
    )
    parser.add_argument(
        "--timeout", type=int, default=30, help="Timeout for Ghidra connector"
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        required=True,
        help="Path to the output directory where OGHarn's artifacts will be stored.",
    )
    parser.add_argument(
        "--numfuncs",
        "-n",
        type=int,
        required=True,
        help='Maximum functions to call per harness following "data entrypoint" routines.',
    )
    parser.add_argument(
        "--readhow",
        "-r",
        type=str,
        required=True,
        help="buf(b): Via buffer (e.g., foo(char* buffer)).\nfile (p): Via file name/path (e.g., bar(char* filename))\nfile pointer(fp): Via FILE* type.",
    )
    parser.add_argument("--config", "-c", type=str, help="Path to optional config.yaml")
    parser.add_argument(
        "--debug",
        "-d",
        action="store_true",
        help="Report the following information from the harnessing campaign:\n\tFailed harnesses and why they failed.\
                        \n\tSuccessfully-generated harnesses.\n\tInferred function-to-function dependencies.\n\tghidra-found declarations, typedef aliases, function pointers, enums, and macros.\
                        \n\tFunctions that were successfully harnessed.\n\tstatistics of the harness generation campaign.",
    )
    parser.add_argument(
        "--fast_mode",
        "-f",
        action="store_true",
        help="Work faster by disabling exhaustive arg search, keeping only the first-successful one.",
    )
    parser.add_argument(
        "--target_func",
        "-t",
        type=str,
        help="Attempt harnessing to reach only the specified function. Useful for targeted fuzzing.",
    )
    parser.add_argument(
        "--allow_stderr",
        "-as",
        action="store_true",
        help="Keeps harnesses where stderr output seen. Useful if stderr is valid API behavior.",
    )
    parser.add_argument(
        "--allow_lincov",
        "-al",
        action="store_true",
        help="Keeps harnesses with linear codecov deltas. Useful for low input-dependent logic.",
    )
    parser.add_argument(
        "--allow_consts",
        "-ac",
        action="store_true",
        help="Considers const args from one function as potential non-const args for others.",
    )
    parser.add_argument(
        "--allow_deepaux",
        "-ad",
        action="store_true",
        help="Arg resolution via deeper auxiliary sequences. Adds significant cost to harnessing.",
    )
    parser.add_argument(
        "--model",
        "-m",
        type=str,
        required=True,
        help="ollama model to use for function classification.",
    )
    parser.add_argument(
        "--base_url",
        type=str,
        default="http://host.orbstack:11434/v1",
        help="Base URL for the LLM API (Ollama or OpenAI-compatible).",
    )
    parser.add_argument(
        "--max_tokens",
        type=int,
        default=512,
        help="Max amount of API tokens used per function.",
    )
    parser.add_argument(
        "--time_budget",
        type=float,
        default=None,
        required=False,
        help="Wall-clock budget in seconds. Cooperatively halts harness generation "
            "at the next recursion checkpoint once exceeded. Default: unlimited.",
    )
    parser.add_argument(
        "--llm_cache",
        action="store_true",
        help="Cache LLM results in input_dir and use cached results instead of querying LLM if it exists.",
    )
    parser.add_argument(
        "--num_workers",
        type=int,
        default=os.cpu_count(),
        required=False,
        help="Number of parallel workers for harness compilation and evaluation.",
    )
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="Increase verbosity"
    )

    # setting default vals
    # Since we do not know extra headers, we operate solely on these.
    includes = [
        "<stdio.h>",
        "<stdarg.h>",
        "<string.h>",
        "<stdlib.h>",
        "<stdint.h>",
        "<stdbool.h>",
    ]
    fuzzDataType = "CHARACTER_S"
    args = parser.parse_args()
    
    budget = _TimeBudget(args.time_budget)
    log.warning(args.time_budget)
    if args.time_budget is not None:
        log.info(f"Time budget set: {args.time_budget:.0f}s "
                f"(cooperative; SIGTERM is the safety net)")


    # Setup logging
    if args.verbose == 0:
        log_level = logging.WARNING
    elif args.verbose == 1:
        log_level = logging.INFO
    else:
        log_level = logging.DEBUG
    logging.basicConfig(
        level=log_level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(rich_tracebacks=True, markup=True)],
    )

    numfuncs = args.numfuncs
    valid_readhow = args.readhow in ["b", "buf", "f", "file"]
    if not valid_readhow:
        log.critical("readhow argument not valid, exiting.")
        exit()

    read_from_buffer = True if args.readhow in ["b", "buf"] else False
    debug = args.debug
    allow_stderr = args.allow_stderr
    allow_consts = args.allow_consts
    allow_lincov = args.allow_lincov
    allow_complex_aux_sequences = args.allow_deepaux

    blacklist, preamble_seq, arg_keys, add_define_to_harness = process_config_file(
        args.config
    )

    try:
        input_dir = os.path.abspath(args.input)
    except Exception:
        log.critical("WARNING: Failed to find the provided input directory, exiting.")
        exit()

    # get absolute path to output directory relative to to current working directory.
    output_dir = pathlib.Path(args.output).resolve()

    if os.path.isdir(output_dir):
        if (
            os.listdir(output_dir) == ["gen"]
        ):  # if the only thing that exists in the output directory is gen, just get rid of it.
            shutil.rmtree(output_dir)
        else:
            log.warning(
                "The provided output directory already contains artifacts from a previous harness generation trial."
            )
            overwrite = input("Are you sure you want to overwrite this? (y/n)\n")
            if overwrite in ["y", "yes"]:
                shutil.rmtree(output_dir)
            else:
                log.info("Declined to overwrite output directory, exiting.")
                exit()

    # Extract Artifacts from Ghidra
    http_client = GhidraHTTPClient(args.host, args.port, args.timeout)
    connection = binary_bridge.GhidraBridge(http_client)
    connection.load_program(args.ghidra_file)
    function_list, macros, enums, fps, aliases = connection.extractArtifacts()
    log.info("Extracted Artifacts")

    # Analyze Functions with LLM
#    analysis_results: dict = {}
    orchestrator = binary_bridge.TypeOrchestrator(
        base_url=args.base_url, model_id=args.model, max_tokens=args.max_tokens, cache_dir=args.input,
    )

    if not args.llm_cache or not orchestrator.import_llm_cache():
        analysis_order: list[str] = binary_bridge.get_analysis_order(
            connection.all_functions, connection.call_graph
        )
        for func_name in analysis_order:
            try:
                func_ctx = connection.get_function_context(func_name)
#                analysis_results[func_name] = orchestrator.analyze_function(func_ctx)
                if func_name in connection.api_functions:
                    orchestrator.analyze_function(func_ctx)
                else:
                    new_name = orchestrator.rename_function(func_ctx)
                    connection.rename_function(func_name, new_name)
            except RuntimeError as e:
                log.warning(f"Failed to analyze {func_name}: {e}")
        log.info(f"Analyzed {len(orchestrator.functions)} functions with {args.model}")
        orchestrator.export_llm_cache()

#    analysis_results = orchestrator.functions

    # Apply analysis results
    remove_list = []
    for function in function_list:
        analysis_result = orchestrator.functions.get(function.name)
        if analysis_result:
            binary_bridge.apply_analysis_result(function, analysis_result)
        else:
            log.warning(
                f"Missing analysis result for {function.name}. Excluding it from harness generation."
            )
            remove_list.append(function)
    # Remove unanalyzed functions
    for function in remove_list:
        function_list.remove(function)

    comp_str_aliases = {}
    comp_mult_aliases = {}

    os.makedirs(f"{output_dir}/gen")

    # NOTE: CheckCompatibility relies on index from the old index class.
    # This is now replaced by the connector itself.
    # TODO: CheckCompatibility must correctly use connectro instead of index.index.
    compatibility = engine.CheckCompatibility(
        connection, aliases, enums, args.target_func, allow_consts
    )

    functions = engine.APIfunctions()
    compatibility.process_functions(functions, function_list, blacklist)

    compatibility.checkrets(functions.getAllFunctions())

    dependencies = engine.BuildDependencies(functions, compatibility)
    dependencies.buildDependencies()

    if debug:
        os.mkdir(f"{output_dir}/debug-info")
        statFile = open(f"{output_dir}/debug-info/log_stats", "w")
        statFile.write(
            "Minute, Total Harnesses, Successful, Failure on Compilation, Failure on Coverage, Failure on Crash, Total Edges, Total APIs\n"
        )
        statFile.close()
        dump_definitions(functions, macros, enums, fps, aliases, compatibility)
        dump_dependencies(functions)
    log.info("Built dependencies")

    shutil.copytree(
        f"{input_dir}/seeds_valid", f"{input_dir}/seeds_validcp", dirs_exist_ok=True
    )
    shutil.copytree(
        f"{input_dir}/seeds_invalid", f"{input_dir}/seeds_invalidcp", dirs_exist_ok=True
    )

    compiler = engine.CompileHarness(
        input_dir,
        output_dir,
        functions,
        enums,
        includes,
        read_from_buffer,
        debug,
        compatibility,
        allow_stderr,
        args.target_func,
        allow_lincov,
        add_define_to_harness,
        num_workers=args.num_workers,
    )

    feedback = HarnessFeedback(
        orchestrator=orchestrator,
        bridge=connection,
        compatibility=compatibility,
        api_functions=functions,
    )

    argBuilder = harness_builder.Harness_Builder(
        functions,
        enums,
        macros,
        fps,
        compatibility,
        compiler,
        args.target_func,
        arg_keys,
        args.fast_mode,
        allow_complex_aux_sequences,
        feedback,
    )

    init_sequences = [engine.Sequence()]
    if not len(preamble_seq):
        for init_seq in functions.initFunctions():
            emptySeq = engine.Sequence()
            currSeq = argBuilder.buildInitFunction(deepcopy(emptySeq), init_seq, set())
            for s in currSeq:
                init_sequences.append(s)

    log.info("Determined initialization routines, moving onto setup routines")

    if args.target_func:
        begin_harnessing_target(
            argBuilder, functions, compiler, init_sequences, args.target_func
        )
    else:
        begin_harnessing(argBuilder, functions, compiler, init_sequences)
