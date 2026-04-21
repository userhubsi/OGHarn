"""
Harness Feedback Loop
=====================
Tracks per-function success and failure rates across harness compilation and
execution.  When a function's crash rate exceeds a configurable threshold,
calls back the LLM with the decompiled code, inferred extern declaration,
the call sequences that worked around it, and (optionally) cross-reference
call sites from the binary — then applies the revised classification.

Integration points
------------------
* ``CompileHarness``  — call ``record_success`` / ``record_failure`` after
  each harness attempt.
* ``ogharn.py`` main loop — call ``check_and_reclassify`` between harnessing
  rounds to let the feedback loop correct persistent problems.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field

from engine import APIfunctions, CheckCompatibility, Sequence
from binary_bridge.definitions import Function
from binary_bridge.ghidra_bridge import GhidraBridge
from binary_bridge.type_orchestrator import TypeOrchestrator

from binary_bridge.definitions import BaseType, FunctionContext
from binary_bridge.type_orchestrator import apply_analysis_result

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
MIN_ATTEMPTS = 64          # Don't evaluate until we have enough data
CRASH_RATE_THRESHOLD = 0.8 # 80 % crash rate triggers reclassification
MAX_RECLASSIFICATIONS = 2  # Per function — avoid infinite loops
MAX_ERROR_SAMPLES = 3      # Representative samples sent to LLM


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class FunctionStats:
    """Accumulated harness outcomes for a single API function."""
    success: int = 0
    fail_compile: int = 0
    fail_crash: int = 0
    fail_coverage: int = 0
    reclassification_count: int = 0

    # Representative failure evidence: list of (call_sequence_str, error_msg)
    compile_error_samples: list[tuple[str, str]] = field(default_factory=list)
    crash_error_samples: list[tuple[str, str]] = field(default_factory=list)

    @property
    def total_attempts(self) -> int:
        return self.success + self.fail_compile + self.fail_crash + self.fail_coverage

    @property
    def crash_rate(self) -> float:
        total = self.total_attempts
        if total == 0:
            return 0.0
        return (self.fail_crash + self.fail_coverage) / total

    @property
    def needs_reclassification(self) -> bool:
        return (
            self.total_attempts >= MIN_ATTEMPTS
            and self.crash_rate >= CRASH_RATE_THRESHOLD
            and self.reclassification_count < MAX_RECLASSIFICATIONS
        )


# ---------------------------------------------------------------------------
# Core tracker
# ---------------------------------------------------------------------------
class HarnessFeedback:
    """Tracks per-function outcomes and triggers LLM reclassification."""

    def __init__(
        self,
        orchestrator: TypeOrchestrator,
        bridge: GhidraBridge,
        compatibility: CheckCompatibility,
        api_functions: APIfunctions,
    ):
        self.orchestrator = orchestrator
        self.bridge = bridge
        self.compatibility = compatibility
        self.api_functions = api_functions
        self.stats: dict[str, FunctionStats] = defaultdict(FunctionStats)

    # ------------------------------------------------------------------
    # Recording outcomes
    # ------------------------------------------------------------------
    def record_success(self, sequence: Sequence) -> None:
        """Record a successful harness for every function in the sequence."""
        for member in sequence.sequenceMembers:
            self.stats[member.name].success += 1

    def record_failure(self, sequence: Sequence, error_message: str) -> None:
        """Attribute the failure to the leaf function and store evidence.

        Compilation errors are parsed to identify the actually-blamed
        function.  Runtime crashes are attributed to the last function
        added to the sequence (the leaf), since everything before it
        already ran successfully in earlier harnesses.
        """
        failure_type = self._classify_failure(error_message)
        call_sequence_str = self._format_call_sequence(sequence)

        if failure_type == "compile":
            blamed = self._extract_blamed_functions(error_message)
            if not blamed:
                # Fallback: blame the leaf
                blamed = {sequence.sequenceMembers[-1].name}
            for func_name in blamed:
                if func_name in self._known_functions():
                    stats = self.stats[func_name]
                    stats.fail_compile += 1
                    if len(stats.compile_error_samples) < MAX_ERROR_SAMPLES:
                        stats.compile_error_samples.append(
                            (call_sequence_str, error_message)
                        )

        elif failure_type == "crash":
            leaf = sequence.sequenceMembers[-1].name
            stats = self.stats[leaf]
            stats.fail_crash += 1
            if len(stats.crash_error_samples) < MAX_ERROR_SAMPLES:
                stats.crash_error_samples.append(
                    (call_sequence_str, error_message)
                )

        elif failure_type == "coverage":
            leaf = sequence.sequenceMembers[-1].name
            self.stats[leaf].fail_coverage += 1

    # ------------------------------------------------------------------
    # Reclassification
    # ------------------------------------------------------------------
    def check_and_reclassify(self) -> list[str]:
        """Take the function with the highest amount of runtime failures and reclassify"""
        candidates = [
            (func_name, stats)
            for func_name, stats in self.stats.items()
            if stats.needs_reclassification
        ]
        if not candidates:
            return []

        # we could also take fail coverage into consideration if libraries swallow errors silently 
        func_name, stats = max(candidates, key=lambda x: x[1].fail_crash)

        if self._reclassify_function(func_name, stats):
            stats.reclassification_count += 1
            return [func_name]
        return []

    def _reclassify_function(self, func_name: str, stats: FunctionStats) -> bool:
        """Send accumulated evidence to the LLM and apply revised analysis."""
        log.info(
            f"Reclassifying {func_name}: "
            f"{stats.total_attempts} attempts, "
            f"{stats.crash_rate:.0%} failure rate "
            f"(compile={stats.fail_compile}, crash={stats.fail_crash})"
        )

        # 1. Gather context
        try:
            func_context = self.bridge.get_function_context(func_name)
        except RuntimeError:
            log.warning(f"Cannot fetch context for {func_name}, skipping reclassification")
            return False

        function = self.api_functions.getFunction(func_name)
        if function is None:
            return False

        extern_decl = self._format_extern_declaration(function)
        error_evidence = self._format_error_evidence(stats)
        successful_neighbors = self._format_successful_neighbors(func_name)
        caller_sites = self._get_caller_context(func_name)

        # 2. Build the reclassification prompt
        prompt = _build_reclassification_prompt(
            func_context=func_context,
            extern_decl=extern_decl,
            error_evidence=error_evidence,
            successful_neighbors=successful_neighbors,
            caller_sites=caller_sites,
        )

        # 3. Query LLM
        result = None
        for attempt in range(3):
            raw_response = self.orchestrator._query_llm(prompt)
            candidate = self.orchestrator._parse_json_safely(raw_response)
            if (candidate
                    and "function_role" in candidate
                    and "produces_state" in candidate
                    and "consumes_state_args" in candidate
                    and "fuzzable_params" in candidate):
                result = candidate
                break
            log.warning(f"Reclassification attempt {attempt + 1}/3 failed for {func_name}")

        if result is None:
            log.warning(f"LLM reclassification for {func_name} returned no usable result")
            return False

        # 4. Check if the result actually changed
        old_result = self.orchestrator.functions.get(func_name, {})
        if result == old_result:
            log.info(f"LLM returned same classification for {func_name}, no change")
            stats.reclassification_count = MAX_RECLASSIFICATIONS  # stop retrying
            return False

        # 5. Apply the new classification
        log.info(f"Applying revised classification for {func_name}: {result}")
        self.orchestrator.functions[func_name] = result

        # Reset the function's LLM-applied attributes before re-applying.
        # We need the *original* Ghidra types, which are stored on the bridge.
        original_func = self.bridge.all_functions.get(func_name)
        if original_func is None:
            log.warning(f"Cannot find original function definition for {func_name}")
            return False

        # Restore original Ghidra types before applying new LLM result
        function.mult_args = list(original_func.mult_args)
        function.mult_ret = original_func.mult_ret
        function.fuzz_args = {}
        function.dependencies = []
        function.reverseDependencies = []

        apply_analysis_result(function, result)  # apply reclassified stuff
        self.compatibility.convert_function_types(function)
        log.info(f"Changed Declaration:\n  old: {extern_decl}\n  new: {self._format_extern_declaration(function)}")

        # Reset stats so the function gets a fresh evaluation
        stats.success = 0
        stats.fail_compile = 0
        stats.fail_crash = 0
        stats.fail_coverage = 0
        stats.compile_error_samples.clear()
        stats.crash_error_samples.clear()

        return True

    # ------------------------------------------------------------------
    # Context formatting helpers
    # ------------------------------------------------------------------
    def _format_call_sequence(self, sequence: Sequence) -> str:
        """Produce a compact human-readable call sequence with typed args."""
        lines = []
        for member in sequence.sequenceMembers:
            func = self.api_functions.getFunction(member.name)
            if func is None:
                lines.append(f"{member.name}(...)")
                continue
            arg_strs = []
            for i, arg in enumerate(member.args):
                if i < len(func.mult_args):
                    resolved = self.compatibility.resolve_type(func.mult_args[i])
                    arg_strs.append(f"/* {resolved} */ {arg.value}")
                else:
                    arg_strs.append(arg.value)
            ret_type = self.compatibility.resolve_type(func.mult_ret)
            lines.append(f"  {ret_type} {member.name}val = {member.name}({', '.join(arg_strs)});")
        return "\n".join(lines)

    def _format_extern_declaration(self, function: Function) -> str:
        """Reconstruct the extern declaration as it appears in the harness."""
        ret_type = self.compatibility.resolve_type(function.mult_ret)
        if hasattr(function.mult_ret, 'internal_type') and function.mult_ret.internal_type:
            if function.mult_ret.internal_type.base_type == BaseType.STRUCT:
                ret_type = "struct " + ret_type

        args = []
        for arg in function.mult_args:
            arg_type = self.compatibility.resolve_type(arg)
            if hasattr(arg, 'internal_type') and arg.internal_type:
                if arg.internal_type.base_type == BaseType.STRUCT:
                    arg_type = "struct " + arg_type
            args.append(arg_type)
        arg_str = ", ".join(args) if args else "void"
        return f"extern {ret_type} {function.name}({arg_str});"

    def _format_error_evidence(self, stats: FunctionStats) -> str:
        """Combine representative error samples into a readable block."""
        sections = []
        if stats.compile_error_samples:
            sections.append("### COMPILATION FAILURES")
            for i, (seq, err) in enumerate(stats.compile_error_samples, 1):
                sections.append(f"--- Sample {i} ---")
                sections.append(f"Call sequence:\n{seq}")
                sections.append(f"Compiler error:\n{err}")
        if stats.crash_error_samples:
            sections.append("### RUNTIME CRASHES")
            for i, (seq, err) in enumerate(stats.crash_error_samples, 1):
                sections.append(f"--- Sample {i} ---")
                sections.append(f"Call sequence:\n{seq}")
                sections.append(f"Crash output:\n{err}")
        if not sections:
            sections.append(
                f"Function crashed or failed to compile in "
                f"{stats.fail_crash + stats.fail_compile} / "
                f"{stats.total_attempts} harness attempts. "
                f"No detailed error samples were captured."
            )
        return "\n".join(sections)

    def _format_successful_neighbors(self, func_name: str) -> str:
        """Show extern declarations of functions that DO work in harnesses.

        These provide ground truth about the types flowing through the
        call sequences — the LLM can compare against these to spot
        inconsistencies in the failing function's signature.
        """
        successful = []
        for name, s in self.stats.items():
            if name == func_name:
                continue
            if s.success > 0 and s.crash_rate < 0.3:
                func = self.api_functions.getFunction(name)
                if func is not None:
                    decl = self._format_extern_declaration(func)
                    successful.append(f"{decl}  // {s.success} successful harnesses")
        if not successful:
            return "No other functions with sufficient successful harnesses to compare against."
        return "\n".join(successful)

    def _get_caller_context(self, func_name: str) -> str:
        """Fetch decompiled snippets of internal functions that call func_name.

        These call sites show the actual argument passing order as the
        compiler laid it out — the strongest evidence for correct signatures.
        """
        try:
            func = self.bridge.all_functions.get(func_name)
            if func is None:
                return "No caller context available."

            # Find callers via reverse lookup in call graph
            callers = []
            for caller_name, callees in self.bridge.call_graph.items():
                if func_name in callees:
                    callers.append(caller_name)

            if not callers:
                return "No internal callers found in the binary."

            snippets = []
            for caller_name in callers[:3]:  # Limit to 3 callers
                try:
                    ctx = self.bridge.get_function_context(caller_name)
                    snippets.append(
                        f"// Called from {caller_name}:\n{ctx.decompiled}"
                    )
                except RuntimeError:
                    continue

            if not snippets:
                return "Caller functions found but decompilation failed."
            return "\n\n".join(snippets)

        except Exception as e:
            log.debug(f"Failed to get caller context for {func_name}: {e}")
            return "No caller context available."

    # ------------------------------------------------------------------
    # Failure classification helpers
    # ------------------------------------------------------------------
    def _classify_failure(self, error_message: str) -> str:
        """Determine failure type from the error message string."""
        if not error_message or not isinstance(error_message, str):
            return "unknown"
        lower = error_message.lower()
        if "error:" in lower and ("implicit" in lower or "incompatible" in lower
                                   or "undeclared" in lower or "too few" in lower
                                   or "too many" in lower):
            return "compile"
        if any(kw in lower for kw in ["crashed on file", "static execution", "static compilation"]):
            return "crash"
        if any(kw in lower for kw in ["no unique coverage", "constant coverage",
                                       "no coverage difference", "invalid seeds",
                                       "no additional coverage"]):
            return "coverage"
        # Compiler stderr that doesn't match known patterns — likely compilation
        if "error:" in lower or "undefined reference" in lower:
            return "compile"
        if "timed out" in lower or "segfault" in lower:
            return "crash"
        return "compile"  # conservative default: treat unknown as compile failure

    def _extract_blamed_functions(self, compiler_stderr: str) -> set[str]:
        """Parse gcc/clang error output to find which functions are blamed."""
        blamed = set()
        known = self._known_functions()
        # Match patterns like: argument N of 'func', function 'func', 'func' undeclared
        pattern = r"['\"](\w+)['\"]"
        for line in compiler_stderr.splitlines():
            if "error:" in line.lower():
                for match in re.findall(pattern, line):
                    if match in known:
                        blamed.add(match)
        return blamed

    def _known_functions(self) -> set[str]:
        """Return the set of all tracked API function names."""
        return {f.name for f in self.api_functions.getAllFunctions()}


# ---------------------------------------------------------------------------
# Reclassification prompt
# ---------------------------------------------------------------------------
RECLASSIFICATION_SYSTEM_PROMPT = """You are an automated static analysis engine for a vulnerability research pipeline. A previous classification of a C function produced harnesses that consistently crash or fail to compile. You must re-analyze the function with NEW EVIDENCE and output a REVISED classification STRICTLY in JSON format.

CRITICAL DIRECTIVES:
1. Output exactly and ONLY valid JSON. No introductory text or explanations.
2. Pay close attention to the CALL SITES from the binary — they show the ACTUAL argument order and types as the original compiler laid them out.
3. Compare the current extern declaration against the decompiled code and call sites. If the argument order or types are wrong, correct them in your revised classification.
4. The same JSON schema as the original classification is expected."""


def _build_reclassification_prompt(
    func_context: FunctionContext,
    extern_decl: str,
    error_evidence: str,
    successful_neighbors: str,
    caller_sites: str,
) -> str:
    return f"""A function was previously classified for fuzzing harness generation, but harnesses using it consistently fail. Re-analyze it with the evidence below.

### TARGET FUNCTION
Name: {func_context.name}

### DECOMPILED CODE
{func_context.decompiled}

### CURRENT INFERRED EXTERN DECLARATION (possibly wrong)
{extern_decl}

### FAILURE EVIDENCE
{error_evidence}

### SUCCESSFULLY WORKING FUNCTIONS (for comparison)
These functions work correctly in harnesses. Their signatures are reliable ground truth for the types flowing through call sequences:
{successful_neighbors}

### CALL SITES FROM BINARY (strongest evidence for argument order)
These show how other functions in the binary actually call the target function:
{caller_sites}

### INSTRUCTIONS
1. Compare the extern declaration against the decompiled code and call sites.
2. Determine if arguments are in the wrong order, have wrong types, or are misclassified (state vs fuzzable).
3. Re-assess the function role (SETUP / PROCESSING / AUXILIARY).
4. If the decompiled code shows this function is a thin wrapper (single callee call + return),
   inherit function_role and produces_state from that callee — the callee's classification
   is visible in the SUCCESSFULLY WORKING FUNCTIONS section if it has been harnessed.
5. Output a REVISED classification using the same JSON schema:

{{
"function_role": "SETUP" | "PROCESSING" | "AUXILIARY",
"produces_state": true | false,
"consumes_state_args": [1],
"fuzzable_params": [
    {{"index": 1, "type": "buffer"}},
    {{"index": 2, "type": "size"}}
]
}}"""