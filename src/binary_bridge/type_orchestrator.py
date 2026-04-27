from openai import OpenAI
from urllib.parse import urlparse
import httpx
import json
import yaml
import logging
import os
import re
from .definitions import (
    BaseType,
    Function,
    fuzz_buffer_arg,
    opaque_struct_ctx_ptr,
    generic_char_ptr,
    generic_size_t,
    generic_int,
    FunctionContext,
)

log = logging.getLogger(__name__)
logging.getLogger("openai").setLevel(logging.WARNING)
logging.getLogger("httpx").setLevel(logging.WARNING)

SYSTEM_PROMPT = """You are a static analysis engine for a vulnerability research pipeline.
Output ONLY valid JSON matching the schema below. No text before or after.

## FUNCTION ROLES
- SETUP: Produces a state object without requiring existing state as input (consumes_state_args is empty).
  Creates the root context that everything else depends on.
  A function is SETUP if its return value is passed as an argument to other API functions.
  Input processing is irrelevant — a function that parses a buffer AND returns a state object is SETUP.

- PROCESSING: Operates on existing state (consumes_state_args is non-empty).
  May also produce new state (produces_state=true) if its return value flows to other functions.
  Primary fuzzing target for complex parsing and decoding logic.

- AUXILIARY: Teardown, cleanup, free, simple getters/setters, status checks, error formatting.
  Does not meaningfully advance the state machine.

## TYPED ARRAY DETECTION — HARD RULE
If the decompiled code contains ANY expression of the form:
  *(type *)(param_N + variable * K)  where K > 1
then param_N is a typed array pointer. This is an ABSOLUTE DISQUALIFIER:
- param_N MUST NOT appear in fuzzable_params regardless of any other signal
- The callee context is irrelevant — even if callees accept buffers, 
  param_N is not a raw byte buffer
- If ALL parameters are typed arrays or counts with no genuine byte buffer, 
  classify the function as AUXILIARY with empty fuzzable_params

This pipeline targets parsing libraries. Only parameters accessed byte-by-byte 
or passed directly to string functions (strlen, strcmp, memcpy) are fuzzable buffers.

## PRODUCES_STATE RULE
Set produces_state=true if the function's return value is a pointer/handle that other 
API functions consume as an argument. Check the CALLERS section — if callers exist and 
pass this function's return value downstream, produces_state must be true.
A return value typed as `long` or `undefined8` that is subsequently passed as a state 
arg to other functions MUST be treated as a pointer → produces_state=true.

## WRAPPER FUNCTIONS
If a function's body consists entirely of a single call to another function and returns,
it is a wrapper. Wrappers MUST inherit:
- The same function_role as the callee
- produces_state=true if the callee has produces_state=true
- The same fuzzable_params pattern as the callee (adjusted for any argument remapping)
Check the CALLEES section — if there is exactly one callee and the decompiled body 
shows only that call and a return, apply this rule.

## GHIDRA TYPE INFERENCE
Ghidra often loses type information. Apply these rules:
- A parameter typed as `long` or `undefined8` that is accessed via struct offsets (e.g., `*(int*)(param + 0x18)`) is a POINTER/HANDLE, not an integer.
- A parameter typed as `long` or `undefined8` passed to string/memory functions (strlen, memcpy, strcpy) is a BUFFER POINTER.
- A return value typed as `long` or `undefined8` that is subsequently passed as a state arg to PROCESSING functions MUST be treated as a pointer → produces_state = true.

## ARGUMENT CLASSIFICATION (MUTUALLY EXCLUSIVE)
consumes_state_args: Parameter indices (1-based) that are context handles or state pointers.
  - Signs: passed to free(), accessed via offset arithmetic, passed to a callee that itself consumes state.
fuzzable_params: Parameters carrying attacker-controlled raw data.
  - Signs: passed to strlen/memcpy/strcmp, read byte-by-byte in a loop, described as input buffer or size.
  - RULE: An index present in consumes_state_args MUST NOT appear in fuzzable_params. Ever.

## CALLEE INFORMATION FORMAT
Callees are listed as: <function_name> | role=<SETUP|PROCESSING|AUXILIARY> | consumes_state_args=<indices>
Use this to infer whether a parameter in the target function is being forwarded as state.

## FLAG VALUE ENUMERATION
For type="flag" parameters, examine the decompiled body for branching on the flag
(switch statements, if (flag == X), bitwise tests like (flag & 0x1)) and list the
discrete integer values that lead to distinct code paths.
- If the valid domain has more than 10 values, OMIT possible_values.
- If you cannot infer the values, OMIT possible_values.
- Always include 0 if the function has a "default behavior" path that the flag enables.

## OUTPUT SCHEMA
{
  "function_role": "SETUP" | "PROCESSING" | "AUXILIARY",
  "produces_state": true | false,
  "consumes_state_args": [<1-based indices>],
  "fuzzable_params": [
    {"index": <1-based>, "type": "buffer" | "size" | "flag",
     "possible_values": [<int>, ...]   // ONLY for type="flag", optional
    }
  ]
}

## EXAMPLES

Example 1 - SETUP function:
Signature: void* xml_parser_create(const char* encoding)
Decompiled:
  long result = malloc(0x48);
  *(int*)(result + 0x10) = 0;
  setup_encoding(result, encoding);
  return result;
Callees: malloc | role=AUXILIARY | consumes_state_args=[]
         setup_encoding | role=AUXILIARY | consumes_state_args=[1]
Output:
{
  "function_role": "SETUP",
  "produces_state": true,
  "consumes_state_args": [],
  "fuzzable_params": [{"index": 1, "type": "buffer"}]
}

Example 2 - PROCESSING function:
Signature: int xml_parse(void* parser, const char* buf, int len, int isFinal)
Decompiled:
  if (*(int*)(parser + 0x10) == 0) return -1;
  return do_parse(parser, buf, len);
Callees: do_parse | role=PROCESSING | consumes_state_args=[1]
Output:
{
  "function_role": "PROCESSING",
  "produces_state": false,
  "consumes_state_args": [1],
  "fuzzable_params": [
    {"index": 2, "type": "buffer"},
    {"index": 3, "type": "size"},
    {"index": 4, "type": "flag", "possible_values": [0, 1]}
  ]
}

Example 3 - Typed array, NOT fuzzable:
Signature: undefined8* cJSON_CreateDoubleArray(long param_1, int param_2)
Decompiled:
  for (local_i = 0; ...; local_i++) {
    plVar1 = cJSON_CreateNumber(*(double *)(param_1 + local_i * 8));
  }
Callees: cJSON_CreateNumber | role=SETUP | fuzzable_params=[{index:1, type:buffer}]
Note: param_1 is accessed with stride 8 → typed array (double*), NOT a byte buffer.
      Callee accepts buffer but that does not make param_1 a buffer.
Output:
{
  "function_role": "AUXILIARY",
  "produces_state": false,
  "consumes_state_args": [],
  "fuzzable_params": []
}"""

RENAME_SYSTEM_PROMPT = """You are a reverse engineering assistant. Your task is to rename a stripped binary function based on its decompiled code and callees.
Output ONLY valid JSON. No text before or after.

## OUTPUT SCHEMA
{
  "name": "<descriptive_snake_case_name>"
}

## NAMING RULES
- Use snake_case
- Be concise but descriptive (2-4 words max)
- Reflect what the function does, not what it returns
- If it clearly wraps or delegates to a named callee, reflect that: e.g. "buf_append_u16"
"""


def _build_analysis_prompt(signature: str, ccode: str, callee_info: str, caller_info: str) -> str:
    return f"""### SIGNATURE
{signature}

### DECOMPILED CODE
{ccode}

### CALLEES (name | role | consumes_state_args)
{callee_info}

### CALLERS (API functions that call this function)
If this list is non-empty, other API functions depend on this function's return value.
This is strong evidence that produces_state should be true and function_role should be SETUP.
{caller_info}

Respond with exactly: {{"function_role": ..., "produces_state": ..., "consumes_state_args": [...], "fuzzable_params": [...]}}"""

def _build_rename_prompt(context: FunctionContext) -> str:
    return f"""### SIGNATURE
{context.signature}

### CALLEES
{', '.join(context.callees) if context.callees else 'none'}

### DECOMPILED CODE (truncated)
{context.decompiled[:1500]}

Respond with exactly: {{"name": "<name>"}}"""


def _is_local_url(url: str) -> bool:
    """Check if a URL points to a local/non-public host."""
    hostname = urlparse(url).hostname or ""
    return hostname in ("localhost", "127.0.0.1", "::1") or hostname.startswith("host.")


def _build_client(base_url: str, api_key: str) -> OpenAI:
    """Build an OpenAI client, spoofing localhost headers for local endpoints.

    Ollama rejects requests from Docker containers because the Host/Origin
    headers don't match localhost.  We inject the expected headers via a
    custom httpx client so the OpenAI SDK works transparently.
    """
    if _is_local_url(base_url):
        parsed = urlparse(base_url)
        port = parsed.port or 11434
        http_client = httpx.Client(
            headers={
                "Host": f"localhost:{port}",
                "Origin": f"http://localhost:{port}",
            },
        )
        return OpenAI(api_key=api_key, base_url=base_url, http_client=http_client)

    return OpenAI(api_key=api_key, base_url=base_url)


class TypeOrchestrator:
    """LLM-backed function classifier for fuzzing harness generation.

    Supports both local (Ollama) and cloud providers through the
    OpenAI-compatible chat completions API.
    """

    def __init__(
        self,
        model_id: str,
        base_url: str,
        max_tokens: int,
        cache_dir: str,
    ):
        self.llm_cache = os.path.join(cache_dir, "llm_cache.json")
        self.model_id = model_id
        self.max_tokens = max_tokens
        self.functions: dict = {}

        api_key = os.environ.get("API_KEY")
        if api_key is None:
            if _is_local_url(base_url):
                api_key = "ollama"
            else:
                raise ValueError(
                    "No API key found. Set the API_KEY environment variable "
                    "or pass api_key= directly."
                )

        self.client = _build_client(base_url, api_key)

    def analyze_function(self, context: FunctionContext) -> dict:
        """Classify a C function for fuzzing harness generation."""
        prompt = _build_analysis_prompt(
            context.signature, context.decompiled, self._format_callees(context.callees), self._format_callers(context.callers)
        )
        for attempt in range(3):
            raw_response = self._query_llm(prompt)
            result = self._parse_json_safely(raw_response)

            if result and "function_role" in result and "produces_state" in result and "consumes_state_args" in result and "fuzzable_params" in result:
                self.functions[context.name] = result
                return result
            
            log.warning(f"Attempt {attempt + 1}/3 failed for {context.name}")
        log.error(f"Failed to extract valid JSON for {context.name} after 3 attempts")
        return {}
    
    def rename_function(self, context: FunctionContext) -> str:
        """Get a better name for generic internal functions"""
        prompt = _build_rename_prompt(context)
        for attempt in range(3):
            raw_response = self.client.chat.completions.create(
                model=self.model_id,
                messages=[
                    {"role": "system", "content": RENAME_SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                temperature=0,
                max_tokens=self.max_tokens,
            )
            content = raw_response.choices[0].message.content
            log.debug(f"LLM response:\n{content}")
            result = self._parse_json_safely(content)

            if result and "name" in result:
                return result.get("name", context.name)
            
            log.warning(f"Attempt {attempt + 1}/3 failed for {context.name}")
        log.error(f"Failed to extract valid JSON for {context.name} after 3 attempts")
        return context.name

    def _format_callees(self, callees: list[str]) -> str:
        """Returns results from previous runs for a list of callees formatted as yaml."""
        callee_results = {c: self.functions[c] for c in callees if c in self.functions}
        return yaml.dump(callee_results, sort_keys=False, default_flow_style=None)
    
    def _format_callers(self, callers: list[str]) -> str:
        """Returns results from previous runs for a list of callers formatted as yaml."""
        caller_results = {c: self.functions[c] for c in callers if c in self.functions}
        return yaml.dump(caller_results, sort_keys=False, default_flow_style=None) if caller_results else "None"

    def _query_llm(self, prompt: str) -> str:
        """Send a prompt and return the raw text response."""
        log.debug(f"Querying: \n {prompt}")
        try:
            response = self.client.chat.completions.create(
                model=self.model_id,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                temperature=0,
                max_tokens=self.max_tokens,
            )
            content = response.choices[0].message.content
            log.debug(f"LLM response:\n{content}")
            return content
        except Exception as e:
            log.error(f"LLM query failed: {e}")
            return "{}"

    def _parse_json_safely(self, text: str) -> dict:
        """Extract JSON from LLM output, stripping thinking blocks and prose."""

        # 1. Strip <think>...</think> blocks
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)

        # 2. Try to find a JSON object containing our expected keys.
        #    We search for all top-level { ... } candidates and pick the one
        #    that looks like our schema, to avoid matching JSON-like fragments
        #    in reasoning prose.
        candidates = []
        depth = 0
        start = None
        for i, ch in enumerate(text):
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    candidates.append(text[start : i + 1])
                    start = None

        # Prefer the candidate that matches our schema keys
        for candidate in candidates:
            try:
                result = json.loads(candidate)
                if isinstance(result, dict) and "function_role" in result:
                    return result
            except json.JSONDecodeError:
                continue

        # Fallback: try any parseable candidate
        for candidate in candidates:
            try:
                result = json.loads(candidate)
                if isinstance(result, dict):
                    return result
            except json.JSONDecodeError:
                continue

        log.error(f"No valid JSON object found in LLM response ({len(text)} chars)")
        return {}

    def export_llm_cache(self):
        with open(self.llm_cache, 'w') as f:
            json.dump(self.functions, f)

    def import_llm_cache(self):
        try:
            with open(self.llm_cache, 'r') as f:
                self.functions = json.load(f)
                return True
        except FileNotFoundError:
            return False
        except Exception as e:
            log.warning(f"Error occured during cache import: {e}")
            return False

def get_analysis_order(
    functions: dict[str, Function], call_graph: dict[list]
) -> list[str]:
    visited = set()
    post_order_list = []

    for start_name in functions:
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
                for callee_name in call_graph[current_name]:
                    if callee_name not in visited:
                        stack.append((callee_name, False))

    return post_order_list


def apply_analysis_result(function: Function, analysis_result: dict) -> None:
    """Apply LLM classification results to a Function, with bounds validation.

    This is a standalone function so that neither the GhidraBridge nor the
    TypeOrchestrator need to know about each other.
    """

    num_args = len(function.mult_args)

    # apply function category
    match analysis_result.get("function_role", "AUXILIARY"):
        case "SETUP":
            function.category = Function.Category.SETUP
        case "PROCESSING":
            function.category = Function.Category.PROCESSING
        case "AUXILIARY":
            function.category = Function.Category.AUXILIARY
        case _:
            function.category = Function.Category.PROCESSING

    # apply state producing result
    if analysis_result.get("produces_state", False):
        function.mult_ret = opaque_struct_ctx_ptr

    # apply state args (with bounds check — LLM may hallucinate indices)
    for arg in analysis_result.get("consumes_state_args", []):
        try:
            idx = int(arg) - 1
        except (ValueError, TypeError):
            log.warning(f"Invalid consumes_state_arg '{arg}' for {function.name}, skipping.")
            continue

        if 0 <= idx < num_args:
            function.mult_args[idx] = opaque_struct_ctx_ptr
        else:
            log.warning(
                f"LLM returned out-of-bounds consumes_state_arg {arg} for "
                f"{function.name} (has {num_args} args), skipping."
            )

    # apply fuzzable params (filter out-of-bounds before processing)
    valid_fuzz_params = []
    for param in analysis_result.get("fuzzable_params", []):
        try:
            idx = int(param["index"]) - 1
        except (ValueError, TypeError, KeyError):
            log.warning(f"Invalid fuzzable_param {param} for {function.name}, skipping.")
            continue

        if 0 <= idx < num_args:
            valid_fuzz_params.append(param)
        else:
            log.warning(
                f"LLM returned out-of-bounds fuzzable_param index {param['index']} for "
                f"{function.name} (has {num_args} args), skipping."
            )
    flag_params = [p for p in valid_fuzz_params if p["type"] == "flag"]
    non_flag_params = [p for p in valid_fuzz_params if p["type"] != "flag"]

    function.flag_values = {}
    for param in flag_params:
        argindex = param["index"] - 1
        arg_obj = function.mult_args[argindex]

        function.mult_args[argindex] = generic_int

        raw = param.get("possible_values")
        if not isinstance(raw, list) or len(raw) == 0 or len(raw) > 10:
            cleaned = [0, 1] # assume boolean flag
        else:
            cleaned, seen = [], set()
            for v in raw:
                try:
                    iv = int(v)
                except (ValueError, TypeError):
                    continue
                if iv not in seen:
                    seen.add(iv)
                    cleaned.append(iv)
            cleaned = cleaned or [0]
        function.flag_values[argindex] = cleaned

    buffers = [p for p in non_flag_params if p["type"] == "buffer"]
    buffer_counter = 0

    fuzz_args: dict = {}
    for param in non_flag_params:
        argindex = param["index"] - 1
        arg_obj = function.mult_args[argindex]

        void_cast = (
            arg_obj.base_type == BaseType.POINTER
            and arg_obj.pointee is not None
            and arg_obj.pointee.name == "void"
        )
        match param["type"]:
            case "buffer":
                if not void_cast:
                    function.mult_args[argindex] = generic_char_ptr
                base_ptr = "fuzzData"
                if len(buffers) > 1:
                    split_size = f"(size / {len(buffers)})"
                    base_ptr = f"({base_ptr} + ({split_size} * {buffer_counter}))"
                    buffer_counter += 1
                value = f"(void *){base_ptr}" if void_cast else base_ptr
            case "size":
                function.mult_args[argindex] = generic_size_t
                value = f"(size / {len(buffers)})" if len(buffers) > 1 else "size"
            case _:
                log.warning(
                    f"Failed to apply fuzz_parameter {param} to {function.name}. "
                    f"Defaulting to 'fuzzData'."
                )
                value = "fuzzData"

        fuzz_args[argindex] = fuzz_buffer_arg(
            type=function.mult_args[argindex],
            value=value,
            argnum=argindex,
            void_cast=void_cast,
        )

    function.fuzz_args = fuzz_args
