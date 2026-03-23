from openai import OpenAI
from urllib.parse import urlparse
import httpx
import json
import yaml
import logging
import os
import re

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an automated static analysis engine for a vulnerability research pipeline. Your sole purpose is to classify C functions for fuzzing harness generation and output the results STRICTLY in JSON format.

CRITICAL DIRECTIVES:
1. NO CONVERSATION: Output exactly and ONLY valid JSON. Do not include introductory text, explanations, or concluding remarks.
2. HEURISTICS FOR STATE VS. DATA:
   - State Handles (`consumes_state_args`): Pointers passed to deallocators (e.g., `free()`), or pointers accessed via struct offsets (e.g., `*(int*)(ptr + 0x18)`).
   - Fuzzable Buffers (`fuzzable_params`): Pointers passed to string/memory functions (e.g., `strlen`, `memcpy`), or pointers read byte-by-byte in a loop.
3. ABSOLUTE MUTUAL EXCLUSIVITY: An argument index can NEVER appear in both `consumes_state_args` and `fuzzable_params`. If an argument is a library context/handle being manipulated or freed, it is strictly internal and NOT fuzzable data.
4. SAFE DEFAULTS: If a function's role is ambiguous, default to 'AUXILIARY'. Do not label a function as 'PROCESSING' unless it clearly performs complex logic on a fuzzable buffer."""


def _build_analysis_prompt(signature: str, ccode: str, callee_info: str) -> str:
    return f"""You are an expert vulnerability researcher building an automated fuzzing harness.
Analyze the following C function and classify its arguments, role, and data flow.

### TARGET FUNCTION
Signature: {signature}

### DECOMPILED CODE
{ccode}

### CALLEE INFORMATION
{callee_info}

### INSTRUCTIONS
1. **FUNCTION ROLE**: 
- 'SETUP': Creates or initializes a state object/context (e.g., init, create, new).
- 'PROCESSING': Performs complex parsing, decoding, or logic on data. (This is the primary fuzzing target).
- 'AUXILIARY': Cleanup, freeing memory, simple getters/setters, or debug printing.

2. **STATE FLOW (A -> B)**:
- `produces_state`: True ONLY if the function returns a complex state object, context pointer, or library handle. Returning raw data (like a string pointer or integer) is FALSE.
- `consumes_state_args`: A list of parameter indices (1-based) representing context pointers passed *into* this function. 
- *Hint:* If a parameter is passed to a Callee that consumes state, this function also consumes it as state. Infer pointers from Ghidra types like `long` or `undefined8` if accessed via offsets (e.g., `ptr + 0x20`).
- if a function returns a pointer (or a Ghidra long/undefined8 that behaves like a pointer) and that returned value is subsequently passed as a 'consumes_state_arg' to 'PROCESSOR' functions, then produces_state MUST be True.

3. **FUZZABLE INPUTS**:
- Identify which parameters (if any) accept raw, potentially attacker-controlled data (like strings to parse or buffers to decode).
- **MUTUAL EXCLUSIVITY RULE:** A parameter CANNOT be both a consumed state AND a fuzzable input. If an argument is a library context/handle (listed in `consumes_state_args`), it is strictly internal and MUST NOT be listed here.
- Classify the fuzzable parameter as 'buffer' (e.g., char*, void*), 'size' (e.g., size_t, int length), or 'flag' (integer options).

### EXPECTED JSON SCHEMA
{{
"function_role": "SETUP" | "PROCESSING" | "AUXILIARY",
"produces_state": true | false,
"consumes_state_args": [1], 
"fuzzable_params": [
    {{"index": 1, "type": "buffer"}},
    {{"index": 2, "type": "size"}}
]
}}"""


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
    ):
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
 
    def analyze_function(
        self, function_name: str, signature: str, ccode: str, callees: list[str]
    ) -> dict:
        """Classify a C function for fuzzing harness generation."""
        prompt = _build_analysis_prompt(signature, ccode, self._format_callees(callees))
        raw_response = self._query_llm(prompt)
        result = self._parse_json_safely(raw_response)
 
        if not result:
            log.error(f"Failed to extract valid JSON for {function_name}")
            return {}
 
        self.functions[function_name] = result
        return result
 
    def _format_callees(self, callees: list[str]) -> str:
        """Returns results from previous runs for a list of callees formatted as yaml."""
        callee_results = {c: self.functions[c] for c in callees if c in self.functions}
        return yaml.dump(callee_results, sort_keys=False, default_flow_style=False)
 
    def _query_llm(self, prompt: str) -> str:
        """Send a prompt and return the raw text response."""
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
 
        # 1. Strip <think>...</think> blocks (some models emit these despite think=False)
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
 
        # 2. Try to find a JSON object containing our expected keys.
        #    We search for all top-level { ... } candidates and pick the one
        #    that looks like our schema, to avoid matching JSON-like fragments
        #    in reasoning prose.
        candidates = []
        depth = 0
        start = None
        for i, ch in enumerate(text):
            if ch == '{':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0 and start is not None:
                    candidates.append(text[start:i + 1])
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