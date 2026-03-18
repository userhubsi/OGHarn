from openai import OpenAI
import json
import yaml
import logging

log = logging.getLogger(__name__)

class LocalTypeOrchestrator:
    def __init__(self, model_id="codestral:22b"):
        self.model_id = model_id
        self.functions: dict = {}
        self.client = OpenAI(
            base_url="http://host.orbstack:11434/v1", 
            api_key="ollama",
            default_headers={
                "Host": "localhost",
                "Origin": "http://localhost:11434"
            }
        )

    def analyze_function(self, function_name: str, signature: str, ccode: str, callees: list[str]) -> dict:
        """
        Uses local LLM to determine:
        1. function category
        2. whether the function takes fuzzable args
        3. whether the function produces a context
        """

        prompt: str = f"""You are an expert vulnerability researcher building an automated fuzzing harness.
Analyze the following C function and classify its arguments, role, and data flow.

### TARGET FUNCTION
Signature: {signature}

### DECOMPILED CODE
{ccode}

### CALLEE INFORMATION
{self._format_callees(callees)}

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

        raw_response: str = self._query_local_llm(prompt)
        
        result: dict = self._parse_json_safely(raw_response)

        if not result:
            log.error(f"Failed to extract valid JSON for {function_name}")
            return {}
        
        self.functions[function_name] = result
        return result
    
    # --- Helper Methods ---

    def _format_callees(self, callees: list[str]) -> str:
        """Returns results from previous runs for a list of callees formated as yaml"""
        callee_results = {c: self.functions[c] for c in callees if c in self.functions}
        return yaml.dump(callee_results, sort_keys=False, default_flow_style=False)

    def _parse_json_safely(self, text: str) -> dict:
        """Strips markdown formatting that local models often add around JSON."""
        try:
            # Find the first { and the last }
            start = text.find('{')
            end = text.rfind('}')
            if start != -1 and end != -1:
                json_str = text[start:end+1]
                return json.loads(json_str)
            return {}
        except json.JSONDecodeError as e:
            log.error(f"JSON Parsing error: {e}")
            return {}

    def _query_local_llm(self, prompt: str) -> str:
        """
        Uses the OpenAI client connected to Ollama to get the JSON response.
        """
        try:
            # We enforce a low temperature for strict JSON adherence
            response = self.client.chat.completions.create(
                model=self.model_id,
                messages=[
                    {"role": "system", "content": """You are an automated static analysis engine for a vulnerability research pipeline. Your sole purpose is to classify C functions for fuzzing harness generation and output the results STRICTLY in JSON format.

CRITICAL DIRECTIVES:
1. NO CONVERSATION: Output exactly and ONLY valid JSON. Do not include introductory text, explanations, or concluding remarks.
2. HEURISTICS FOR STATE VS. DATA:
   - State Handles (`consumes_state_args`): Pointers passed to deallocators (e.g., `free()`), or pointers accessed via struct offsets (e.g., `*(int*)(ptr + 0x18)`).
   - Fuzzable Buffers (`fuzzable_params`): Pointers passed to string/memory functions (e.g., `strlen`, `memcpy`), or pointers read byte-by-byte in a loop.
3. ABSOLUTE MUTUAL EXCLUSIVITY: An argument index can NEVER appear in both `consumes_state_args` and `fuzzable_params`. If an argument is a library context/handle being manipulated or freed, it is strictly internal and NOT fuzzable data.
4. SAFE DEFAULTS: If a function's role is ambiguous, default to 'AUXILIARY'. Do not label a function as 'PROCESSING' unless it clearly performs complex logic on a fuzzable buffer."""},
                    {"role": "user", "content": prompt}
                ],
                temperature=0,
            )

            return response.choices[0].message.content
        except Exception as e:
            log.error(f"LLM query failed during struct analysis: {e}")
            return "{}"