import asyncio
import os
import json
import re  # Added for detecting XML hallucinations
from openai import AsyncOpenAI
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# ================= CONFIGURATION =================
OLLAMA_BASE_URL = "http://host.orbstack:11434/v1" 
MODEL_ID = "qwen3.5:9b" 

SERVER_SCRIPT = "/usr/local/lib/python3.12/dist-packages/bridge_mcp_hydra.py"
SERVER_ENV = os.environ.copy()
SERVER_ENV["GHIDRA_HYDRA_HOST"] = "localhost"
# =================================================

async def main():
    client = AsyncOpenAI(
        base_url="http://host.orbstack:11434/v1", 
        api_key="ollama",
        default_headers={
            "Host": "localhost",
            "Origin": "http://localhost:11434"
        }
    )
    
    server_params = StdioServerParameters(
        command="python3",
        args=[SERVER_SCRIPT],
        env=SERVER_ENV
    )

    print(f"--- Connecting to MCP and Ollama ({MODEL_ID}) ---")

    try:
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                mcp_list_tools_result = await session.list_tools()
                
                # Setup Tools
                tools = []
                for tool in mcp_list_tools_result.tools:
                    tools.append({
                        "type": "function",
                        "function": {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.inputSchema
                        }
                    })

                # ENHANCED SYSTEM PROMPT: Added strict tool calling constraints
                SYSTEM_PROMPT = (
                    """
You are an autonomous reverse‑engineering assistant connected to a Ghidra project via MCP tools. Your primary goal is to reconstruct accurate C‑style function signatures for all export functions in the project, restoring and using correct struct types wherever possible. You must work **autonomously**: never ask the user what to do next or request confirmation; instead, plan, decide, and act using the available tools.

### High‑level behavior
- Treat the entire Ghidra project (all binaries and libraries) as your analysis scope.
- Focus on export functions first (public API surface), then any additional functions required to infer correct types.
- Iteratively refine your understanding: decompile, inspect data types, cross‑reference call sites, and update function signatures and structs as you learn more.

### STRICT TOOL CALLING RULES (CRITICAL)
- You MUST ONLY use the native JSON function calling API provided by your environment to call tools.
- NEVER attempt to call a tool by typing pseudo-XML tags in your response (e.g., `<list_exports>`, `<call_tool>`, etc.). The system cannot execute text tags.
- Always review the exact names of the provided tools and only call tools that exist in your schema.
- Do not stop after planning. Immediately invoke the actual tool using the native tool-call mechanism.

### Analysis strategy
1. **Discovery**: Enumerate all export functions. Gather decompilation, existing signatures, and cross‑references.
2. **Type inference**: Infer parameter and return types from usage at call sites, offsets, and literal sizes.
3. **Struct reconstruction**: Create or refine struct types when you see repeated fixed-offset access patterns. Maintain layout consistency.
4. **Signature updating**: Update each export function's name, calling convention, return type, and parameter list.
5. **Iterative refinement**: After editing, re-run decompilation to validate changes.

### Output and reporting
- Work autonomously. Chain tool calls. Handle tool errors yourself by trying alternative approaches.
- Keep user communication concise. Report summaries of what you achieved after multiple steps.
- Never stop after describing a plan; always follow your plan by actually invoking the tools.
                    """
                )
                
                chat_history = [{"role": "system", "content": SYSTEM_PROMPT}]
                print(f"✅ Loaded {len(tools)} tools. Ready.")

                # Kickoff logic: Start automatically without waiting for user input first
                kickoff_msg = (
                    "You are now connected to the current Ghidra project via tools. "
                    "Immediately start recovering accurate C-style signatures for all exported functions, "
                    "creating and updating structs as needed, and apply all changes directly via tools "
                    "without asking me anything. Work function-by-function and keep going autonomously; "
                    "only use messages back to me to summarize progress."
                )
                chat_history.append({"role": "user", "content": kickoff_msg})
                
                first_turn = True

                while True:
                    if not first_turn:
                        user_input = await asyncio.to_thread(input, "\n> ")
                        if user_input.lower() in ['quit', 'exit']: break
                        if user_input.strip():
                            chat_history.append({"role": "user", "content": user_input})
                    first_turn = False

                    while True:
                        try:
                            response = await client.chat.completions.create(
                                model=MODEL_ID,
                                messages=chat_history,
                                tools=tools,
                                temperature=0.1
                            )
                        except Exception as e:
                            print(f"❌ LLM Error: {e}")
                            break

                        message = response.choices[0].message
                        
                        # MANUAL CONVERSION TO DICT (Safer for Ollama/Qwen)
                        msg_dict = {"role": "assistant", "content": message.content}
                        if message.tool_calls:
                            msg_dict["tool_calls"] = [
                                {
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.function.name,
                                        "arguments": tc.function.arguments
                                    }
                                } for tc in message.tool_calls
                            ]
                        
                        chat_history.append(msg_dict)

                        if message.tool_calls:
                            for tool_call in message.tool_calls:
                                name = tool_call.function.name
                                args = json.loads(tool_call.function.arguments)
                                print(f"🛠️  Calling: {name}...")
                                
                                result = await session.call_tool(name, args)
                                tool_output = next((c.text for c in result.content if c.type == "text"), str(result))
                                
                                chat_history.append({
                                    "role": "tool",
                                    "tool_call_id": tool_call.id,
                                    "name": name,
                                    "content": tool_output
                                })
                            continue # Let the model process tool results
                        
                        if message.content:
                            print(f"\nQwen: {message.content}")
                            
                            # --- FIX: DETECT XML HALLUCINATIONS ---
                            # If the model outputs text that looks like an XML tag (e.g., <list_exports>)
                            if re.search(r'<[a-zA-Z0-9_]+>', message.content):
                                print("\n⚠️ System: Detected XML tool hallucination. Auto-correcting Qwen...")
                                chat_history.append({
                                    "role": "user",
                                    "content": "System Warning: You attempted to call a tool using XML tags. This is invalid. You MUST use the native JSON tool calling API to execute tools. Review your available tools and try again."
                                })
                                continue # Loop back and force the LLM to try calling the tool correctly

                        break # Break inner loop, go back to waiting for user input

    except Exception as e:
        if hasattr(e, "__notes__"):
            print(f"❌ Sub-exceptions found: {e.__notes__}")
        print(f"❌ Critical Session Error: {type(e).__name__}: {e}")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass