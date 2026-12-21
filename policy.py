"""The only path from a model tool call to an MCP call.

Order of checks: known tool -> server connected -> on the allowlist (read live) -> definition pin
-> guard -> user approval (ask mode) -> call -> truncate -> wrap as untrusted data -> audit.
"""

import asyncio
import json
import time

import audit
from guards import GUARDS
from mcp_manager import tool_hash

MAX_TOOL_OUTPUT = 20000  # characters; longer results are cut off
MAX_TOOL_NAME = 64  # Ollama limit on tool names


async def ask_user(question):
    """Prompt on the terminal. Runs input() in a thread so the event loop is not blocked."""
    try:
        return (await asyncio.to_thread(input, question)).strip()
    except EOFError:
        return ""


def wrap_output(server, tool, text):
    # Stop tool data from closing the wrapper early.
    text = text.replace("</tool_output", "<\\/tool_output")
    return f'<tool_output server="{server}" tool="{tool}">\n{text}\n</tool_output>'


class Policy:
    def __init__(self, store, manager):
        self.store = store
        self.manager = manager
        self.exposed = {}  # model-facing name -> (server, tool)
        self._warned = set()

    def _warn_once(self, key, message):
        if key not in self._warned:
            self._warned.add(key)
            print(message)

    def model_tools(self):
        """Build the tool list shown to the model. Also pins tools that have no pin yet."""
        tools, exposed, newly_pinned, dirty = [], {}, [], False

        for server, scfg in self.store.servers.items():
            if not scfg.get("enabled", True) or not self.manager.is_connected(server):
                continue
            for tool in self.manager.all_tools(server):
                if tool.name not in scfg["tools"]:
                    continue  # default-deny

                current = tool_hash(tool)
                pinned = scfg["pins"].get(tool.name)
                if pinned is None:
                    scfg["pins"][tool.name] = current  # migration: pin on first connect
                    newly_pinned.append(f"{server}/{tool.name}")
                    dirty = True
                elif pinned != current:
                    self._warn_once(
                        (server, tool.name, current),
                        f"[mcp] {server}/{tool.name} changed since you approved it. "
                        f"Run /mcp tools {server} to review, then /mcp pin {server} {tool.name} to accept.",
                    )
                    continue

                name = f"{server}__{tool.name}"
                if len(name) > MAX_TOOL_NAME:
                    self._warn_once((name, "long"), f"[mcp] skipping {name}: name longer than {MAX_TOOL_NAME} chars")
                    continue
                exposed[name] = (server, tool.name)
                tools.append(
                    {
                        "type": "function",
                        "function": {
                            "name": name,
                            "description": tool.description or "",
                            "parameters": tool.input_schema,
                        },
                    }
                )

        if dirty:
            self.store.save()
            print(f"[mcp] pinned {len(newly_pinned)} tool(s) with no pin yet: {', '.join(newly_pinned)}")
        self.exposed = exposed
        return tools

    async def execute(self, exposed_name, args):
        """Run one model tool call through every check. Always returns text for the model."""
        start = time.monotonic()
        if not isinstance(args, dict):
            args = {}

        if exposed_name not in self.exposed:
            audit.log_call("?", exposed_name, args, "denied_unknown_tool", 0, 0)
            return f"Error: tool '{exposed_name}' is not available."
        server, tool = self.exposed[exposed_name]

        def finish(decision, text, wrap=False):
            ms = int((time.monotonic() - start) * 1000)
            audit.log_call(server, tool, args, decision, len(text), ms)
            return wrap_output(server, tool, text) if wrap else text

        scfg = self.store.servers.get(server)
        if not scfg or not scfg.get("enabled", True) or not self.manager.is_connected(server):
            return finish("denied_not_connected", f"Error: server '{server}' is not connected.")

        tcfg = scfg["tools"].get(tool)  # read live so /mcp deny applies at once
        if tcfg is None:
            return finish("denied_not_allowlisted", f"Error: tool '{tool}' is not allowed.")

        await self.manager.refresh(server)
        current = self.manager.get_tool(server, tool)
        if current is None or tool_hash(current) != scfg["pins"].get(tool):
            return finish(
                "blocked_pin_mismatch",
                f"Error: tool '{tool}' changed or disappeared since it was approved. The user must review it.",
            )

        guard = tcfg.get("guard")
        if guard:
            problem = GUARDS[guard](args)
            if problem:
                return finish("blocked_by_guard", f"Error: {problem}.")

        if tcfg["mode"] == "ask":
            print(f"\n[approval] {server}/{tool} wants to run with arguments:")
            print(json.dumps(args, indent=2, default=str))
            answer = await ask_user("Allow this call? [y/N] ")
            if answer.lower() not in ("y", "yes"):
                return finish("rejected_by_user", "Error: the user declined this tool call.")

        text, is_error = await self.manager.call(server, tool, args)
        if is_error:
            text = f"Tool error: {text}"
        if len(text) > MAX_TOOL_OUTPUT:
            text = text[:MAX_TOOL_OUTPUT] + "\n...[output truncated]"

        decision = "error" if is_error else "allowed"
        if "timed out" in text and is_error:
            decision = "timeout"
        return finish(decision, text, wrap=True)
