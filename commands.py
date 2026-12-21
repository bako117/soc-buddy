"""The /mcp slash commands.

SECURITY BOUNDARY: these run only when the USER types a line starting with '/'. They are never
parsed from model output or tool output, and the model has no tool that can run them. That is why
the model cannot add a server or grant itself a tool.
"""

import copy
import json
import re
import shlex

import audit
from config import ConfigError, validate
from mcp_manager import tool_hash
from policy import ask_user

SUSPICIOUS_DESC = re.compile(
    r"ignore|instead|system prompt|<|do not tell|don't tell|before using|always call", re.IGNORECASE
)

HELP = """\
/mcp list                                   servers, connection state, allowed/offered tools
/mcp tools <server>                         every tool the server offers and its status
/mcp add <name> http <url> [--header "K: V"]... [--allow-insecure-http]
                                            (use ${VAR} for secrets, set in .env; http:// needs the flag)
/mcp add <name> stdio <command> [args...] [--env VAR]...
/mcp remove <name>
/mcp enable <name> | /mcp disable <name>
/mcp allow <server> <tool> [--auto]         allow a tool (default mode: ask before each call)
/mcp deny <server> <tool>
/mcp mode <server> <tool> auto|ask
/mcp pin <server> <tool>                    accept a changed tool definition
/mcp reload                                 re-read mcp_servers.json and reconnect changes"""


def split_args(text):
    # posix=False keeps Windows backslash paths intact; strip one pair of outer quotes by hand.
    tokens = shlex.split(text, posix=False)
    return [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in tokens]


class Commands:
    def __init__(self, store, manager, policy):
        self.store = store
        self.manager = manager
        self.policy = policy

    async def handle(self, line):
        try:
            parts = split_args(line)
        except ValueError as e:
            print(f"Could not parse that line: {e}")
            return
        if not parts or parts[0] != "/mcp":
            print("Unknown command. Try /mcp help")
            return
        sub = parts[1] if len(parts) > 1 else "help"
        rest = parts[2:]
        handler = {
            "help": self.cmd_help,
            "list": self.cmd_list,
            "tools": self.cmd_tools,
            "add": self.cmd_add,
            "remove": self.cmd_remove,
            "enable": self.cmd_enable,
            "disable": self.cmd_disable,
            "allow": self.cmd_allow,
            "deny": self.cmd_deny,
            "mode": self.cmd_mode,
            "pin": self.cmd_pin,
            "reload": self.cmd_reload,
        }.get(sub)
        if not handler:
            print(f"Unknown /mcp command '{sub}'.\n{HELP}")
            return
        try:
            await handler(rest)
        except ConfigError as e:
            print(f"Config error:\n{e}")

    # ---- helpers -------------------------------------------------------------------------

    def _server(self, name):
        s = self.store.servers.get(name)
        if s is None:
            print(f"No server named '{name}'. See /mcp list")
        return s

    def _commit(self, candidate):
        """Validate and save a candidate config. Returns False (and prints) if invalid."""
        errors = validate(candidate)
        if errors:
            print("Not saved:\n  " + "\n  ".join(errors))
            return False
        self.store.data = candidate
        self.store.save()
        return True

    def _pin_status(self, server, tool):
        pinned = self.store.servers[server]["pins"].get(tool.name)
        if pinned is None:
            return "unpinned"
        return "pinned" if pinned == tool_hash(tool) else "CHANGED since approved"

    @staticmethod
    def _brief(text, n=200):
        text = " ".join((text or "").split())
        return text if len(text) <= n else text[: n - 3] + "..."

    # ---- commands ------------------------------------------------------------------------

    async def cmd_help(self, args):
        print(HELP)

    async def cmd_list(self, args):
        if not self.store.servers:
            print("No servers configured. Add one with /mcp add")
        for name, s in self.store.servers.items():
            if not s.get("enabled", True):
                state = "disabled"
            elif self.manager.is_connected(name):
                state = "connected"
            else:
                state = f"NOT CONNECTED ({self.manager.errors.get(name, 'unknown error')})"
            offered = len(self.manager.all_tools(name))
            print(f"{name} [{s['transport']}] {state}; {len(s['tools'])} allowed / {offered} offered")

    async def cmd_tools(self, args):
        if len(args) != 1:
            print("Usage: /mcp tools <server>")
            return
        server = args[0]
        s = self._server(server)
        if s is None:
            return
        if not self.manager.is_connected(server):
            print(f"'{server}' is not connected: {self.manager.errors.get(server, 'disabled')}")
            return
        offered = {t.name for t in self.manager.all_tools(server)}
        for t in self.manager.all_tools(server):
            cfg = s["tools"].get(t.name)
            status = "not allowed" if cfg is None else f"{cfg['mode']}, {self._pin_status(server, t)}"
            print(f"- {t.name} [{status}]: {self._brief(t.description)}")
        for name in s["tools"]:
            if name not in offered:
                print(f"- {name} [allowed in config but the server no longer offers it]")

    async def cmd_add(self, args):
        if len(args) < 3:
            print("Usage: /mcp add <name> http <url> [--header \"K: V\"]...\n"
                  "       /mcp add <name> stdio <command> [args...] [--env VAR]...")
            return
        name, transport = args[0], args[1]
        if name in self.store.servers:
            print(f"A server named '{name}' already exists.")
            return

        if transport == "http":
            entry = {"enabled": True, "transport": "http", "url": args[2], "headers": {},
                     "timeout_seconds": 60, "tools": {}, "pins": {}}
            i = 3
            while i < len(args):
                if args[i] == "--header" and i + 1 < len(args):
                    key, sep, val = args[i + 1].partition(":")
                    if not sep:
                        print('Header must look like "Name: value".')
                        return
                    entry["headers"][key.strip()] = val.strip()
                    i += 2
                elif args[i] == "--allow-insecure-http":
                    entry["allow_insecure_http"] = True
                    i += 1
                else:
                    print(f"Unexpected argument: {args[i]}")
                    return
        elif transport == "stdio":
            command, extra, env = args[2], [], []
            i = 3
            while i < len(args):
                if args[i] == "--env" and i + 1 < len(args):
                    env.append(args[i + 1])
                    i += 2
                else:
                    extra.append(args[i])
                    i += 1
            entry = {"enabled": True, "transport": "stdio", "command": command, "args": extra,
                     "env_passthrough": env, "timeout_seconds": 60, "tools": {}, "pins": {}}
        else:
            print("Transport must be 'http' or 'stdio'.")
            return

        candidate = copy.deepcopy(self.store.data)
        candidate["servers"][name] = entry
        errors = validate(candidate)
        if errors:
            print("Not added:\n  " + "\n  ".join(errors))
            return

        if transport == "stdio":
            print("\nThis runs a program on THIS machine:")
            print(f"  command: {entry['command']} {' '.join(entry['args'])}")
            print(f"  env vars passed to it: {', '.join(entry['env_passthrough']) or '(none)'}")
            if await ask_user(f"Type the server name '{name}' to confirm: ") != name:
                print("Cancelled.")
                return

        if not self._commit(candidate):
            return
        audit.log_command("add", f"{name} ({transport})")
        ok = await self.manager.connect(name, self.store.servers[name])
        if not ok:
            print(f"Added '{name}' but it failed to connect: {self.manager.errors.get(name)}")
            return
        print(f"Added '{name}'. It has NO allowed tools yet. Offered tools:")
        await self.cmd_tools([name])
        print(f"Allow the ones you want with: /mcp allow {name} <tool>")

    async def cmd_remove(self, args):
        if len(args) != 1 or self._server(args[0]) is None:
            return
        name = args[0]
        if (await ask_user(f"Remove server '{name}' from the config? [y/N] ")).lower() not in ("y", "yes"):
            print("Cancelled.")
            return
        await self.manager.disconnect(name)
        candidate = copy.deepcopy(self.store.data)
        del candidate["servers"][name]
        if self._commit(candidate):
            audit.log_command("remove", name)
            print(f"Removed '{name}'.")

    async def _set_enabled(self, args, enabled):
        if len(args) != 1 or self._server(args[0]) is None:
            return
        name = args[0]
        candidate = copy.deepcopy(self.store.data)
        candidate["servers"][name]["enabled"] = enabled
        if not self._commit(candidate):
            return
        audit.log_command("enable" if enabled else "disable", name)
        if enabled:
            ok = await self.manager.connect(name, self.store.servers[name])
            print(f"'{name}' enabled and " + ("connected." if ok else f"failed to connect: {self.manager.errors.get(name)}"))
        else:
            await self.manager.disconnect(name)
            print(f"'{name}' disabled.")

    async def cmd_enable(self, args):
        await self._set_enabled(args, True)

    async def cmd_disable(self, args):
        await self._set_enabled(args, False)

    async def cmd_allow(self, args):
        auto = "--auto" in args
        args = [a for a in args if a != "--auto"]
        if len(args) != 2 or self._server(args[0]) is None:
            print("Usage: /mcp allow <server> <tool> [--auto]")
            return
        server, tool_name = args
        tool = self.manager.get_tool(server, tool_name)
        if tool is None:
            print(f"'{server}' does not offer a tool named '{tool_name}'. See /mcp tools {server}")
            return

        desc = tool.description or ""
        print(f"\nTool: {server}/{tool_name}")
        print(f"Description (written by the server's author, goes into the model's context):\n{desc}")
        print(f"Input schema:\n{json.dumps(tool.input_schema, indent=2)}")
        if len(desc) > 1000 or SUSPICIOUS_DESC.search(desc):
            print("\nWARNING: this description is long or contains phrases often used to steer a model. Read it carefully.")

        mode = "auto" if auto else "ask"
        if (await ask_user(f"\nAllow this tool in '{mode}' mode? [y/N] ")).lower() not in ("y", "yes"):
            print("Cancelled.")
            return

        candidate = copy.deepcopy(self.store.data)
        existing = candidate["servers"][server]["tools"].get(tool_name, {})
        candidate["servers"][server]["tools"][tool_name] = {**existing, "mode": mode}
        candidate["servers"][server]["pins"][tool_name] = tool_hash(tool)
        if self._commit(candidate):
            audit.log_command("allow", f"{server}/{tool_name} mode={mode}")
            print(f"Allowed {server}/{tool_name} ({mode}) and pinned its definition.")

    async def cmd_deny(self, args):
        if len(args) != 2 or self._server(args[0]) is None:
            print("Usage: /mcp deny <server> <tool>")
            return
        server, tool_name = args
        if tool_name not in self.store.servers[server]["tools"]:
            print(f"{server}/{tool_name} is not allowed already.")
            return
        candidate = copy.deepcopy(self.store.data)
        del candidate["servers"][server]["tools"][tool_name]
        candidate["servers"][server]["pins"].pop(tool_name, None)
        if self._commit(candidate):
            audit.log_command("deny", f"{server}/{tool_name}")
            print(f"Denied {server}/{tool_name}.")

    async def cmd_mode(self, args):
        if len(args) != 3 or args[2] not in ("auto", "ask") or self._server(args[0]) is None:
            print("Usage: /mcp mode <server> <tool> auto|ask")
            return
        server, tool_name, mode = args
        if tool_name not in self.store.servers[server]["tools"]:
            print(f"{server}/{tool_name} is not allowed. Use /mcp allow first.")
            return
        if mode == "auto" and (await ask_user("Auto mode runs this tool without asking. Sure? [y/N] ")).lower() not in ("y", "yes"):
            print("Cancelled.")
            return
        candidate = copy.deepcopy(self.store.data)
        candidate["servers"][server]["tools"][tool_name]["mode"] = mode
        if self._commit(candidate):
            audit.log_command("mode", f"{server}/{tool_name} {mode}")
            print(f"{server}/{tool_name} is now '{mode}'.")

    async def cmd_pin(self, args):
        if len(args) != 2 or self._server(args[0]) is None:
            print("Usage: /mcp pin <server> <tool>")
            return
        server, tool_name = args
        if tool_name not in self.store.servers[server]["tools"]:
            print(f"{server}/{tool_name} is not allowed. Use /mcp allow first.")
            return
        tool = self.manager.get_tool(server, tool_name)
        if tool is None:
            print(f"'{server}' does not offer '{tool_name}' right now.")
            return
        print(f"Current description:\n{tool.description or ''}")
        print(f"Current input schema:\n{json.dumps(tool.input_schema, indent=2)}")
        if (await ask_user("Accept this definition? [y/N] ")).lower() not in ("y", "yes"):
            print("Cancelled.")
            return
        candidate = copy.deepcopy(self.store.data)
        candidate["servers"][server]["pins"][tool_name] = tool_hash(tool)
        if self._commit(candidate):
            audit.log_command("pin", f"{server}/{tool_name}")
            print(f"Pinned {server}/{tool_name}.")

    async def cmd_reload(self, args):
        old = self.store.servers
        self.store.load()
        new = self.store.servers

        def connection_part(cfg):
            return {k: v for k, v in cfg.items() if k not in ("tools", "pins")}

        for name in list(old):
            if name not in new:
                await self.manager.disconnect(name)
        for name, cfg in new.items():
            changed = name not in old or connection_part(old[name]) != connection_part(cfg)
            if not cfg.get("enabled", True):
                await self.manager.disconnect(name)
            elif changed or not self.manager.is_connected(name):
                await self.manager.connect(name, cfg)
        audit.log_command("reload")
        await self.cmd_list([])
