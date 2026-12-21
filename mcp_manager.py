"""Owns every MCP connection.

anyio rule: each connection uses an anyio task group, which must be entered and exited from the
same task. Call connect/disconnect/close_all ONLY from the main task (the chat loop), never from
asyncio.to_thread, create_task or a callback.
"""

import asyncio
import hashlib
import json
import os
from contextlib import AsyncExitStack

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from config import ConfigError, check_url, expand


def tool_hash(tool):
    """SHA-256 of name + description + schema. Used to pin approved tool definitions."""
    blob = tool.name + (tool.description or "") + json.dumps(tool.input_schema, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _leaf_messages(exc):
    """Flatten (nested) exception groups into plain messages."""
    if isinstance(exc, BaseExceptionGroup):
        out = []
        for sub in exc.exceptions:
            out.extend(_leaf_messages(sub))
        return out
    return [f"{type(exc).__name__}: {exc}"]


class MCPManager:
    def __init__(self):
        self.stacks = {}  # server name -> AsyncExitStack (one per server)
        self.sessions = {}  # server name -> ClientSession
        self.tools = {}  # server name -> list of every tool the server offers
        self.errors = {}  # server name -> last connection error
        self.timeouts = {}  # server name -> call timeout in seconds

    def is_connected(self, name):
        return name in self.sessions

    async def connect(self, name, cfg):
        """Connect one server. Never raises: failures are stored in self.errors."""
        await self.disconnect(name)
        self.errors.pop(name, None)
        secrets = []  # expanded values, scrubbed from any error text
        stack = AsyncExitStack()
        timeout = cfg.get("timeout_seconds", 60)
        try:
            if cfg["transport"] == "http":
                url = expand(cfg["url"])
                insecure = cfg.get("allow_insecure_http") is True
                err = check_url(url, insecure)
                if err:
                    raise ConfigError(err)
                if insecure and not url.startswith("https://") and cfg.get("headers"):
                    print(f"[mcp] WARNING: {name} uses http:// with auth headers; the token is sent unencrypted.")
                headers = {k: expand(v) for k, v in cfg.get("headers", {}).items()}
                secrets += [v for v in headers.values() if len(v) >= 6]
                if "${" in cfg["url"]:
                    secrets.append(url)
                http_client = create_mcp_http_client(headers=headers or None)
                await stack.enter_async_context(http_client)
                read, write = await stack.enter_async_context(
                    streamable_http_client(url, http_client=http_client)
                )
            else:
                # Child process gets ONLY the variables listed in env_passthrough (the mcp library
                # adds a minimal safe set such as PATH and SYSTEMROOT). It never inherits .env.
                env = {}
                for var in cfg.get("env_passthrough", []):
                    if var not in os.environ:
                        raise ConfigError(f"environment variable {var} is not set (put it in .env)")
                    env[var] = os.environ[var]
                    if len(env[var]) >= 6:
                        secrets.append(env[var])
                params = StdioServerParameters(command=cfg["command"], args=cfg.get("args", []), env=env)
                read, write = await stack.enter_async_context(stdio_client(params))

            session = await stack.enter_async_context(ClientSession(read, write))
            await asyncio.wait_for(session.initialize(), timeout)
            tools = (await asyncio.wait_for(session.list_tools(), timeout)).tools
        except BaseException as e:
            if isinstance(e, (KeyboardInterrupt, SystemExit)):
                raise
            msg = "; ".join(_leaf_messages(e))
            if "CancelledError" in msg and "ConfigError" not in msg:
                msg = "could not connect (connection refused, unreachable or timed out)"
            for s in secrets:
                msg = msg.replace(s, "***")
            self.errors[name] = msg
            try:
                await stack.aclose()
            except BaseException:
                pass
            return False

        self.stacks[name] = stack
        self.sessions[name] = session
        self.tools[name] = list(tools)
        self.timeouts[name] = timeout
        return True

    async def disconnect(self, name):
        stack = self.stacks.pop(name, None)
        self.sessions.pop(name, None)
        self.tools.pop(name, None)
        if stack:
            try:
                await stack.aclose()
            except BaseException as e:
                if isinstance(e, (KeyboardInterrupt, SystemExit)):
                    raise

    async def connect_all(self, servers):
        for name, cfg in servers.items():
            if cfg.get("enabled", True):
                await self.connect(name, cfg)

    async def close_all(self):
        for name in list(self.stacks):
            await self.disconnect(name)

    async def refresh(self, name):
        """Re-read a server's tool list so pin checks see changes made mid-session."""
        session = self.sessions.get(name)
        if not session:
            return
        try:
            result = await asyncio.wait_for(session.list_tools(), self.timeouts.get(name, 60))
            self.tools[name] = list(result.tools)
        except Exception:
            pass  # keep the cached list; the call itself will report real failures

    def all_tools(self, name):
        return self.tools.get(name, [])

    def get_tool(self, server, tool_name):
        for t in self.tools.get(server, []):
            if t.name == tool_name:
                return t
        return None

    async def call(self, server, tool_name, args):
        """Call a tool with a timeout. Returns (text, is_error). Never raises for tool failures."""
        session = self.sessions.get(server)
        if not session:
            return f"server '{server}' is not connected", True
        try:
            result = await asyncio.wait_for(
                session.call_tool(tool_name, args), self.timeouts.get(server, 60)
            )
        except asyncio.TimeoutError:
            return f"timed out after {self.timeouts.get(server, 60)}s", True
        except Exception as e:
            return f"call failed: {type(e).__name__}: {e}", True

        text = "\n".join(c.text for c in result.content if hasattr(c, "text"))
        if not text and result.structured_content:
            text = json.dumps(result.structured_content)
        return text, bool(result.is_error)
