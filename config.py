"""Load, validate and save mcp_servers.json.

The config file holds NO secrets. Secrets live in .env and are referenced as ${VAR}.
Tools are default-deny: a tool not listed under a server's "tools" is never shown to the model.
"""

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from guards import GUARDS

CONFIG_PATH = Path(__file__).parent / "mcp_servers.json"

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SENSITIVE_HEADER_RE = re.compile(r"auth|key|token|secret|cookie|password", re.IGNORECASE)
LITERAL_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+(?!\$\{)\S", re.IGNORECASE)
SECRET_QUERY_RE = re.compile(r"[?&](token|key|password|secret|apikey|api_key|access_token)=", re.IGNORECASE)
URL_USERINFO_RE = re.compile(r"//[^/@\s]*@")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

MODES = {"auto", "ask"}
TRANSPORTS = {"http", "stdio"}


class ConfigError(Exception):
    """Raised with every problem found, one per line."""


def default_config():
    """The Splunk setup the agent shipped with before MCP became pluggable."""
    auto = {"mode": "auto"}
    return {
        "servers": {
            "splunk": {
                "enabled": True,
                "transport": "http",
                "url": "${SPLUNK_MCP_URL}",
                "allow_insecure_http": True,  # the existing Splunk URL is plain http; set by user choice
                "headers": {"Authorization": "Bearer ${SPLUNK_MCP_TOKEN}"},
                "timeout_seconds": 60,
                "tools": {
                    "splunk_run_query": {"mode": "auto", "guard": "splunk_spl"},
                    "splunk_run_saved_search": dict(auto),
                    "splunk_get_indexes": dict(auto),
                    "splunk_get_sourcetypes": dict(auto),
                    "splunk_get_index_info": dict(auto),
                    "splunk_get_metadata": dict(auto),
                    "splunk_list_alerts": dict(auto),
                    "splunk_get_alert_details": dict(auto),
                    "splunk_list_fired_alerts": dict(auto),
                    "splunk_get_fired_alert_details": dict(auto),
                },
                "pins": {},
            }
        }
    }


def expand(value):
    """Replace ${VAR} with values from the environment. Raises naming the missing variable."""

    def sub(match):
        var = match.group(1)
        if var not in os.environ:
            raise ConfigError(f"environment variable {var} is not set (put it in .env)")
        return os.environ[var]

    return VAR_RE.sub(sub, value)


def check_url(url, allow_insecure_http=False):
    """Return an error message if the URL is not acceptable, else None.

    http:// to a non-local host sends any bearer token in cleartext, so it needs the explicit
    per-server opt-in "allow_insecure_http": true.
    """
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return None
    if parsed.scheme == "http" and parsed.hostname:
        if parsed.hostname in LOCAL_HOSTS or allow_insecure_http:
            return None
    return (
        "url must be https:// (http:// is only allowed for localhost, 127.0.0.1 or [::1], "
        'or with "allow_insecure_http": true on that server)'
    )


def validate(config):
    """Return a list of problems (empty list means valid)."""
    errors = []
    if not isinstance(config, dict) or not isinstance(config.get("servers"), dict):
        return ['config must be an object with a "servers" object']

    for name, s in config["servers"].items():
        p = f"server '{name}'"
        if not NAME_RE.match(name) or "__" in name:
            errors.append(f"{p}: name must match ^[a-z0-9][a-z0-9_-]{{0,31}}$ and not contain '__'")
        if not isinstance(s, dict):
            errors.append(f"{p}: must be an object")
            continue

        if not isinstance(s.get("enabled", True), bool):
            errors.append(f"{p}: enabled must be true or false")

        transport = s.get("transport")
        if transport not in TRANSPORTS:
            errors.append(f"{p}: transport must be 'http' or 'stdio' (SSE and OAuth are not supported)")

        timeout = s.get("timeout_seconds", 60)
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 600:
            errors.append(f"{p}: timeout_seconds must be an integer from 1 to 600")

        if transport == "http":
            url = s.get("url")
            if not isinstance(url, str) or not url:
                errors.append(f"{p}: url is required")
            else:
                if URL_USERINFO_RE.search(url) or SECRET_QUERY_RE.search(url):
                    errors.append(f"{p}: url looks like it contains a secret; put it in .env and use ${{VAR}}")
                if "${" not in url:
                    err = check_url(url, s.get("allow_insecure_http") is True)
                    if err:
                        errors.append(f"{p}: {err}")
            if not isinstance(s.get("allow_insecure_http", False), bool):
                errors.append(f"{p}: allow_insecure_http must be true or false")
            headers = s.get("headers", {})
            if not isinstance(headers, dict):
                errors.append(f"{p}: headers must be an object")
                headers = {}
            for hname, hval in headers.items():
                if not isinstance(hval, str):
                    errors.append(f"{p}: header '{hname}' must be a string")
                    continue
                if LITERAL_BEARER_RE.search(hval) or (SENSITIVE_HEADER_RE.search(hname) and "${" not in hval):
                    errors.append(
                        f"{p}: header '{hname}' looks like an inline secret; put it in .env "
                        f"and reference it as ${{VAR}}"
                    )
        elif transport == "stdio":
            if not isinstance(s.get("command"), str) or not s["command"].strip():
                errors.append(f"{p}: command is required")
            args = s.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                errors.append(f"{p}: args must be a list of strings")
            env = s.get("env_passthrough", [])
            if not isinstance(env, list) or not all(isinstance(v, str) and ENV_NAME_RE.match(v) for v in env):
                errors.append(f"{p}: env_passthrough must be a list of environment variable names")

        tools = s.get("tools", {})
        if not isinstance(tools, dict):
            errors.append(f"{p}: tools must be an object")
            tools = {}
        for tname, t in tools.items():
            if not isinstance(t, dict):
                errors.append(f"{p}: tool '{tname}' must be an object")
                continue
            if t.get("mode") not in MODES:
                errors.append(f"{p}: tool '{tname}' mode must be 'auto' or 'ask'")
            guard = t.get("guard")
            if guard is not None and guard not in GUARDS:
                errors.append(f"{p}: tool '{tname}' has unknown guard '{guard}'")

        pins = s.get("pins", {})
        if not isinstance(pins, dict) or not all(isinstance(v, str) for v in pins.values()):
            errors.append(f"{p}: pins must map tool names to hash strings")

    return errors


def load_config(path=CONFIG_PATH):
    path = Path(path)
    if not path.exists():
        return {"servers": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path.name} is not valid JSON: {e}")
    errors = validate(data)
    if errors:
        raise ConfigError("\n".join(errors))
    for s in data["servers"].values():
        s.setdefault("enabled", True)
        s.setdefault("tools", {})
        s.setdefault("pins", {})
        s.setdefault("timeout_seconds", 60)
    return data


def save_config(path, config):
    """Validate, then write atomically (temp file + replace)."""
    errors = validate(config)
    if errors:
        raise ConfigError("\n".join(errors))
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def ensure_config(path=CONFIG_PATH):
    """First run: write the Splunk setup so behaviour matches the old hardcoded agent."""
    path = Path(path)
    if not path.exists():
        save_config(path, default_config())
        return True
    return False


class ConfigStore:
    """The live config. Policy and commands read it on every use, so changes apply immediately."""

    def __init__(self, path=CONFIG_PATH):
        self.path = Path(path)
        self.data = {"servers": {}}

    @property
    def servers(self):
        return self.data["servers"]

    def load(self):
        self.data = load_config(self.path)

    def save(self):
        save_config(self.path, self.data)
