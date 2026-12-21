"""Append-only JSONL audit log: logs/audit-YYYY-MM-DD.jsonl.

NOTE: tool arguments are logged exactly as the model sent them, so logs may contain
sensitive query terms (usernames, IPs, hostnames). Header and env values are never logged.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path(__file__).parent / "logs"


def _write(entry):
    now = datetime.now(timezone.utc)
    entry = {"ts": now.isoformat(timespec="seconds"), **entry}
    LOG_DIR.mkdir(exist_ok=True)
    path = LOG_DIR / f"audit-{now:%Y-%m-%d}.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str) + "\n")


def log_call(server, tool, args, decision, output_len, duration_ms):
    _write(
        {
            "type": "tool_call",
            "server": server,
            "tool": tool,
            "args": args,
            "decision": decision,
            "output_len": output_len,
            "duration_ms": duration_ms,
        }
    )


def log_command(command, detail=""):
    _write({"type": "command", "command": command, "detail": detail})
