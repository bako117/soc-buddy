"""Per-tool argument guards. A guard returns an error message to block a call, or None to allow it.

Guards are a second line of defence. The real protection is a read-only role in the target system.
"""

import re

# SPL commands that write, delete, send or execute things.
BLOCKED_SPL = re.compile(
    r"\|\s*(outputlookup|outputcsv|collect|mcollect|meventcollect|tscollect|delete|"
    r"sendemail|sendalert|script|run)\b",
    re.IGNORECASE,
)


def splunk_spl(args):
    if BLOCKED_SPL.search(str(args.get("query", ""))):
        return "this query uses a write or execute command and was blocked"
    return None


GUARDS = {"splunk_spl": splunk_spl}
