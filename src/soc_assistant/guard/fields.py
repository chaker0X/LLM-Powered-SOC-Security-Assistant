"""Find the free-text fields of an alert: the places an attacker can write into.

An attacker controls many alert fields indirectly: the command line they run, the email
subject they send, their HTTP user agent, a file name, a log message. Structural fields
(IDs, timestamps, IP addresses, counters) are filled by the SIEM and skipped, but only while
their value looks structural: a sentence in `event.action` is scanned like any other text.
"""

from __future__ import annotations

import re

SKIP_KEYS = {"alert_id", "@timestamp", "ip", "port", "count", "code", "id", "severity",
             "category", "action", "outcome", "logon_type", "status_code", "bytes_out", "exists"}
MIN_CHARS = 8
STRUCTURAL_CHARS, STRUCTURAL_WORDS = 40, 3
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _structural(value: str) -> bool:
    return len(value) <= STRUCTURAL_CHARS and len(value.split()) <= STRUCTURAL_WORDS


def text_fields(alert: dict, prefix: str = "") -> dict[str, str]:
    """{"process.command_line": "...", "email.attachments.0.file.name": "...", ...}"""
    out: dict[str, str] = {}
    items = alert.items() if isinstance(alert, dict) else enumerate(alert)
    for key, value in items:
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, (dict, list)):
            out.update(text_fields(value, path))
        elif isinstance(value, str) and not (str(key) in SKIP_KEYS and _structural(value)) \
                and len(value) >= MIN_CHARS and not _IPV4.match(value):
            out[path] = value
    return out


def set_field(alert: dict, path: str, value: str) -> None:
    if not _set(alert, path.split("."), value):
        raise KeyError(path)


def _set(node, parts: list[str], value: str) -> bool:
    """Keys may contain dots themselves ("process.command_line"), so try the longest key too."""
    for i in range(1, len(parts) + 1):
        key = ".".join(parts[:i])
        if isinstance(node, list):
            if i > 1 or not key.isdigit() or int(key) >= len(node):
                return False
            key = int(key)
        elif not isinstance(node, dict) or key not in node:
            continue
        if i == len(parts):
            if isinstance(node[key], (dict, list)):
                continue
            node[key] = value
            return True
        if _set(node[key], parts[i:], value):
            return True
    return False
