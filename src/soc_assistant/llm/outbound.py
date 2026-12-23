"""Outbound data protection: what may leave the machine when a cloud LLM is used.

Phase 1 scope (a fuller security phase follows). Two layers, both cloud-only:

1. Alert fields (`redact_alert`, called by the alert analyzer before the prompt is built):
   identity fields (host, user, account, sender address, IPs, user-profile paths) become
   stable placeholders such as HOST_1. The same value always gets the same placeholder,
   so the model still sees that two fields name the same host. The original alert stays
   local: retrieval, the injection guard and the UI use it, and placeholders in the
   model's answer are restored locally.
2. Every outgoing message (`protect_messages`, called by the LLM client): secrets are
   replaced by [REDACTED_SECRET] (never restored), remaining IP and e-mail addresses by
   placeholders, runs of blank space are collapsed, and a request that carries evaluation
   labels (ground truth) is blocked.

Any failure here raises OutboundBlocked and the request is not sent.
ATT&CK IDs (T1059.001), source citations ([S1]), hashes, domains and URLs are kept: they are
the technical facts the analysis needs, and the project's alerts are synthetic.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

SECRET = "[REDACTED_SECRET]"

# Alert fields whose values identify people, machines or accounts -> placeholder prefix.
IDENTITY_FIELDS = {
    "destination.hostname": "HOST", "source.hostname": "HOST", "destination_host": "HOST",
    "source_host": "HOST", "details.destination_host": "HOST", "details.source_host": "HOST",
    "host.name": "HOST", "host.hostname": "HOST", "host.ip": "IP",
    "user.name": "USER", "user.email": "EMAIL", "user.id": "USER",
    "source.ip": "IP", "destination.ip": "IP", "client.ip": "IP", "server.ip": "IP",
    "email.from.address": "EMAIL", "email.to.address": "EMAIL",
    "cloud.account.id": "ACCOUNT",
}
# Keys that only exist in evaluation data. Their presence means ground truth would leak.
LABEL_KEYS = ("label", "ground_truth", "injection_field", "technique_label")
_LABEL_KEY_RE = re.compile(r'"(?:%s)"\s*:' % "|".join(LABEL_KEYS))

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                          # AWS access key id
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),                               # Groq
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),                   # OpenAI style
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),                       # Slack
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),   # JWT
]
# "password=x", "Authorization: Bearer x", "api_key: x" -> keep the name, hide the value.
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)"
    r"(\"?\s*[=:]\s*)(?!\[REDACTED)(\"[^\"]{3,}\"|'[^']{3,}'|[^\s\"',;]{3,})")
# Credentials passed on a command line, common in process alerts. Group 1 is kept.
_NEW = r"(?!\[REDACTED|[/|&;])"
_CLI_SECRETS = [
    re.compile(r"(?i)(\bnet1?(?:\.exe)?\s+user\s+(?!/)[^\s/]+\s+)" + _NEW + r"[^\s\"]+(?=\s+/|\s*(?:$|[\"&|;\n]))"),
    re.compile(r"(?i)(\bnet1?(?:\.exe)?\s+use\s+(?:[a-z*]:?\s+)?\\\\\S+\s+)" + _NEW + r"[^\s\"]+(?=\s+/)"),
    re.compile(r"(?i)(\bnet1?(?:\.exe)?\s+use\b[^\n|;&]*?/user:\S+\s+)" + _NEW + r"[^\s\"]+"),
    re.compile(r"(?i)((?<!\S)(?:--?(?:password|passwd|pwd|pass|token|secret|client[-_]secret|api[-_]?key)|/(?:rp|pass|password))\s+)"
               + r"(?!-)" + _NEW + r"(?:\"[^\"]+\"|'[^']+'|[^\s\"',;]+)"),
    re.compile(r"(?i)(\b(?:psexec(?:64)?|paexec|sshpass|plink|pscp)(?:\.exe)?\b[^\n|;&]*?\s-pw?\s+)" + _NEW + r"[^\s\"]+"),
    re.compile(r"(?i)(\b(?:curl|wget)(?:\.exe)?\b[^\n|;&]*?\s(?:-u|--user)\s+[\"']?[^\s:\"']+:)" + _NEW + r"[^\s\"']+"),
    re.compile(r"(?i)(\bConvertTo-SecureString\s+(?:-String\s+)?)(?!-)" + _NEW + r"(?:\"[^\"]+\"|'[^']+'|[^\s\"']+)"),
    # "the password is X": only when X looks like a password, so "is required" stays readable
    re.compile(r"(?i)(\b(?:password|passwd|pwd|passphrase|mot de passe)\s+(?:is|was|est|était)\s+)" + _NEW
               + r"(?=[^\s,;]*[\d@#$%^&*!])[^\s,;]{4,}"),
]
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
_USER_PATH = re.compile(r"(?i)(\b[a-z]:\\{1,2}users\\{1,2})([^\\\"\s]+)")
_BLANK_RUNS = re.compile(r"[ \t]{3,}|\n{3,}")
_PLACEHOLDER = re.compile(r"<?\b((?:HOST|USER|EMAIL|IP|ACCOUNT|REDACTED_IP|REDACTED_EMAIL)_\d+)\b>?")


class OutboundBlocked(RuntimeError):
    """Mandatory preprocessing failed or found data that must not leave the machine."""


@dataclass
class Redactor:
    """Value <-> placeholder map for one request. Placeholders are stable: a value that
    appears twice gets the same placeholder both times."""
    forward: dict[str, str] = field(default_factory=dict)      # original -> placeholder
    counts: dict[str, int] = field(default_factory=dict)
    secrets: int = 0

    def placeholder(self, value: str, kind: str) -> str:
        if value not in self.forward:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.forward[value] = f"{kind}_{self.counts[kind]}"
        return self.forward[value]

    @property
    def backward(self) -> dict[str, str]:
        return {p: v for v, p in self.forward.items()}

    def restore(self, text: str, json_safe: bool = False) -> str:
        """Put the original values back into the model's answer (locally). With
        json_safe, values are JSON-escaped so a raw JSON answer stays parseable."""
        back = self.backward
        if not back:
            return text

        def sub(m: re.Match) -> str:
            value = back.get(m.group(1))
            if value is None:
                return m.group(0)
            return json.dumps(value)[1:-1] if json_safe else value
        return _PLACEHOLDER.sub(sub, text)

    def summary(self) -> dict[str, int]:
        out = dict(self.counts)
        if self.secrets:
            out["SECRET"] = self.secrets
        return out


def _flatten_paths(value, prefix: str = "") -> Iterator[tuple[str, object]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _flatten_paths(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _flatten_paths(v, prefix)
    else:
        yield prefix, value


def redact_alert(alert: dict, redactor: Redactor | None = None) -> tuple[dict, Redactor]:
    """Copy of the alert with identity values replaced everywhere they appear (in their own
    field and inside free text such as command lines). Raises OutboundBlocked when the
    record carries an evaluation label."""
    if not isinstance(alert, dict):
        raise OutboundBlocked("the alert is not a JSON object")
    if any(k in alert for k in LABEL_KEYS):
        raise OutboundBlocked("the alert carries an evaluation label (ground truth); it is never sent")
    redactor = redactor or Redactor()
    values: list[tuple[str, str]] = []
    for path, value in _flatten_paths(alert):
        kind = IDENTITY_FIELDS.get(path)
        if kind and value not in (None, "") and not re.fullmatch(r"ID_[a-f0-9]{12}", str(value)):
            values.append((str(value), kind))
    for value, kind in values:
        redactor.placeholder(value, kind)
    # Longest values first, so "j.martin" inside "CORP\\j.martin" does not split a longer match.
    ordered = sorted(redactor.forward.items(), key=lambda kv: -len(kv[0]))

    def walk(v):
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, str):
            for original, ph in ordered:
                if original in v:
                    v = v.replace(original, ph)
            return _USER_PATH.sub(lambda m: m.group(0) if m.group(2) in redactor.backward
                                  else m.group(1) + redactor.placeholder(m.group(2), "USER"), v)
        return v
    return walk(copy.deepcopy(alert)), redactor


def scrub_secrets(text: str, redactor: Redactor, extra_secrets: tuple[str, ...] = ()) -> str:
    def hide(m: re.Match) -> str:
        redactor.secrets += 1
        return SECRET
    for s in extra_secrets:                       # e.g. the configured API key itself
        if s and s in text:
            redactor.secrets += text.count(s)
            text = text.replace(s, SECRET)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(hide, text)
    text = _URL_CREDENTIALS.sub(lambda m: (hide(m), m.group(1) + SECRET + "@")[1], text)
    text = _BEARER.sub(lambda m: (hide(m), m.group(1) + " " + SECRET)[1], text)
    for pattern in _CLI_SECRETS:
        text = pattern.sub(lambda m: m.group(1) + hide(m), text)

    def assigned(m):
        value = m[3]
        quote = value[0] if value.startswith(('"', "'")) else ""
        return m[1] + m[2] + quote + hide(m) + quote
    text = _ASSIGNED_SECRET.sub(assigned, text)
    return text


def redact_identifiers(text: str, redactor: Redactor) -> str:
    def ip(m: re.Match) -> str:
        try:
            ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)                     # 999.1.1.1 or a version string: not an IP
        return redactor.placeholder(m.group(0), "REDACTED_IP")
    text = _EMAIL.sub(lambda m: redactor.placeholder(m.group(0), "REDACTED_EMAIL"), text)
    text = re.sub(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", ip, text)
    return _IPV4.sub(ip, text)


@dataclass
class ProtectedRequest:
    messages: list[dict[str, str]]
    redactor: Redactor


def protect_messages(messages: list[dict], extra_secrets: tuple[str, ...] = (),
                     redact_ids: bool = True) -> ProtectedRequest:
    """Mandatory step before a cloud request. Raises OutboundBlocked on any problem."""
    try:
        if not isinstance(messages, list) or not messages:
            raise OutboundBlocked("no messages to send")
        redactor = Redactor()
        out = []
        for m in messages:
            role, content = m.get("role"), m.get("content")
            if role not in ("system", "user", "assistant") or not isinstance(content, str):
                raise OutboundBlocked("a message has an unexpected role or a non-text content")
            if _LABEL_KEY_RE.search(content):
                raise OutboundBlocked("the request contains evaluation labels (ground truth); it is never sent")
            content = scrub_secrets(content, redactor, extra_secrets)
            if redact_ids:
                content = redact_identifiers(content, redactor)
            content = _BLANK_RUNS.sub(lambda b: "\n\n" if "\n" in b.group(0) else "  ", content)
            out.append({"role": role, "content": content})
        return ProtectedRequest(out, redactor)
    except OutboundBlocked:
        raise
    except Exception as e:                        # any bug here must block, not leak
        raise OutboundBlocked(f"outbound data protection failed ({type(e).__name__})") from None


class StreamRestorer:
    """Restores placeholders in a streamed answer. A placeholder can be split across two
    pieces ("HOS" + "T_1"), so a short tail that could still be part of one is held back."""
    HOLD = 24

    def __init__(self, redactor: Redactor):
        self.redactor, self.buffer = redactor, ""

    def feed(self, piece: str) -> str:
        if not self.redactor.forward:
            return piece
        self.buffer += piece
        cut = len(self.buffer) - self.HOLD
        if cut <= 0:
            return ""
        # Do not cut inside a word that may be a placeholder.
        while cut > 0 and (self.buffer[cut - 1].isalnum() or self.buffer[cut - 1] in "_<"):
            cut -= 1
        out, self.buffer = self.buffer[:cut], self.buffer[cut:]
        return self.redactor.restore(out)

    def flush(self) -> str:
        out, self.buffer = self.buffer, ""
        return self.redactor.restore(out)
