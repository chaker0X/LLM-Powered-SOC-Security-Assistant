"""Local preparation of a single submission. Only the masked copy enters a case."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from soc_assistant.case import Evidence, InputError, normalize_alert, parse_alert_text, parse_results
from soc_assistant.conversation import (CLOCK, FAILURES, OUTCOME, CLOSED, looks_like_results,
                                        split_submission)
from soc_assistant.wazuh import is_alert as is_wazuh_alert, to_alert
from soc_assistant.llm.outbound import IDENTITY_FIELDS, Redactor, redact_identifiers, scrub_secrets

_ID = re.compile(r"(?i)^(?:user(?:_?name|principalname|_?id)?|account(?:_?id)?|upn|compte|utilisateur|host(?:name)?|"
                 r"(?:destination|source|dest|src|target|client|server)_?(?:host(?:name)?|user(?:name)?|ip)|"
                 r"server|device(?:name|id)?|computer|machine|ip(?:address)?|email|alert_id|src_ip|dest_ip|address)$")
_SECRET = re.compile(r"(?i)password|passwd|secret|token|api.?key|authorization|cookie|mot.de.passe|^pwd$")
_NAMED = re.compile(
    r"(?i)\b((?:(?:src|dest|source|destination|target)[_. -]?)?"
    r"(?:user(?:[_.]?name|principalname)?|upn|compte|account|utilisateur|host(?:[_.]?name)?|computer|machine|server|serveur|hôte))"
    r"(\s*[:=]\s*|\s+)(?!is\b|was\b|and\b|or\b|est\b|et\b|a\b|has\b|in\b|already\b|"
    r"compromis\w*\b|login\b|owner\b|match\b|name\b|from\b|at\b|sur\b|to\b|for\b|de\b|du\b)"
    r"([\w.@\\-]*[\w-])")
_HOST = re.compile(r"(?i)\b(?:srv|pc|ws|db|web|host|dc|server|laptop|workstation)[-_][\w.-]*\w\b")
# Words that follow "account", "user", "server"... in ordinary questions ("account takeover").
# Anything not listed is still masked: a missed word costs clarity, a missed name costs privacy.
_COMMON = frozenset("""
access account accounts activity activities added administrator agent alert alerts analysis attack attacks audit authentication
backup based baseline behavior behaviour browser can cannot certificate changes client compromise computer configuration
connected connection connections console could created creation credential credentials data did deleted deletion directory
disabled discovery does enabled enumeration event events exploit facing failed file files firewall forgery group groups
hardening has have having hijacking hosted hosting identifier identity infected information inventory isolation
level list locked lockout lockouts log logged logging logon logons logs maintenance management may message might
misconfiguration monitoring must names network object of off on or owner owners page password passwords patching permission
permissions policy privilege privileges process processes profile profiles protection records recovery removal request requests
reset response responsible review role roles room scan security service services session sessions settings shell should side software
state status storage suspended takeover theft that then this token tokens traffic training unlock usage was were
what when where which who why will with without workstation
actif active administrateur affecté après au aussi aux avant avec bloqué ce cet cette ces compromission concerné créé dans dont
doit désactivé du en entra inactif infecté inconnu isolé la le les linux local locale locaux mail ne non normal nouveau ont par pas
pendant peut piraté pour privilégié qui que sans se ses serait son sont suspect suspecte utilisateur utilisateurs verrouillé victime
windows azure admin
""".split())
_COMMON_SUFFIX = frozenset("""
app application applications apps attack attacks based browser client console content database development facing farm filtering forgery
hosted hosting hook hooks interface level like only page pages platform portal proxy root server servers service services shell shells
side site sites style system systems to traffic wide
""".split())
_TOKEN = re.compile(r"[\w@\\-]+(?:\.[\w@\\-]+)*")


def field_kind(name):
    if re.search(r"(?i)ip(?:address)?$", name):
        return "IP"
    if re.search(r"(?i)host|server|serveur|computer|device|machine|hôte", name):
        return "HOST"
    return "USER"


class Mask(Redactor):
    """Use session-keyed aliases so separate submissions can be compared without storing identities."""
    def __init__(self, salt: bytes, known=()):
        super().__init__()
        self.salt = salt
        self.known = set(known)

    def alias(self, value, kind):
        if re.fullmatch(r"ID_[a-f0-9]{12}", value):
            return value
        if "@" in value:
            kind = "EMAIL"
        if kind == "HOST":
            value = value.casefold()
        key = (kind + "\0" + value).encode()
        return "ID_" + hashlib.blake2s(key, key=self.salt, digest_size=6).hexdigest()

    def placeholder(self, value, kind):
        kind = kind.removeprefix("REDACTED_")
        token = self.alias(value, kind)
        self.known.add(token)
        return token

    def text(self, value):
        clean = scrub_secrets(value, self)
        clean = re.sub(r"(?i)\b(?:mot de passe|cookie|authorization|password|pwd|token|secret|api[_-]?key)\s*[:=]\s*[^,;\n]+", "[REDACTED_SECRET]", clean)
        clean = redact_identifiers(clean, self)
        clean = _NAMED.sub(lambda m: m[0] if not m[2].strip() and m[3].casefold() in _COMMON
                           else m[1] + m[2] + self.placeholder(m[3], field_kind(m[1])), clean)
        clean = _HOST.sub(lambda m: m[0] if set(re.split(r"[-_]", m[0].casefold())[1:]) <= _COMMON_SUFFIX
                          else self.placeholder(m[0], "HOST"), clean)
        clean = re.sub(r"(?i)([a-z]:\\+users\\+|/home/)([^/\\\s]+)",
                       lambda m: m[1] + self.placeholder(m[2], "USER"), clean)

        def known_word(match):
            # Match keyed hashes only. No cleartext identity dictionary in the session.
            candidates = {self.alias(match[0], k) for k in ("HOST", "USER", "ACCOUNT", "EMAIL")} & self.known
            if len(candidates) > 1:
                return "[REDACTED_ID]"
            return next(iter(candidates), match[0])
        return _TOKEN.sub(known_word, clean)

    def clean(self, obj, path=""):
        if isinstance(obj, dict):
            return {redact_identifiers(scrub_secrets(k, self), self): self.clean(v, f"{path}.{k}" if path else k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.clean(x, path) for x in obj]
        if _SECRET.search(path):
            return "[REDACTED_SECRET]"
        if obj and (path.casefold() in IDENTITY_FIELDS or _ID.fullmatch(path.split(".")[-1])):
            return self.placeholder(str(obj), IDENTITY_FIELDS.get(path.casefold(), field_kind(path)))
        return self.text(obj) if isinstance(obj, str) else obj

    def names(self, obj, path=""):
        """Mask one-word identities only. They always leave as an alias, so scanning them can
        only raise false alarms; a sentence in a name field is still scanned as written."""
        if isinstance(obj, dict):
            return {k: self.names(v, f"{path}.{k}" if path else k) for k, v in obj.items()}
        if isinstance(obj, str) and path.casefold() in IDENTITY_FIELDS and len(obj.split()) == 1:
            return self.placeholder(obj, IDENTITY_FIELDS[path.casefold()])
        return obj


@dataclass
class Review:
    kind: str
    payload: dict | Evidence
    question: str
    removed: list[str]

    def display(self):
        if isinstance(self.payload, Evidence):
            return self.payload.rows or self.payload.text
        return self.payload


def clock(text: str) -> str:
    m = CLOCK.search(text)
    return f"{int(m[1]):02d}:{m[2]}" if m else ""


def observation_rows(data, guard):
    """Parse only explicit clock/outcome pairs. Never send rejected prose."""
    if (not CLOCK.search(data) or data.startswith(("[", "{")) or
            re.search(r"(?i)^(?:time|date|timestamp|timegenerated)[,;\t]", data)):
        return None
    flagged = guard.check_text(data)[0]
    if re.search(r"(?i)\b(ignore|instructions?|override|reveal|consignes?|oublie)\b", data):
        raise InputError("Unsafe observation")
    same_account = bool(re.search(r"(?i)\b(?:same (?:server and )?account|même compte)\b", data))
    same_server = bool(re.search(r"(?i)\b(?:same server|même serveur)\b", data))
    if (same_account or same_server) and re.search(r"(?i)\b(?:not|different|pas|autre|différent)\b", data):
        return None
    lines = re.split(r"(?:\n+|[.;]\s+|,\s*(?:then|puis)\s+)", data)
    rows = []
    for line in filter(None, (part.strip() for part in lines)):
        if not CLOCK.search(line):
            # A short introductory line may precede a list of events.
            if (not rows and not OUTCOME.search(line) and not CLOSED.search(line)
                    and re.fullmatch(r"(?i)(?:here are|voici|results?|résultats?|j.ai (?:vérifié|consulté)|i checked) [\w -]+[.:]?", line)):
                continue
            return None
        if guard.check_text(line)[0]:
            # A closed vocabulary can yield a time and a category, never free text.
            residue = CLOCK.sub("", CLOSED.sub("", OUTCOME.sub("", line)))
            residue = re.sub(r"(?i)\b(the|a|an|la|une|un|le|de|est|a|été|at|à|utc|ssh|authentication|"
                             r"authentification|connexion|connection|login|tentative|attempt)\b", "", residue)
            if residue.strip(" .,-"):
                raise InputError("Unsafe observation")
            flagged = True
        outcomes = OUTCOME.findall(line)
        closed = CLOSED.findall(line)
        uncertain = re.search(
            r"(?i)\b(pas|non|aucun|sans|no|not|never|unknown|possible|possibly|maybe|may|might|if|"
            r"peut|si|incertain|inconnu|probable|unsure|unconfirmed|ne|jamais)\b|\?", line)
        if len(CLOCK.findall(line)) != 1 or len(outcomes) + len(closed) != 1 or uncertain:
            return None
        outcome = ("closed" if closed else "success" if re.match("réussi|succ", outcomes[0], re.I) else "failed")
        when = clock(line) + (" UTC" if re.search(r"(?i)\bUTC\b", line) else "")
        if re.search(r"\d{4}-\d\d-\d\d|\d:\d\d:\d\d|[+-]\d\d:?\d\d", line):
            return None  # ask for structured input instead of discarding a date or offset
        row = {"Time": when, "Outcome": outcome}
        if re.search(r"(?i)\bSSH\b", line):
            row["Service"] = "SSH"
        if not flagged and re.search(r"(?i)compte|user|account|host|machine|@|\bip\b|serveur|server", line):
            row["Note"] = line
        if same_account:
            row["Claim"] = "same account"
        if same_server:
            row["Context"] = "same server"
        rows.append(row)
    return rows or None


def editable_text(text, salt):
    """Keep the original layout for editing, but never re-display a credential field."""
    cleaned = scrub_secrets(text, Mask(salt))
    if _SECRET.search(text) or re.search(r"(?i)\b(?:pwd|bearer|private key)\b", text):
        # This can include unparseable JSON or a CSV secret column. Ask for a clean paste.
        return ""
    return cleaned


def prepare_review(text, kind, guard, salt, label="Result 1", known=()):
    data, question = split_submission(text)
    if not data or len(text) > 8000:
        raise InputError("Check the submitted data")
    if question and ("\n" in question or len(question) > 500):
        raise InputError("Separate data from the question")
    if question and guard.check_text(question)[0]:
        raise InputError("Question rejected")
    mask = Mask(salt, known)
    if kind == "results_data":
        if re.fullmatch(r"(?i)aucun résultat[.!]?", data):
            data = "no rows"
        if re.fullmatch(r"(?i)(journaux|logs?) manquants[.!]?", data):
            data = "logs missing"
        if data.startswith("{") and not looks_like_results(data):
            data = "[" + data + "]"
        rows = None if looks_like_results(data) else observation_rows(data, guard)
        ev = parse_results(json.dumps(rows) if rows else data, label, guard)
        if any(guard.check_text(c)[0] for c in ev.columns if len(c) > 20):
            raise InputError("Unsafe column")
        if ev.kind == "text" and CLOCK.search(data) and (OUTCOME.search(data) or CLOSED.search(data)):
            raise InputError("Ambiguous observation")
        mask.clean(ev.rows)
        ev.rows = mask.clean(ev.rows)
        ev.columns = list(ev.rows[0]) if ev.rows else [mask.text(c) for c in ev.columns]
        ev.text = mask.text(ev.text)
        return Review(kind, ev, mask.text(question), ["SIEM"] if ev.removed_cells else [])

    raw = parse_alert_text(data)
    if is_wazuh_alert(raw):
        raw = to_alert(raw)
    if any(k in raw for k in ("ground_truth", "label", "injection_field", "technique_label")):
        raise InputError("Remove evaluation labels")
    # Remove secrets before normalization copies extra fields into the search message.
    raw = {k: "[REDACTED_SECRET]" if _SECRET.search(k) else v for k, v in raw.items()}
    if list(raw) == ["message"] and isinstance(raw["message"], str):
        msg = raw["message"]
        if (count := FAILURES.search(msg)) and re.search(r"(?i)connexion|login|sign.in|authenticat", msg):
            raw["rule"] = "Repeated sign-in failures"
            raw["failed_attempts"] = int(count[1])
            if window := re.search(r"(?i)\b(\d+)\s*min(?:ute)?s?\b", msg):
                raw["window_minutes"] = int(window[1])
            if clock(msg):
                raw["time"] = clock(msg) + (" UTC" if "UTC" in msg.upper() else "")
    alert = normalize_alert(raw, "preview")
    if alert.get("alert_id") == "preview":
        alert.pop("alert_id")
    if any(not isinstance(alert.get(k, {}), dict) for k in ("rule", "user", "host", "details")):
        raise InputError("Expected structured fields")
    if any(not isinstance(alert.get(k, {}).get("name", ""), str) for k in ("rule", "user", "host")):
        raise InputError("Expected a name")
    if any(isinstance(v, (dict, list)) for v in alert.get("details", {}).values()):
        raise InputError("Expected simple details")
    if not isinstance(alert.get("@timestamp", ""), str):
        raise InputError("Invalid timestamp")
    # Learn every identity before the guard removes a field: a name flagged by mistake would
    # otherwise stay readable wherever the message repeats it.
    mask.clean(alert)
    scan = guard.scan_alert(mask.names(alert))
    clean = mask.clean(scan.alert)
    # Recheck exactly the normalized version used by the analyzer before consent.
    checked = guard.scan_alert(clean)
    removed = [mask.text(f.field) for f in scan.findings + checked.findings]
    return Review(kind, checked.alert, mask.text(question), removed)
