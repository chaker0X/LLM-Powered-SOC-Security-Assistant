"""Wazuh: five reviewed investigation queries, and reading pasted Wazuh alerts and results (no LLM).

Wazuh stores alerts in an OpenSearch index. The queries are OpenSearch Query DSL, for Indexer
management > Dev Tools; each has a DQL filter for the Discover page. Neither is Sentinel's KQL.
Field names and rule IDs come from the Wazuh 4.14 ruleset and index template.

The limit that matters most: wazuh-alerts-* holds only events that matched a rule whose level
reaches log_alert_level (3 by default). A process creation that no rule cares about is not
there, so an empty answer may mean "never recorded". Each template states what must be
collected, and carries a detection rule when the default ruleset has none.

Safety: queries are built as Python objects from constants and parsed dates, never from the
user's text. They are displayed only; nothing is executed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from soc_assistant.siem import parse_time, parse_window

INDEX = "wazuh-alerts-*"
RULES_URL = "https://github.com/wazuh/wazuh/tree/v4.14.0/ruleset/rules"
FAILED, SUCCESS = "authentication_failed", "authentication_success"
WIN = "data.win.eventdata."
IP_FIELDS = {"by_source_ip": "data.srcip", "by_windows_ip": WIN + "ipAddress"}      # Linux/network, Windows
NOT_REMOTE = ["-", "127.0.0.1", "::1"]
MIN_FAILURES, MIN_ACCOUNTS = 5, 10
SHOWN = ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description"]
PROCESS = [WIN + f for f in ("user", "image", "commandLine", "parentImage")]


def _like(name: str, pattern: str) -> dict:
    return {"wildcard": {name: {"value": pattern, "case_insensitive": True}}}


def _any(*clauses: dict) -> dict:
    return {"bool": {"should": list(clauses), "minimum_should_match": 1}}


def _search(period: dict, *clauses: dict, fields: list[str] | None = None, aggs: dict | None = None) -> dict:
    body: dict = {"size": 0 if aggs else 50,
                  "query": {"bool": {"filter": [{"range": {"timestamp": period}}, *clauses]}}}
    if aggs:
        body["aggs"] = aggs
    else:
        body["sort"] = [{"timestamp": "asc"}]
        body["_source"] = SHOWN + (fields or [])
    return body


def _per_ip(inner: dict) -> dict:
    """The same count per source address, for the Linux and the Windows field."""
    return {name: {"terms": {"field": ip, "size": 500, "exclude": NOT_REMOTE}, "aggs": inner}
            for name, ip in IP_FIELDS.items()}


def brute_force(period: dict) -> dict:
    inner = {"failures": {"filter": {"term": {"rule.groups": FAILED}},
                          "aggs": {"first": {"min": {"field": "timestamp"}}}},
             "successes": {"filter": {"term": {"rule.groups": SUCCESS}},
                           "aggs": {"last": {"max": {"field": "timestamp"}}}},
             "failures_then_success": {"bucket_selector": {
                 "buckets_path": {"failures": "failures>_count", "first": "failures>first",
                                  "successes": "successes>_count", "last": "successes>last"},
                 "script": f"params.failures >= {MIN_FAILURES} && params.successes > 0 && params.last > params.first"}}}
    return _search(period, {"terms": {"rule.groups": [FAILED, SUCCESS]}}, aggs=_per_ip(inner))


def password_spraying(period: dict) -> dict:
    inner = {"known": {"cardinality": {"field": "data.dstuser"}}, "invalid": {"cardinality": {"field": "data.srcuser"}},
             "windows": {"cardinality": {"field": WIN + "targetUserName"}},
             "many_accounts": {"bucket_selector": {
                 "buckets_path": {"known": "known", "invalid": "invalid", "windows": "windows"},
                 "script": f"params.known + params.invalid + params.windows >= {MIN_ACCOUNTS}"}}}
    return _search(period, {"term": {"rule.groups": FAILED}}, aggs=_per_ip(inner))


def encoded_powershell(period: dict) -> dict:
    command = WIN + "commandLine"
    return _search(period, _any(_like(command, "*powershell*"), _like(command, "*pwsh*")),
                   _any(*(_like(command, f"* {dash}{flag} *") for dash in "-/" for flag in ("e", "ec", "en", "enc")),
                        _like(command, "* -encodedc*")), fields=PROCESS)


def new_account(period: dict) -> dict:
    return _search(period, _any({"term": {"rule.id": "5902"}},
                                {"terms": {"data.win.system.eventID": ["4720", "4728", "4732", "4756"]}}),
                   fields=["data.dstuser", WIN + "targetUserName", WIN + "subjectUserName", WIN + "memberSid"])


SHADOW_PATTERNS = ["*vssadmin*delete*shadows*", "*vssadmin*resize*shadowstorage*", "*wmic*shadowcopy*delete*",
                   "*win32_shadowcopy*", "*wbadmin*delete*", "*bcdedit*recoveryenabled*no*"]


def shadow_copies(period: dict) -> dict:
    return _search(period, _any(*(_like(WIN + "commandLine", p) for p in SHADOW_PATTERNS)), fields=PROCESS)


def _rule(rule_id: int, level: int, pattern: str, description: str, technique: str) -> str:
    return (f'<group name="local,sysmon,windows,">\n  <rule id="{rule_id}" level="{level}">\n'
            f"    <if_group>sysmon_event1</if_group>\n"
            f'    <field name="win.eventdata.commandLine" type="pcre2">{pattern}</field>\n'
            f"    <description>{description}</description>\n    <mitre>\n      <id>{technique}</id>\n    </mitre>\n"
            f"  </rule>\n</group>")


ENCODED_RULE = _rule(100110, 10, r"(?i)\b(powershell|pwsh)(\.exe)?\b.*\s[-/](e|ec|en|enc|encodedc\w*)\s",
                     "PowerShell started with an encoded command", "T1059.001")
SHADOW_RULE = _rule(100111, 13, r"(?i)(vssadmin.+(delete\s+shadows|resize\s+shadowstorage)|wmic.+shadowcopy.+delete|"
                    r"win32_shadowcopy|wbadmin.+delete|bcdedit.+recoveryenabled.+no)",
                    "Backup or shadow copy removal, possible ransomware", "T1490")


@dataclass(frozen=True)
class Template:
    key: str
    technique: str
    title: tuple[str, str]            # (French, English), like every text below
    match: re.Pattern
    build: object                     # period -> request body
    dql: str
    finds: tuple[str, str]
    needs: tuple[str, str]
    false_positives: tuple[str, str]
    empty: tuple[str, str]            # what "no results" does not prove
    rule: str | None = None


_SYSMON = ("Sysmon sur les postes Windows, et son canal d’événements collecté par l’agent Wazuh.",
           "Sysmon on the Windows hosts, with its event channel collected by the Wazuh agent.")
_AUTH = ("Journaux SSH (Linux) ou journal Sécurité (Windows, événements 4624 et 4625).",
         "SSH logs (Linux) or the Security log (Windows, events 4624 and 4625).")
TEMPLATES = [
    Template("password_spraying", "T1110.003", ("Pulvérisation de mots de passe", "Password spraying"),
             re.compile(r"spray\w*|pulv[ée]risation|T1110\.003|(many|several|multiple|plusieurs) (accounts?|comptes?|users?|utilisateurs?)", re.I),
             password_spraying, f"rule.groups: {FAILED}",
             (f"Les adresses IP en échec sur au moins {MIN_ACCOUNTS} comptes différents.",
              f"Source addresses that failed on at least {MIN_ACCOUNTS} different accounts."), _AUTH,
             ("Passerelle VPN, proxy ou NAT partagé par de nombreux utilisateurs.",
              "A VPN gateway, proxy or NAT address shared by many users."),
             ("Une attaque lente ou répartie sur plusieurs adresses reste sous le seuil.",
              "A slow attack, or one spread over many addresses, stays below the threshold.")),
    Template("encoded_powershell", "T1059.001", ("PowerShell encodé", "Encoded PowerShell"),
             re.compile(r"powershell|pwsh|T1059(\.001)?\b", re.I), encoded_powershell,
             f"{WIN}commandLine: *powershell* and {WIN}commandLine: *-e*",
             ("Les processus PowerShell lancés avec une commande encodée.", "PowerShell processes started with an encoded command."),
             _SYSMON, ("Outils d’administration et de déploiement qui encodent leurs scripts.",
                       "Management and deployment tools that encode their scripts."),
             ("La règle Wazuh 92057 exige que PowerShell soit aussi le processus parent. Lancé par Word, par exemple, "
              "il peut ne produire aucune alerte. Ajoutez la règle ci-dessous.",
              "Wazuh rule 92057 requires PowerShell to be the parent too. Started from Word, for example, it may raise "
              "no alert. Add the rule below."), ENCODED_RULE),
    Template("shadow_copies", "T1490", ("Suppression des sauvegardes (rançongiciel)", "Backup removal (ransomware)"),
             re.compile(r"shadow|vssadmin|wbadmin|bcdedit|ransom\w*|ran[çc]on\w*|clichés?|T1490|T1486", re.I), shadow_copies,
             f"{WIN}commandLine: (*vssadmin* or *shadowcopy* or *wbadmin* or *bcdedit*)",
             ("Les commandes qui suppriment les clichés instantanés ou bloquent la restauration.",
              "Commands that delete shadow copies or disable recovery."), _SYSMON,
             ("Logiciel de sauvegarde ou script de maintenance des disques.", "Backup software or a disk maintenance script."),
             ("Wazuh 4.14 n’a pas de règle par défaut pour ces commandes : sans la règle ci-dessous, l’absence de résultat "
              "ne prouve rien.", "Wazuh 4.14 has no default rule for these commands: without the rule below, an empty "
              "result proves nothing."), SHADOW_RULE),
    Template("new_account", "T1136", ("Création de compte ou ajout de droits", "New account or added rights"),
             re.compile(r"T1136|T1098|\b4720\b|\b4732\b|net user|(creat\w*|new|added?|nouve\w*|cré\w*|ajout\w*)\W+(\w+\W+){0,4}?"
                        r"(accounts?|users?|comptes?|utilisateurs?|admin\w*|groupe?s?|droits?|rights|privil\w*)|"
                        r"(accounts?|users?) (was )?(created|added)|(comptes?|utilisateurs?) (\w+ )?(créé|ajouté)", re.I), new_account,
             "rule.id: 5902 or data.win.system.eventID: (4720 or 4728 or 4732 or 4756)",
             ("Les comptes créés et les membres ajoutés à un groupe Windows.", "Accounts created and members added to a Windows group."),
             ("Journal Sécurité Windows avec l’audit de gestion des comptes, ou journaux d’authentification Linux.",
              "Windows Security log with account management auditing, or Linux authentication logs."),
             ("Arrivée d’un employé, support informatique, installation d’un logiciel.",
              "A new employee, the IT help desk, a software installation."),
             ("L’ajout à un groupe Linux tel que sudo n’est pas couvert par cette requête.",
              "Adding a user to a Linux group such as sudo is not covered by this query.")),
    Template("brute_force", "T1110.001", ("Force brute suivie d’un succès", "Brute force followed by a success"),
             re.compile(r"brute|force brute|T1110(\.001)?\b|sign[- ]?ins?|log[- ]?ins?|logged in|logons?|connexions?|authentifi\w*|authenticat\w*|"
                        r"ssh|rdp|mots? de passe|passwords?|échecs?|failures?|failed", re.I), brute_force,
             f"rule.groups: ({FAILED} or {SUCCESS})",
             (f"Les adresses IP avec au moins {MIN_FAILURES} échecs et un succès après le premier échec.",
              f"Source addresses with at least {MIN_FAILURES} failures and a success after the first one."), _AUTH,
             ("Utilisateur qui se trompe puis réussit, ou compte de service dont le mot de passe a changé.",
              "A user who mistypes and then succeeds, or a service account whose password changed."),
             ("Une réussite depuis une autre adresse IP n’apparaît pas. Un succès ne prouve pas non plus une compromission.",
              "A success from another address does not appear. A success does not prove a compromise either.")),
]


@dataclass
class WazuhPlan:
    product: str = "wazuh"
    template: Template | None = None
    query: dict | None = None
    start: str = ""
    end: str = ""
    assumed_period: bool = False
    tested: bool = False
    choices: list[Template] = field(default_factory=list)

    @property
    def code(self) -> str:
        return f"GET {INDEX}/_search\n" + json.dumps(self.query, indent=2)


def choose(text: str, context: str = "") -> Template | None:
    """The scenario named in the request, else the one the open case is about."""
    return next((t for source in (text, context) for t in TEMPLATES if source and t.match.search(source)), None)


def plan(text: str, alert_time: str | None = None, context: str = "", now: datetime | None = None) -> WazuhPlan:
    template = choose(text, context)
    if template is None:
        return WazuhPlan(choices=TEMPLATES)
    window, moment = parse_window(text), parse_time(alert_time)
    if moment and window:
        length = timedelta(minutes=window[0])
        start, end = (moment, moment + length) if window[1] == "after" else (moment - length, moment)
    elif moment:
        start, end = moment - timedelta(hours=1), moment + timedelta(hours=1)
    else:
        end = now or datetime.now(timezone.utc)
        start = end - (timedelta(minutes=window[0]) if window else timedelta(hours=24))
    first, last = (d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") for d in (start, end))
    return WazuhPlan(template=template, query=template.build({"gte": first, "lte": last}), start=first, end=last,
                     assumed_period=window is None)


# ---- Reading what the analyst pastes ---------------------------------------------------------------
def _at(node, path: str):
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def _first(event: dict, *paths: str):
    return next((v for v in (_at(event, p) for p in paths) if v not in (None, "", "-")), None)


def _iso(value) -> str | None:
    """Wazuh writes +0000; use the standard +00:00."""
    return re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", value) if isinstance(value, str) else None


def is_alert(raw) -> bool:
    event = raw.get("_source", raw) if isinstance(raw, dict) else None
    return (isinstance(event, dict) and isinstance(event.get("rule"), dict) and "description" in event["rule"]
            and ("agent" in event or "manager" in event or "decoder" in event))


def _severity(level) -> str | None:
    """Wazuh dashboard bands: 0-6 low, 7-11 medium, 12-14 high, 15+ critical."""
    try:
        level = int(level)
    except (TypeError, ValueError):
        return None
    return "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low"


ACCOUNT_PATHS = ("data.dstuser", WIN + "targetUserName", WIN + "user", "data.srcuser")
IP_PATHS = ("data.srcip", WIN + "ipAddress")


def to_alert(raw: dict) -> dict:
    """A Wazuh alert -> the ECS-like fields the analyzer and the masking know. Unknown fields are
    dropped, so an unmasked identity cannot slip through under a name we do not handle."""
    e = raw.get("_source", raw)
    pairs = {
        "alert_id": e.get("id") or raw.get("_id"), "@timestamp": _iso(e.get("timestamp") or e.get("@timestamp")),
        "rule.name": _at(e, "rule.description"), "rule.severity": _severity(_at(e, "rule.level")),
        "host.name": _at(e, "agent.name"), "host.ip": _at(e, "agent.ip"), "user.name": _first(e, *ACCOUNT_PATHS),
        "source.ip": _first(e, *IP_PATHS), "process.name": _at(e, WIN + "image"),
        "process.command_line": _at(e, WIN + "commandLine"), "process.parent.name": _at(e, WIN + "parentImage"),
        "file.path": _at(e, "syscheck.path"), "url.full": _at(e, "data.url"), "message": e.get("full_log"),
        "details.rule_id": _at(e, "rule.id"), "details.rule_level": _at(e, "rule.level"),
        "details.repeated": _at(e, "rule.firedtimes"),
    }
    # rule.mitre is Wazuh's own mapping and can mislead (failed logons are tagged T1531), so it
    # is shown as a claim and never used to choose sources.
    claimed = _at(e, "rule.mitre.id")
    if claimed:
        pairs["details.wazuh_mitre"] = ", ".join(map(str, claimed)) if isinstance(claimed, list) else str(claimed)
    alert: dict = {}
    for path, value in pairs.items():
        if value in (None, "") or isinstance(value, (dict, list)):
            continue
        *parents, last = path.split(".")
        node = alert
        for key in parents:
            node = node.setdefault(key, {})
        node[last] = value
    return alert


def is_response(raw) -> bool:
    return isinstance(raw, dict) and (isinstance(raw.get("aggregations"), dict) or isinstance(_at(raw, "hits.hits"), list))


def _outcome(event: dict) -> str:
    groups = _at(event, "rule.groups") or []
    return "success" if SUCCESS in groups else "failed" if FAILED in groups else "unknown"


def _event_row(event: dict) -> dict:
    row = {"timestamp": _iso(event.get("timestamp")), "rule_id": _at(event, "rule.id"), "rule": _at(event, "rule.description"),
           "host": _at(event, "agent.name"), "user": _first(event, *ACCOUNT_PATHS), "source_ip": _first(event, *IP_PATHS),
           "command_line": _at(event, WIN + "commandLine")}
    if _at(event, "rule.groups"):
        row["outcome"] = _outcome(event)
    return {k: str(v) for k, v in row.items() if v not in (None, "")}


def response_rows(raw: dict) -> list[dict]:
    """A Dev Tools answer -> one row per source address (counts) or per event."""
    rows = []
    for name in IP_FIELDS:
        for b in _at(raw, f"aggregations.{name}.buckets") or []:
            row = {"source_ip": str(b.get("key"))}
            if "failures" in b:
                row.update(failures=str(_at(b, "failures.doc_count") or 0), successes=str(_at(b, "successes.doc_count") or 0),
                           first_failure=str(_at(b, "failures.first.value_as_string") or ""),
                           last_success=str(_at(b, "successes.last.value_as_string") or ""))
            elif "known" in b:
                row.update(failures=str(b.get("doc_count", 0)),
                           accounts=str(int(sum(_at(b, f"{k}.value") or 0 for k in ("known", "invalid", "windows")))))
            rows.append(row)
    return rows or [_event_row(h["_source"]) for h in _at(raw, "hits.hits") or [] if isinstance(h.get("_source"), dict)]


def event_rows(items: list) -> list[dict]:
    """A list of exported alerts -> the same event rows."""
    return [_event_row(i.get("_source", i)) for i in items]
