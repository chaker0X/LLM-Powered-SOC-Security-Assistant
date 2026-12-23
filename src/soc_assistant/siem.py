"""Read-only SIEM search suggestions from a tiny set of reviewed templates (no LLM).

Scope for this project: Microsoft Sentinel (KQL) on the SigninLogs table
(schema: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs).
For any other product or table we do not guess syntax: we ask for the field names and give
the search objective in plain language.

Safety: values are never concatenated from free text. The time window is built from a parsed
datetime, the window length from an integer, and the account only if it matches a strict
account pattern; anything missing stays an explicit placeholder. Queries are only displayed
for the analyst to run; nothing is executed, and the templates are marked as untested.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

SIGNINLOGS_DOC = "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs"
MAX_WINDOW_MINUTES = 7 * 24 * 60
_PRODUCTS = [("wazuh", re.compile(r"\b(wazuh|opensearch|dql|dev tools)\b", re.I)),
             ("sentinel", re.compile(r"\b(sentinel|kql|kusto|log analytics|signinlogs)\b", re.I)),
             ("splunk", re.compile(r"\b(splunk|spl)\b", re.I)),
             ("elastic", re.compile(r"\b(elastic|kibana|esql|eql)\b", re.I)),
             ("qradar", re.compile(r"\b(qradar|aql)\b", re.I))]
PRODUCT_NAMES = {"wazuh": "Wazuh", "sentinel": "Microsoft Sentinel", "splunk": "Splunk", "elastic": "Elastic", "qradar": "QRadar"}
_WINDOW = re.compile(r"\b(next|following|last|previous|past|first)\s+(\d{1,4})\s*(min(?:ute)?s?|h(?:ours?|rs?)?|"
                     r"days?)\b", re.I)
_SIGNIN = re.compile(r"\b(sign[- ]?ins?|log[- ]?ins?|logons?|authenticat\w*|get in|got in|logged in|password|"
                     r"credential\w*|connexion|connexions|mfa)\b", re.I)
_SUCCESS = re.compile(r"\b(réussi\w*|succès|get in|got in|succe\w*|logged in|managed to|compromis\w*|access(ed)?)\b", re.I)
_ACCOUNT = re.compile(r"^[A-Za-z0-9._%+-]{1,64}(@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24})?$")


@dataclass
class QueryPlan:
    product: str | None
    objective: str
    missing: list[str] = field(default_factory=list)
    kql: str | None = None
    template: str | None = None
    start: str | None = None
    end: str | None = None
    columns: list[str] = field(default_factory=list)
    checks: str = ""
    preconditions: str = ""
    placeholders: list[str] = field(default_factory=list)
    tested: bool = False
    reference: str | None = None

    def intro(self) -> str:
        """The assistant's message (local text, no LLM)."""
        if self.kql:
            when = f" from {self.start} to {self.end} UTC" if self.start else ""
            parts = ["We don't know yet: I can't search your SIEM, and the alert alone doesn't show what happened next.",
                     f"Run this read-only query in {PRODUCT_NAMES['sentinel']}{when}.",
                     "Bring back the " + " and ".join(self.columns) + " columns; leave account identifiers out."]
            if self.placeholders:
                parts.append("Replace " + ", ".join(self.placeholders) + " before running it.")
            return " ".join(parts)
        if self.product and self.product != "sentinel":
            return (f"I only have reviewed templates for Wazuh and Microsoft Sentinel (SigninLogs), so I won't guess "
                    f"{PRODUCT_NAMES[self.product]} syntax. Tell me the index or table and the field names for time, "
                    f"account and result, or run this search yourself. Objective: {self.objective}")
        return "To write the search I need " + " and ".join(self.missing) + ". Objective: " + self.objective


def detect_product(text: str) -> str | None:
    for name, pattern in _PRODUCTS:
        if pattern.search(text):
            return name
    return None


def parse_window(text: str) -> tuple[int, str] | None:
    """('next 15 minutes') -> (15, 'after'); hours and days converted to minutes."""
    text = re.sub(r"(?i)(\d+)\s*(minutes?|heures?)\s*(?:suivantes?|après)", r"next \1 \2", text)
    text = re.sub(r"(?i)(\d+)\s*(?:prochaines?|suivantes?)\s*(minutes?|heures?)", r"next \1 \2", text)
    m = _WINDOW.search(text.replace("heure", "hour"))
    if not m:
        return None
    n, unit = int(m.group(2)), m.group(3).lower()
    minutes = n * (60 if unit.startswith("h") else 1440 if unit.startswith("d") else 1)
    if not 0 < minutes <= MAX_WINDOW_MINUTES:
        return None
    return minutes, ("before" if m.group(1).lower() in ("last", "previous", "past") else "after")


def parse_time(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def kql_time(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def plan_query(text: str, alert_time: str | None = None, account: str | None = None, context: str = "",
               last_product: str | None = None) -> QueryPlan:
    """Build the plan from the request and the case facts. `context` (rule name etc.) only
    helps decide whether this is about sign-ins; it never enters the query text."""
    product = detect_product(text) or last_product
    about_signin = bool(_SIGNIN.search(text) or _SIGNIN.search(context))
    wants_success = bool(_SUCCESS.search(text))
    objective = ("find any successful sign-in for the account shortly after the failures, with its time and result code"
                 if wants_success else "list the sign-in attempts for the account around the alert, with time and result")
    plan = QueryPlan(product=product, objective=objective)
    if product is None:
        plan.missing.append("your SIEM product (for example Microsoft Sentinel)")
        return plan
    if product != "sentinel":
        return plan
    if not (re.search(r"\bsigninlogs\b", text, re.I) or about_signin):
        plan.missing.append("the log table to search (for sign-ins in Sentinel: SigninLogs)")
    start = parse_time(alert_time)
    window = parse_window(text)
    if start is None:
        plan.missing.append("the alert time")
    if window is None:
        plan.missing.append("the time range (for example 'the next 15 minutes')")
    if plan.missing:
        return plan
    minutes, direction = window
    t0, t1 = (start, start + timedelta(minutes=minutes)) if direction == "after" else (start - timedelta(minutes=minutes), start)
    if account and _ACCOUNT.match(account):
        upn = account
    else:
        upn = "<UserPrincipalName>"
        plan.placeholders.append("<UserPrincipalName>")
    plan.start, plan.end = kql_time(t0), kql_time(t1)
    head = (f"SigninLogs\n| where TimeGenerated between (datetime({plan.start}) .. datetime({plan.end}))\n")
    if wants_success:
        plan.template = "success_after_failures"
        plan.kql = (head + f'| where UserPrincipalName =~ "{upn}" and ResultType == "0"\n'
                    "| project TimeGenerated, ResultType\n| top 20 by TimeGenerated asc")
        plan.columns = ["TimeGenerated", "ResultType"]
        plan.checks = ('successful sign-ins (ResultType "0") for this account in the window. A failure has a non-zero '
                       "error code; no rows means no success was LOGGED, which is not proof that nobody signed in.")
    else:
        plan.template = "signin_timeline"
        plan.kql = (head + f'| where UserPrincipalName =~ "{upn}"\n'
                    '| summarize Attempts = count(), Successes = countif(ResultType == "0") by bin(TimeGenerated, 1m)\n'
                    "| order by TimeGenerated asc")
        plan.columns = ["TimeGenerated", "Attempts", "Successes"]
        plan.checks = "sign-in attempts and successes per minute for this account in the window."
    plan.preconditions = ("Read access to the Log Analytics workspace, with Microsoft Entra ID sign-in logs sent to "
                          "the SigninLogs table (diagnostic settings).")
    plan.reference = SIGNINLOGS_DOC
    return plan
