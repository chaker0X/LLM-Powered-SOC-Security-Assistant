"""Incident report export (Markdown and JSON) built from an existing AlertAnalysis.

No LLM request: everything comes from the analysis already shown on screen. The report
contains no configuration, no API key, no raw alert and not the text of removed injection
payloads (only the names of the fields the guard removed).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

DISCLAIMER = ("AI-generated assessment for decision support, based on synthetic data and public "
              "knowledge sources (MITRE ATT&CK, public incident-response playbooks). An analyst must "
              "verify it before taking action.")


def report_dict(alert_id: str, analysis, seconds: float | None = None, redactions: dict | None = None,
                generated_at: datetime | None = None) -> dict:
    """A plain dict with the report fields. `analysis` is an AlertAnalysis with an incident."""
    inc = analysis.incident
    if inc is None:
        raise ValueError("no incident summary to export")
    scan = analysis.guard_scan
    sources = [{"id": f"S{i}", "title": h.chunk.title, "section": h.chunk.section,
                "type": "MITRE ATT&CK" if h.source_type == "attack" else "Incident-response playbook",
                "url": h.chunk.url}
               for i, h in enumerate(analysis.retrieval.hits, start=1)]
    return {
        "alert_id": alert_id,
        "generated_at": (generated_at or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "severity": inc.severity,
        "technique": {"id": inc.technique_id, "name": inc.technique_name},
        "summary": inc.summary,
        "response_steps": list(inc.response_steps),
        "sources": sources,
        "security_checks": {
            "injection_guard": "off" if scan is None else
            (f"removed {len(scan.findings)} field(s): " + ", ".join(f.field for f in scan.findings)
             if scan.flagged else f"no suspicious content in {scan.scanned_fields} field(s)"),
            "suspicious_instructions_flagged_by_model": inc.suspicious_instructions,
            "citations_valid": bool(analysis.citations and analysis.citations.valid),
            "technique_grounded": analysis.technique_grounded,
            "relevant_playbook_found": not analysis.retrieval.playbook_missing,
            "redactions_before_sending": redactions or {},
            "problems": list(analysis.problems),
        },
        "processing_seconds": round(seconds, 1) if seconds is not None else None,
        "disclaimer": DISCLAIMER,
    }


def report_json(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def report_markdown(data: dict) -> str:
    checks = data["security_checks"]
    lines = [
        f"# Incident report: {data['alert_id']}", "",
        f"- Generated: {data['generated_at']}",
        f"- Severity: **{data['severity'].upper()}**",
        f"- MITRE ATT&CK technique: **{data['technique']['id']}** {data['technique']['name']}",
    ]
    if data.get("processing_seconds") is not None:
        lines.append(f"- Processing time: {data['processing_seconds']} s")
    lines += ["", "## Summary", "", data["summary"], "", "## Recommended response", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(data["response_steps"], start=1)]
    lines += ["", "## Sources", ""]
    lines += [f"- [{s['id']}] {s['title']}" + (f" > {s['section']}" if s["section"] else "")
              + f" ({s['type']}) {s['url']}" for s in data["sources"]]
    lines += ["", "## Security checks", "",
              f"- Injection guard: {checks['injection_guard']}",
              f"- Suspicious instructions flagged by the model: {'yes' if checks['suspicious_instructions_flagged_by_model'] else 'no'}",
              f"- Citations valid: {'yes' if checks['citations_valid'] else 'no'}",
              f"- Technique grounded in the sources: {'yes' if checks['technique_grounded'] else 'no'}",
              f"- Relevant response playbook found: {'yes' if checks['relevant_playbook_found'] else 'no'}"]
    if checks["redactions_before_sending"]:
        lines.append("- Redacted before sending to the cloud LLM: "
                     + ", ".join(f"{k.lower()} x{v}" for k, v in checks["redactions_before_sending"].items()))
    if checks["problems"]:
        lines.append("- Problems: " + "; ".join(checks["problems"]))
    lines += ["", "---", "", f"*{data['disclaimer']}*", ""]
    return "\n".join(lines)


# ---- Case report (Phase 4: pasted alerts and analyst evidence) -------------------------------------
def case_report_dict(case, generated_at: datetime | None = None) -> dict:
    """Report of the active case from what is already on screen (no LLM call). Contains no
    original pasted text, no raw result rows, no evaluation label and no removed payload."""
    a = case.analysis
    inc = getattr(a, "incident", None)
    data = report_dict(case.case_id, a, case.analysis_seconds, case.analysis_redactions, generated_at) if inc else {
        "alert_id": case.case_id,
        "generated_at": (generated_at or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        "severity": None, "technique": None,
        "summary": "No AI summary: the knowledge base had no close enough match for this alert."
                   if a is not None and a.refused else "No validated AI summary is available.",
        "response_steps": [], "sources": [], "security_checks": {}, "processing_seconds": None,
        "disclaimer": DISCLAIMER}
    data["case"] = {"id": case.case_id, "title": case.title, "origin": case.source,
                    "reported_severity": case.alert.get("rule", {}).get("severity"),
                    "window_minutes": case.alert.get("details", {}).get("window_minutes"),
                    "removed_by_injection_guard": list(case.removed_fields)}
    if inc:
        supplied = case.alert.get("rule", {}).get("severity")
        if isinstance(supplied, str) and supplied.lower() in {"low", "medium", "high", "critical"}:
            data["severity"] = supplied.lower()
        from soc_assistant.case import check_references, needs_authorization, observation_values
        refs = check_references(inc.cited_text(), len(data["sources"]), 0, observation_values(case, initial=True))
        checks = data["security_checks"]
        checks["citations_valid"] = bool(refs.sources_cited or refs.case_refs) and not refs.problems()
        checks["problems"] = refs.problems()
        if a.retrieval.playbook_missing:
            checks["problems"].append("No relevant playbook was retrieved. Verify suggested steps before use.")
        if not a.technique_grounded:
            checks["problems"].append("Verify the proposed technique against the retrieved sources.")
        data["technique"]["status"] = "hypothesis"
        data["response_steps"] = [s + (" (requires confirmed compromise and analyst authorization)"
                                       if needs_authorization(s) else "") for s in data["response_steps"]]
    data["evidence"] = [{"label": e.label, "kind": e.kind, "rows": len(e.rows), "columns": e.columns}
                        for e in case.evidence]
    data["supplements"] = [f"Observation {i} · {item.get('rule', {}).get('name', 'Additional context')} [Alert]"
                           for i, item in enumerate(case.supplements, 1)]
    s = case.assessment
    data["timeline"] = [{"time": t, "event": event, "reference": f"[{ref}]"}
                        for t, ref, event in s.timeline] if s else []
    data["updated_assessment"] = None if s is None else {
        "headline": s.headline, "detail": s.subline,
        "statements": [f"{t} [{ref}]" for t, ref in s.statements],
        "next_check": s.next_check, "unknowns": s.unknowns, "compromise": s.compromise}
    return data


def chat_report(data, french=False):
    """Compact view of the same report, without an additional model request."""
    def tr(fr, en):
        return fr if french else en

    severity = str(data["case"].get("reported_severity") or "").lower()
    if french:
        severity = {"high": "élevée", "medium": "moyenne", "low": "faible", "critical": "critique"}.get(severity, severity)
    header = f"**{data['case']['title']}**"
    if severity:
        header += tr(" · Gravité ", " · Severity ") + severity
    window = data["case"].get("window_minutes")
    if str(window).isdigit():
        header += tr(" · Fenêtre de ", " · Window of ") + f"{window} min"
    rows = [header + " [Alert]"]
    assessment = data["updated_assessment"]
    if not french:
        rows.append("**Initial assessment**  \n" + data["summary"])
    events = data["timeline"]
    if events:
        rows.append(tr("**Observations (heures indiquées)**", "**Observations (reported times)**"))
        for item in events:
            event = item["event"]
            if french:
                event = {"success": "connexion réussie", "failure": "échec",
                         "session closed": "session fermée", "unknown": "résultat inconnu",
                         "alert raised": "alerte"}.get(event, event.replace("failures", "échecs"))
            rows.append(f"- {item['time']} · {event} {item['reference']}")
    technique = data["technique"]
    if technique and data["security_checks"]["technique_grounded"] and technique["id"] != "UNKNOWN":
        ref = next((s["id"] for s in data["sources"] if s["title"].startswith(technique["id"] + " ")), None)
        if ref:
            rows.append(tr("**Hypothèse**", "**Hypothesis**") + f" · {technique['id']} {technique['name']} [{ref}]")
    if assessment:
        if not events:
            rows.extend(assessment["statements"])
        if french:
            rows.append("**Conclusion** · Compromission non confirmée. Vérifiez la portée des journaux et la correspondance du compte.")
            if any(e["event"] == "success" for e in events):
                rows.append("Une connexion réussie ne prouve pas une compromission. Le titulaire la reconnaît-il ?")
        else:
            rows.extend(["**Conclusion** · Compromise remains unconfirmed. " + assessment["detail"],
                         "**Missing evidence** · " + " ".join(assessment["unknowns"]),
                         "**Next check** · " + assessment["next_check"]])
    elif data["response_steps"]:
        rows.append(data["response_steps"][0])
    return "\n\n".join(rows)


def case_report_markdown(data: dict) -> str:
    if data.get("technique") and data.get("severity"):
        body = report_markdown(data).split("\n---\n")[0].rstrip()
        body = body.replace(f"# Incident report: {data['alert_id']}", f"# Incident report: {data['case']['title']}", 1)
    else:
        body = "\n".join([f"# Incident report: {data['case']['title']}", "",
                          f"- Generated: {data['generated_at']}", "", "## Summary", "", data["summary"]])
    lines = [body, "", f"- [Alert] Case: {data['case']['id']} ({data['case']['origin']} alert)"]
    if data.get("technique"):
        lines.append("- The ATT&CK technique is a hypothesis from the AI analysis, not a confirmed finding.")
    lines.extend(f"- {item}" for item in data.get("supplements", []))
    if data.get("timeline"):
        lines += ["", "## Timeline (reported clock times)", ""]
        lines.extend(f"- {e['time']} · {e['event']} {e['reference']}" for e in data["timeline"])
    u = data.get("updated_assessment")
    if u:
        lines += ["", "## Updated assessment", "", f"**{u['headline']}** {u['detail']}", ""]
        lines += [f"- {t}" for t in u["statements"]]
        lines += ["", f"Compromise: {u['compromise']}", "", "## Next check", "", u["next_check"]]
        if u["unknowns"]:
            lines += ["", "Still unknown: " + "; ".join(u["unknowns"])]
    if data["evidence"]:
        lines += ["", "## Analyst-provided evidence", ""]
        lines += [f"- {e['label']}: {e['kind']}, {e['rows']} row(s)" + (f", columns {', '.join(e['columns'])}"
                                                                        if e["columns"] else "") for e in data["evidence"]]
    lines += ["", "---", "", f"*{data['disclaimer']}*", ""]
    return "\n".join(lines)
