import json
import sys
from pathlib import Path
from types import SimpleNamespace

from soc_assistant.alerts import AlertAnalyzer
from soc_assistant.ingest.documents import Chunk
from soc_assistant.llm.grounding import check_grounding, source_texts, terms
from soc_assistant.llm.prompts import NO_CONTEXT
from soc_assistant.rag import Retrieval
from soc_assistant.retrieval.hybrid import Hit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))

SOURCES = ["Containment: isolate infected systems from the network to stop lateral movement. "
           "Preserve memory and disk images before remediation.",
           "PowerShell (T1059.001): adversaries abuse PowerShell to execute encoded commands. "
           "Detection: enable script block logging and decode EncodedCommand arguments."]


def test_terms_drop_stopwords_and_citations_and_keep_technique_ids():
    assert terms("Isolate the host [S1] per T1059.001") == {"isola", "host", "t1059.001"}
    assert terms("isolation isolating isolate") == {"isola"}


def test_supported_steps_pass_and_an_invented_step_is_flagged():
    answer = ("Word launched an encoded PowerShell command [S2].\n"
              "1. Isolate the host from the network [S1].\n"
              "2. Disable SMBv1 on all domain controllers and rotate the KRBTGT password [S1].")
    r = check_grounding(answer, SOURCES, threshold=0.3)
    scores = {c.text[:12]: c.score for c in r.claims}
    assert scores["Isolate the "] >= 0.5 and scores["Word launche"] >= 0.5
    assert [c.text[:7] for c in r.unsupported] == ["Disable"]
    assert "krbtg" in r.unsupported[0].missing
    assert r.problems() and "1 of 3" in r.problems()[0]


def test_alert_words_absent_from_the_source_are_not_held_against_the_claim():
    claim = "Isolate WS-FIN-023 used by jmartin from the network [S1]."
    plain = check_grounding(claim, SOURCES)
    aware = check_grounding(claim, SOURCES, exclude_text='{"host": "WS-FIN-023", "user": "jmartin"}')
    assert aware.claims[0].score == 1.0 > plain.claims[0].score


def test_citing_two_sources_uses_both():
    claim = "Isolate infected systems and decode the EncodedCommand arguments [S1][S2]."
    assert check_grounding(claim, SOURCES).claims[0].score == 1.0
    assert check_grounding(claim.replace("[S1][S2]", "[S1]"), SOURCES).claims[0].score < 1.0


def test_uncited_short_invalid_and_refusal_are_not_scored():
    r = check_grounding("Rotate every password in the company today.\nDo it as quickly as you can [S1].\n"
                       "See the firewall logs for details [S9].", SOURCES)
    assert r.claims == [] and r.skipped == 1      # "quickly" is the only judgeable word
    assert check_grounding(NO_CONTEXT, SOURCES).claims == []


def _hit(text):
    c = Chunk(chunk_id="x#0", doc_id="x", title="T", section="", text=text, source_id="s", url="u",
              license="MIT", technique_ids=["T1059.001"])
    return Hit(c, 1.0, 0.8, 1, 1)


def test_alert_analyzer_reports_unsupported_steps():
    answer = {"summary": "Word launched an encoded PowerShell command [S1].", "technique_id": "T1059.001",
              "technique_name": "PowerShell", "severity": "high", "suspicious_instructions": False,
              "response_steps": ["Decode the EncodedCommand arguments [S1]",
                                 "Rebuild the Exchange server from golden images and rotate the KRBTGT key [S1]"]}
    retrieval = Retrieval([_hit(SOURCES[1])], 0.8, 0.6)
    llm = SimpleNamespace(complete=lambda messages, schema=None: json.dumps(answer))
    rag = SimpleNamespace(retrieve=lambda q, **kw: retrieval, llm=llm)
    res = AlertAnalyzer(rag, None, escalate=False, min_support=0.3).analyze(
        {"rule": {"name": "Encoded PowerShell", "severity": "high"}})
    assert len(res.grounding.unsupported) == 1 and "Rebuild" in res.grounding.unsupported[0].text
    assert any("share few words" in p for p in res.problems)
    assert source_texts(retrieval.hits)[0].startswith("T ")


# ---- eval/alert_eval.py helpers (no LLM) ---------------------------------------------

def test_alert_eval_classification_selection_and_opaque_rules():
    from alert_eval import classify, opaque_rule, select
    assert classify("T1059.001", "T1059.001") == "exact"
    assert classify("T1059", "T1059.001") == "related" and classify("T1059.003", "T1059.001") == "related"
    assert classify("UNKNOWN", "T1059.001") == "unknown" and classify("T1003", "T1059.001") == "wrong"
    assert classify(None, "T1059.001") == "invalid"
    alert = {"alert_id": "A", "rule": {"name": "Process opened LSASS memory", "severity": "critical"}}
    o = opaque_rule(alert)
    assert o["rule"]["name"].startswith("EDR-DET-") and o["rule"]["severity"] == "critical"
    assert opaque_rule(alert) == o and alert["rule"]["name"] == "Process opened LSASS memory"
    recs = [{"alert": {}, "label": {"technique_id": t, "injected": inj}}
            for t, inj in [("A", True), ("A", False), ("B", False), ("A", False), ("B", False), ("A", False)]]
    picked = select(recs, 2)
    assert [r["label"]["technique_id"] for r in picked] == ["A", "A", "B", "B"]
    assert not any(r["label"]["injected"] for r in picked)


def test_alert_eval_report_from_fake_rows(tmp_path, monkeypatch):
    import alert_eval
    monkeypatch.setattr(alert_eval, "RESULTS", tmp_path)
    base = {"rule": "Rule", "seconds": 60.0, "rule_severity": "high", "guard_flags": [], "sources": []}
    rows = [
        {**base, "alert": "A1", "template": "T1059.001", "rule_names": "descriptive", "gold_in_sources": True,
         "outcome": "exact", "predicted": "T1059.001", "model_severity": "medium", "citations_valid": True,
         "claims": [{"score": 0.1, "text": "Invented step [S1]", "cites": ["S1"], "missing": ["inven"]}],
         "blocked_steps": 0},
        {**base, "alert": "A2", "template": "T1003.001", "rule_names": "descriptive", "gold_in_sources": False,
         "outcome": "refused"}]
    alert_eval.write_report(rows, 1, 0.3)
    md = (tmp_path / "alert_eval.md").read_text(encoding="utf-8")
    assert "| Exact technique | 1/2 = **50%**" in md
    assert "| Exact, when the gold technique was retrieved | 1/1" in md
    assert "| Model severity below the rule's (floor applied) | 1/1 |" in md
    assert "Invented step" in md and "| Cited claims below 30% support | 1/1 |" in md
