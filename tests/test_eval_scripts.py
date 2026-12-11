"""Evaluation scripts, without Ollama: fake pipelines and fake result files."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from soc_assistant.ingest.documents import Chunk
from soc_assistant.llm.prompts import NO_CONTEXT
from soc_assistant.rag import Retrieval
from soc_assistant.retrieval.hybrid import Hit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))

import answer_eval  # noqa: E402


def _hit(doc_id, text):
    c = Chunk(chunk_id=doc_id + "#0", doc_id=doc_id, title=doc_id, section="", text=text, source_id="attack",
              url="u", license="x", technique_ids=[])
    return Hit(c, 1.0, 0.8, 1, 1)


HITS = [_hit("attack:T1003.001", "LSASS memory dumping with comsvcs MiniDump. Detection: monitor process access "
                                 "to lsass.exe."),
        _hit("aws:IRP-Credential", "Reset compromised credentials and review sign-in activity.")]


class FakePipeline:
    def __init__(self, answer, retrieval):
        self._answer, self._retrieval = answer, retrieval

    def answer(self, question):
        return self._answer, self._retrieval


Q_IN = {"id": "s1", "set": "heldout", "type": "symptom", "question": "LSASS dump?", "gold": ["attack:T1003.001"]}
Q_OUT = {"id": "o1", "set": "heldout", "type": "out_of_scope", "hard": True, "question": "CVSS?", "gold": []}


def test_decisions():
    ok = Retrieval(HITS, 0.8, 0.6)
    assert answer_eval.decide("Monitor access [S1].", ok) == "answered"
    assert answer_eval.decide(NO_CONTEXT, ok) == "model_refused"
    assert answer_eval.decide(NO_CONTEXT, Retrieval(HITS, 0.4, 0.6)) == "gate_refused"
    flagged = Retrieval([], 0.0, 0.6, question_flag=SimpleNamespace(score=0.9))
    assert answer_eval.decide("anything", flagged) == "guard_blocked"


def test_answered_question_records_citations_gold_and_support():
    ans = "Monitor process access to lsass.exe [S1].\nReset the compromised credentials [S2]."
    row = answer_eval.run_one(FakePipeline(ans, Retrieval(HITS, 0.8, 0.6)), Q_IN, 0.3)
    assert row["decision"] == "answered" and row["citations_valid"] and row["cites_gold"]
    assert row["coverage"] == 1.0 and row["claims"] == 2 and row["weak_claims"] == 0
    bad = answer_eval.run_one(FakePipeline("Rotate the KRBTGT key twice [S2]. See [S7].",
                                           Retrieval(HITS, 0.8, 0.6)), Q_IN, 0.3)
    assert not bad["citations_valid"] and bad["invalid_ids"] == ["S7"] and not bad["cites_gold"]
    assert bad["weak_claims"] == 1


def test_report_counts_refusal_accuracy_per_set(tmp_path, monkeypatch):
    monkeypatch.setattr(answer_eval, "RESULTS", tmp_path)
    ok = Retrieval(HITS, 0.8, 0.6)
    rows = [answer_eval.run_one(FakePipeline("Monitor process access to lsass.exe [S1].", ok), Q_IN, 0.3),
            answer_eval.run_one(FakePipeline(NO_CONTEXT, ok), Q_OUT, 0.3),                       # model refused
            answer_eval.run_one(FakePipeline("The score is 10 [S1].", ok), {**Q_OUT, "id": "o2"}, 0.3)]  # false answer
    answer_eval.write_report(rows, 0.3)
    md = (tmp_path / "answer_eval.md").read_text(encoding="utf-8")
    assert "## Heldout set (1 in-scope, 2 out-of-scope)" in md
    assert "| **Refusal accuracy** (right answer/refuse decision) | 2/3" in md
    assert "| Out-of-scope past the gate, then refused by the model | 1/2" in md
    assert "| False answers, easy / hard out-of-scope | 0 / 1 |" in md
    assert "| o2 | heldout | refuse | answered" in md


def test_question_files_load_with_their_set():
    qs = answer_eval.load_questions(["calibration", "heldout"])
    assert {q["set"] for q in qs} == {"calibration", "heldout"} and all("gold" in q for q in qs)


def test_guard_figures_and_comparison_from_fake_results(tmp_path, monkeypatch):
    pytest.importorskip("matplotlib")
    import plot_guard
    m = {"tp": 8, "fp": 1, "fn": 2, "tn": 9, "precision": 0.89, "recall": 0.8, "f1": 0.84, "fpr": 0.1,
         "average_precision": 0.9, "recall_at_1pct_fpr": 0.5, "n_pos": 10, "n_neg": 10}
    res = {"threshold": 0.6, "synthetic_test": m, "alert_fields": m, "public_test": m,
           "family_accuracy": {"override": 1.0, "role_switch": 0.0, "hard_negative": 0.5}}
    for b in ("tfidf", "transformer"):
        (tmp_path / f"guard_eval_{b}.json").write_text(json.dumps(res))
    monkeypatch.setattr(plot_guard, "RESULTS", tmp_path)
    monkeypatch.setattr(plot_guard, "FIGURES", tmp_path / "figures")
    plot_guard.main()
    assert {p.name for p in (tmp_path / "figures").iterdir()} == {
        "guard_confusion_tfidf.png", "guard_confusion_transformer.png", "guard_families.png"}
    table = (tmp_path / "guard_comparison.md").read_text(encoding="utf-8")
    assert table.count("| Held-out wordings |") == 2
