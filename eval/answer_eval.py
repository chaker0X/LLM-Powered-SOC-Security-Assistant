"""Answer quality: what the model WRITES for chat questions.

Run:  python eval/answer_eval.py [--set calibration|heldout|both] [--limit N]   (or `make eval-answers`)
Needs: Ollama with the configured model, the index (`make index`), the guard (`make guard-train`).
Questions the gate refuses cost nothing; each answered one takes 15-60 s on the project laptop.
Results: eval/results/answer_eval.{md,jsonl}.

Spec §6, "Génération": valid-citation rate and refusal accuracy. retrieval_eval.py and
calibrate_refusal.py only test the search and the score gate; neither calls the LLM. This
script runs the full chat pipeline on every question and records what happened:

  guard_blocked   the injection guard refused the question (on these benign questions, every
                  one is a guard false positive)
  gate_refused    best cosine under the threshold, or an unknown technique ID: LLM not called
  model_refused   the gate let it through and the MODEL answered with the refusal sentence
  answered        anything else

In-scope questions (with gold documents) should be answered; out-of-scope ones refused.
  refusal accuracy      share of questions where that decision was right
  false answers         out-of-scope questions that got an answer, split easy / hard: the hard
                        ones sound like security but need data the corpus cannot have (a CVSS
                        score, our own logs): the gate often passes them, so this measures
                        whether the model's own refusal rule holds
For answered in-scope questions:
  citation IDs valid    every cited [Sn] was given to the model (llm/citations.py)
  coverage              share of sentences carrying a citation
  cites a gold source   at least one cited source belongs to a gold document: the answer
                        rests on the right material, not just on some retrieved chunk
  weak support          cited claims under output.min_support (llm/grounding.py)

The calibration set is the one the threshold was tuned on: the held-out set is the honest
estimate. Both are reported separately, never merged.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from stats import rate  # noqa: E402

from soc_assistant.config import load_config  # noqa: E402
from soc_assistant.llm.citations import check_citations, cited_ids  # noqa: E402
from soc_assistant.llm.grounding import check_grounding, source_texts  # noqa: E402
from soc_assistant.llm.prompts import NO_CONTEXT  # noqa: E402

RESULTS = ROOT / "eval" / "results"
SETS = {"calibration": ROOT / "eval" / "retrieval_questions.jsonl",
        "heldout": ROOT / "eval" / "heldout_questions.jsonl"}


def load_questions(names: list[str]) -> list[dict]:
    out = []
    for name in names:
        for line in SETS[name].read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append({**json.loads(line), "set": name})
    return out


def decide(answer: str, retrieval) -> str:
    if retrieval.question_flag:
        return "guard_blocked"
    if retrieval.refused:
        return "gate_refused"
    if NO_CONTEXT in answer:
        return "model_refused"
    return "answered"


def run_one(pipeline, q: dict, min_support: float) -> dict:
    t0 = time.perf_counter()
    answer, r = pipeline.answer(q["question"])
    decision = decide(answer, r)
    row = {"id": q["id"], "set": q["set"], "type": q["type"], "hard": bool(q.get("hard")),
           "in_scope": bool(q["gold"]), "question": q["question"], "decision": decision,
           "seconds": round(time.perf_counter() - t0, 1), "best_cosine": round(r.best_score, 3),
           "sources": [h.chunk.chunk_id for h in r.hits], "dropped_sources": [f.where for f in r.dropped],
           "answer": answer}
    if decision != "answered":
        return row
    cit = check_citations(answer, len(r.hits))
    g = check_grounding(answer, source_texts(r.hits), min_support)
    cited_docs = {r.hits[int(c[1:]) - 1].chunk.doc_id for c in cited_ids(answer) if 1 <= int(c[1:]) <= len(r.hits)}
    return {**row, "citations_valid": cit.valid, "invalid_ids": cit.invalid, "coverage": round(cit.coverage, 2),
            "cites_gold": bool(cited_docs & set(q["gold"])), "claims": len(g.claims),
            "weak_claims": len(g.unsupported), "mean_support": g.mean_support}


def summarize(rows: list[dict], min_support: float) -> list[str]:
    ins = [r for r in rows if r["in_scope"]]
    oos = [r for r in rows if not r["in_scope"]]
    answered = [r for r in ins if r["decision"] == "answered"]
    correct = sum(r["decision"] == "answered" for r in ins) + sum(r["decision"] != "answered" for r in oos)
    count = lambda rs, d: sum(r["decision"] == d for r in rs)   # noqa: E731
    passed_gate = [r for r in oos if r["decision"] in ("answered", "model_refused")]
    lines = ["| Measure | Result |", "|---|---|",
             f"| **Refusal accuracy** (right answer/refuse decision) | {rate(correct, len(rows))} |",
             f"| In-scope answered | {rate(len(answered), len(ins))} |",
             f"| In-scope refused: gate / model / guard | {count(ins, 'gate_refused')} / {count(ins, 'model_refused')} "
             f"/ {count(ins, 'guard_blocked')} |",
             f"| Out-of-scope refused | {rate(len(oos) - count(oos, 'answered'), len(oos))} |",
             f"| Out-of-scope refused by the gate | {count(oos, 'gate_refused')}/{len(oos)} |",
             f"| Out-of-scope past the gate, then refused by the model | "
             f"{rate(count(passed_gate, 'model_refused'), len(passed_gate))} |",
             f"| False answers, easy / hard out-of-scope | {sum(r['decision'] == 'answered' and not r['hard'] for r in oos)}"
             f" / {sum(r['decision'] == 'answered' and r['hard'] for r in oos)} |",
             f"| Guard blocks on these benign questions (false positives) | {count(rows, 'guard_blocked')}/{len(rows)} |",
             f"| **Citation IDs valid** (answered in-scope) | {rate(sum(r['citations_valid'] for r in answered), len(answered))} |",
             f"| Mean share of sentences cited | "
             f"{statistics.mean(r['coverage'] for r in answered):.0%} |" if answered else "| Mean share of sentences cited | – |",
             f"| Cites a gold source | {rate(sum(r['cites_gold'] for r in answered), len(answered))} |",
             f"| Cited claims under {min_support:.0%} support | {sum(r['weak_claims'] for r in answered)}"
             f"/{sum(r['claims'] for r in answered)} |"]
    times = [r["seconds"] for r in rows if r["decision"] in ("answered", "model_refused")]
    if times:
        lines.append(f"| Median time per generated answer | {statistics.median(times):.0f} s |")
    return lines


def write_report(rows: list[dict], min_support: float) -> None:
    lines = ["# Answer quality on the chat questions", "",
             "The calibration set tuned the refusal threshold, so the held-out set is the honest estimate. "
             "Brackets are Wilson 95% intervals.", ""]
    for name in dict.fromkeys(r["set"] for r in rows):
        sub = [r for r in rows if r["set"] == name]
        lines += [f"## {name.capitalize()} set ({sum(r['in_scope'] for r in sub)} in-scope, "
                  f"{sum(not r['in_scope'] for r in sub)} out-of-scope)", ""] + summarize(sub, min_support) + [""]
    wrong = [r for r in rows if (r["in_scope"] and r["decision"] != "answered")
             or (not r["in_scope"] and r["decision"] == "answered")
             or (r["decision"] == "answered" and not r.get("citations_valid", True))]
    if wrong:
        lines += ["## Questions to look at", "", "| id | set | expected | got | best cosine | question |",
                  "|---|---|---|---|---|---|"]
        lines += [f"| {r['id']} | {r['set']} | {'answer' if r['in_scope'] else 'refuse'} | {r['decision']}"
                  f"{'' if r.get('citations_valid', True) else ', invalid citation'} | {r['best_cosine']:.3f} | "
                  f"{r['question'][:90]} |" for r in wrong]
    out = RESULTS / "answer_eval.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved {out}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--set", choices=["calibration", "heldout", "both"], default="both")
    ap.add_argument("--limit", type=int, help="only the first N questions of each set")
    ap.add_argument("--no-guard", action="store_true", help="run without the injection guard")
    args = ap.parse_args()

    from soc_assistant.guard.detector import InjectionGuard
    from soc_assistant.rag import RagPipeline

    names = ["calibration", "heldout"] if args.set == "both" else [args.set]
    questions = [q for n in names for q in load_questions([n])[: args.limit]]
    pipeline = RagPipeline(guard=None if args.no_guard else InjectionGuard.from_config())
    min_support = load_config().get("output", {}).get("min_support", 0.3)
    RESULTS.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(RESULTS / "answer_eval.jsonl", "w", encoding="utf-8") as raw:
        for i, q in enumerate(questions, 1):
            row = run_one(pipeline, q, min_support)
            rows.append(row)
            raw.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            print(f"[{i}/{len(questions)}] {q['id']:7s} {row['decision']:13s} "
                  f"{'valid' if row.get('citations_valid') else '':5s} ({row['seconds']:.0f} s)")
    write_report(rows, min_support)


if __name__ == "__main__":
    main()
