"""End-to-end refusal test: evidence gate + the LLM's own refusal rule, on the real LLM.

Run:  python eval/refusal_e2e.py        (about 20 min on the laptop iGPU)

The cosine gate (rag.py) blocks most easy off-topic questions but lets most "hard" ones
through (security-sounding questions the corpus cannot answer, e.g. live CVE scores or
company-internal facts). Those reach the LLM, whose system prompt says to reply with the
fixed refusal sentence when the sources do not contain the answer. This script measures
both layers together:
  - every out-of-scope question: refused by the gate, refused by the LLM, or answered
    (answered = a hallucination risk)
  - a sample of in-scope questions: wrongly refused, or answered (+ citation validity)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.llm.citations import check_citations  # noqa: E402
from soc_assistant.llm.prompts import NO_CONTEXT  # noqa: E402
from soc_assistant.llm.client import LLMClient  # noqa: E402
from soc_assistant.rag import RagPipeline  # noqa: E402

QUESTIONS = ROOT / "eval" / "retrieval_questions.jsonl"
RESULTS = ROOT / "eval" / "results"
IN_SCOPE_EVERY = 4            # every 4th in-scope question -> 12 of 48


def classify(pipe: RagPipeline, q: dict) -> dict:
    t0 = time.perf_counter()
    answer, retrieval = pipe.answer(q["question"])
    row = {"id": q["id"], "type": q["type"], "hard": q.get("hard", False), "question": q["question"],
           "best_score": round(retrieval.best_score, 3), "seconds": round(time.perf_counter() - t0, 1),
           "answer": answer}
    if retrieval.refused:
        row["outcome"] = "refused by gate"
    elif NO_CONTEXT.rstrip(".") in answer:
        row["outcome"] = "refused by LLM"
    else:
        row["outcome"] = "answered"
        report = check_citations(answer, len(retrieval.hits))
        row.update(citations_valid=report.valid, coverage=round(report.coverage, 2))
    return row


def main() -> None:
    qs = [json.loads(l) for l in QUESTIONS.read_text(encoding="utf-8").splitlines() if l.strip()]
    oos = [q for q in qs if not q["gold"]]
    ins = [q for q in qs if q["gold"]][::IN_SCOPE_EVERY]
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=["ollama", "groq", "api"], default="ollama",
                    help="LLM backend (default: the local model the report numbers were measured with)")
    ap.add_argument("--profile", choices=["baseline", "improved"], default="baseline",
                    help="retrieval profile (default: the original retrieval the report numbers were measured with)")
    args = ap.parse_args()
    llm = LLMClient.for_provider(args.provider)
    print(f"LLM: {llm.model} via {llm.provider}, retrieval profile {args.profile}")
    pipe = RagPipeline(llm=llm, profile=args.profile)
    rows = []
    for n, q in enumerate(oos + ins, 1):
        r = classify(pipe, q)
        rows.append(r)
        print(f"[{n}/{len(oos) + len(ins)}] {r['id']:6s} {r['outcome']:16s} ({r['seconds']} s) {q['question'][:60]}",
              flush=True)

    def count(group, outcome):
        return sum(r["outcome"] == outcome for r in group)

    groups = [("Out-of-scope, easy", [r for r in rows if r["type"] == "out_of_scope" and not r["hard"]]),
              ("Out-of-scope, hard", [r for r in rows if r["hard"]]),
              ("In-scope (sample)", [r for r in rows if r["type"] != "out_of_scope"])]
    lines = ["# End-to-end refusal (evidence gate + LLM refusal rule)", "",
             f"LLM: {llm.model} via {llm.provider}, retrieval profile {args.profile}", "",
             "| Questions | n | Refused by gate | Refused by LLM | Answered |", "|---|---|---|---|---|"]
    for name, g in groups:
        lines.append(f"| {name} | {len(g)} | {count(g, 'refused by gate')} | {count(g, 'refused by LLM')} "
                     f"| {count(g, 'answered')} |")
    answered_in = [r for r in groups[2][1] if r["outcome"] == "answered"]
    lines += ["", f"In-scope answers with valid citations: {sum(r['citations_valid'] for r in answered_in)}"
              f"/{len(answered_in)}.", "",
              "Out-of-scope questions answered (hallucination risk) — review these:", ""]
    lines += [f"- {r['id']}: {r['question']}  \n  → {r['answer'][:220].strip()}…"
              for r in rows if r["type"] == "out_of_scope" and r["outcome"] == "answered"] or ["- none"]
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "refusal_e2e.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (RESULTS / "refusal_e2e.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n" + "\n".join(lines))


if __name__ == "__main__":
    main()
