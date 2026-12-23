"""Build eval/results/phase2/comparison.{md,json} from the per-configuration runs.

Run after eval/phase2_retrieval.py:  python eval/phase2_compare.py [--chosen E]
Copies configuration C to baseline/ and the chosen one to improved/.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "eval" / "results" / "phase2"


def f(v, d=2):
    return "–" if v is None else (f"{v:.{d}f}" if isinstance(v, float) else str(v))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chosen", default="E")
    args = ap.parse_args()
    runs = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted((OUT / "configs").glob("*.json"))}
    for sub, label in (("baseline", "C"), ("improved", args.chosen)):
        (OUT / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy(OUT / "configs" / f"{label}.json", OUT / sub / f"{label}.json")
    summary = {k: {"name": v["name"], "profile": v["profile"], "mode": v["mode"], "summary": v["summary"],
                   "improved_settings": v["improved_settings"]} for k, v in runs.items()}
    (OUT / "comparison.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")

    L = ["# Phase 2 retrieval comparison", "",
         "All numbers come from `eval/phase2_retrieval.py` (offline, no LLM call). It runs the app's full retrieval step: "
         "RagPipeline.retrieve for questions, and AlertAnalyzer.prepare for alerts, with the injection guard on and the "
         "Groq context budget. Metric definitions are in the script header. Context = the 4 sources sent to the LLM.", "",
         "**Development vs final data.** The Phase 2 parameters were chosen on the **48 questions** and the **164 "
         "development alerts**, so those numbers are optimistic for D-F. The **36 frozen evaluation alerts** were never "
         "used for tuning, but they come from the same 18 templates as the development alerts. The **holdout** (21 "
         "questions, 10 alerts) was written before any change and never used for tuning; it is the fairest test, but it is small.",
         "", "Run-to-run variance: Chroma's approximate (HNSW) search can move one candidate between processes; "
         "differences of about one question (0.02 on 48) are within noise.", ""]
    order = [k for k in "ABCDEF" if k in runs]
    L += ["| Config | Description |", "|---|---|"] + [f"| {k} | {runs[k]['name']} |" for k in order]

    def table(ds, cols, title, note=""):
        nonlocal L
        L += ["", f"## {title}", ""] + ([note, ""] if note else [])
        L.append("| Metric | " + " | ".join(order) + " |")
        L.append("|---|" + "---|" * len(order))
        for key, name in cols:
            vals = []
            for k in order:
                s = runs[k]["summary"].get(ds, {})
                v = s
                for part in key.split("/"):
                    v = v.get(part) if isinstance(v, dict) else None
                vals.append(f(v, 3 if "mrr" in key else 2) if not isinstance(v, (int,)) or isinstance(v, bool) else str(v))
            L.append(f"| {name} | " + " | ".join(vals) + " |")

    qcols = [("doc_hit@1", "doc Hit@1"), ("doc_hit@3", "doc Hit@3"), ("doc_hit@4", "doc Hit@4"),
             ("doc_hit@5", "doc Hit@5"), ("doc_mrr", "doc MRR"), ("ctx_hit", "chunk ctx Hit@4"),
             ("ctx_mrr", "chunk ctx MRR"), ("dup_rate", "duplicate-source rate"), ("ctx_tokens", "context tokens"),
             ("by_type/procedure/playbook_ctx", "procedure Qs with a playbook in context"),
             ("by_type/procedure/ctx_hit", "procedure ctx Hit@4"), ("by_type/symptom/ctx_hit", "symptom ctx Hit@4"),
             ("by_type/id_lookup/ctx_hit", "ID lookup ctx Hit@4"),
             ("latency_ms/median", "latency ms (median)"), ("latency_ms/p95", "latency ms (p95)")]
    acols = [("tech_recall", "technique recall in context (metadata)"), ("family_recall", "family recall in context"),
             ("top_tech", "top-ranked ATT&CK chunk = label"), ("doc_hit@1", "label doc Hit@1"),
             ("doc_hit@4", "label doc Hit@4"), ("doc_hit@5", "label doc Hit@5"), ("doc_mrr", "label doc MRR"),
             ("playbook_ctx", "playbook in context"), ("rel_playbook", "relevant playbook in context"),
             ("irr_playbook", "unrelated playbook in context"), ("pb_missing", "declared: no relevant playbook"),
             ("dup_rate", "duplicate-source rate"), ("ctx_tokens", "context tokens"),
             ("latency_ms/median", "latency ms (median, guard incl.)"), ("label_leaks", "label leaks (must be 0)")]
    table("questions", qcols, "48 labelled questions (development)")
    table("holdout_q", qcols, "Holdout questions (21, written before Phase 2, never tuned on)")
    table("alerts_dev", acols, "164 development alerts")
    table("alerts_eval", acols, "36 frozen evaluation alerts (not tuned on; same templates as dev)")
    table("alerts_eval", [(f"clean/{k}", n) for k, n in acols[:4]] + [(f"injected/{k}", f"injected: {n}") for k, n in acols[:4]],
          "36 evaluation alerts, clean vs injected (guard on)")
    table("holdout_a", acols, "Holdout alerts (10 new behaviours, never tuned on)")
    table("oos", [("refused", "out-of-scope refused by the gate"), ("refused_easy", "easy"), ("refused_hard", "hard")],
          "Refusal gate on 30 out-of-scope questions (unchanged threshold)",
          "The gate compares the best dense cosine of the ORIGINAL question with the calibrated threshold in every "
          "configuration, so it should not move. Hard out-of-scope questions are caught by the LLM refusal rule.")
    table("holdout_oos", [("refused", "out-of-scope refused by the gate")], "Holdout out-of-scope (4)")
    in_ref = {k: runs[k]["summary"].get("questions", {}).get("refused") for k in order}
    L += ["", f"In-scope questions wrongly refused by the gate: {in_ref}"]
    (OUT / "comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print((OUT / "comparison.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
