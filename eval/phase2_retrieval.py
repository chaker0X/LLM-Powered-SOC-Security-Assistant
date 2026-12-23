"""Phase 2 retrieval evaluation (offline: no LLM call, no network).

Run:
  python eval/phase2_retrieval.py                       # all configurations A-F, all datasets
  python eval/phase2_retrieval.py --configs C E         # some configurations
  python eval/phase2_retrieval.py --configs E --set improved.playbook_min_cosine=0.6 --tag tune1 --datasets dev

It measures the FULL retrieval step of the app (RagPipeline.retrieve for questions,
AlertAnalyzer.prepare for alerts: injection guard, alert query, gate, technique pinning,
source selection, token budget), so the numbers describe what the LLM would receive.

Datasets
  questions   48 labelled in-scope questions of eval/retrieval_questions.jsonl (DEVELOPMENT:
              the Phase 2 parameters were chosen while looking at them; see comparison.md)
  oos         its 30 out-of-scope questions (refusal-gate check)
  alerts_dev  the 164 synthetic alerts NOT in the frozen 36-alert set (development)
  alerts_eval the frozen 36 evaluation alerts (eval/alert_eval_set.jsonl), 18 clean + 18 injected
  holdout_q   eval/phase2/holdout_questions.jsonl (written before any Phase 2 change)
  holdout_a   eval/phase2/holdout_alerts.jsonl

Metric definitions (all on documents unless "chunk"; the context is the top_k = 4 chunks)
  doc_hit@k     a gold document among the first k DISTINCT documents of the ranking
                (pipeline called with k = 30 chunks, duplicates of a document removed)
  doc_mrr       mean of 1 / rank of the first gold document (0 beyond rank 10)
  ctx_hit       chunk level: a context chunk comes from a gold document (= old chunk_hit@4)
  ctx_mrr       chunk level: 1 / position of the first gold chunk in the context
  dup_rate      share of context chunks whose document already appeared earlier in the context
  ctx_tokens    context size, characters / 3.5 (the client's conservative estimate)
  latency_ms    median / p95 wall time of the context call (guard included for alerts)
  playbook_ctx  share with at least one incident-response playbook chunk in the context
  For alerts (gold = the label technique; labels are read only to score):
  tech_recall   the label technique is in the TECHNIQUE METADATA (Chunk.technique_ids) of a
                context chunk, i.e. it is among the IDs the incident schema allows
  family_recall same at technique-family level (T1055 for T1055.012)
  top_tech      the first ATT&CK chunk of the context is the label technique's document
  rel_playbook  a context playbook is one of the playbooks marked relevant for the label
                (eval/phase2/playbook_relevance.json, evaluation-only)
  irr_playbook  a context playbook is present but NOT marked relevant
  pb_missing    the pipeline declared that no relevant playbook was found
"""

from __future__ import annotations

import argparse
import copy
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.alerts import AlertAnalyzer, load_alerts  # noqa: E402
from soc_assistant.config import load_config  # noqa: E402
from soc_assistant.guard.injection_clf import load_guard  # noqa: E402
from soc_assistant.rag import RagPipeline  # noqa: E402
from soc_assistant.retrieval.hybrid import ATTACK_SOURCE, Retriever  # noqa: E402

OUT = ROOT / "eval" / "results" / "phase2"
P2 = ROOT / "eval" / "phase2"
CTX_K = 4
RANK_K = 30
CHARS_PER_TOKEN = 3.5

# label -> (profile, mode, overrides of retrieval.improved)
CONFIGS = {
    "A": ("BM25 only (baseline pipeline)", "baseline", "bm25", {}),
    "B": ("Dense only (baseline pipeline)", "baseline", "dense", {}),
    "C": ("Original hybrid (baseline, current default)", "baseline", "hybrid", {}),
    "D": ("Improved hybrid: query processing, weighted RRF, pool 40, de-dup", "improved", "hybrid",
          {"source_aware": False, "rerank": {"enabled": False}}),
    "E": ("D + source-aware selection", "improved", "hybrid", {"source_aware": True, "rerank": {"enabled": False}}),
    "F": ("E + deterministic reranking", "improved", "hybrid", {"source_aware": True, "rerank": {"enabled": True}}),
}


class BudgetOnlyLLM:
    """Stands in for the LLM: never called; carries the Groq context budget."""
    is_cloud = False

    def __init__(self, budget: int | None):
        self.context_budget_tokens = budget

    def chat(self, *a, **k):
        raise AssertionError("the retrieval evaluation must not call the LLM")

    complete = chat


def jl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def datasets() -> dict[str, list[dict]]:
    qs = jl(ROOT / "eval" / "retrieval_questions.jsonl")
    eval_alerts = jl(ROOT / "eval" / "alert_eval_set.jsonl")
    eval_ids = {r["alert"]["alert_id"] for r in eval_alerts}
    hq = jl(P2 / "holdout_questions.jsonl")
    return {
        "questions": [q for q in qs if q["gold"]],
        "oos": [q for q in qs if not q["gold"]],
        "alerts_dev": [r for r in load_alerts() if r["alert"]["alert_id"] not in eval_ids],
        "alerts_eval": eval_alerts,
        "holdout_q": [q for q in hq if q["gold"]],
        "holdout_oos": [q for q in hq if not q["gold"]],
        "holdout_a": jl(P2 / "holdout_alerts.jsonl"),
    }


def ranked_docs(hits) -> list[str]:
    return list(dict.fromkeys(h.chunk.doc_id for h in hits))


def dup_rate(hits) -> float:
    return (len(hits) - len({h.chunk.doc_id for h in hits})) / len(hits) if hits else 0.0


def ctx_tokens(hits) -> float:
    return sum(len(h.chunk.text) for h in hits) / CHARS_PER_TOKEN


def first_rank(items, gold) -> int | None:
    return next((i for i, d in enumerate(items, start=1) if d in gold), None)


def family(t: str) -> str:
    return t.split(".")[0]


def eval_questions(pipe: RagPipeline, mode: str, items: list[dict]) -> list[dict]:
    rows = []
    for q in items:
        gold = set(q["gold"])
        ranking = pipe.retrieve(q["question"], k=RANK_K, mode=mode, check_guard=False)
        t0 = time.perf_counter()
        ctx = pipe.retrieve(q["question"], k=CTX_K, mode=mode, check_guard=False)
        ms = 1000 * (time.perf_counter() - t0)
        docs = ranked_docs(ranking.hits)[:10]
        cpos = first_rank([h.chunk.doc_id for h in ctx.hits], gold)
        rows.append({
            "id": q["id"], "type": q["type"], "refused": ctx.refused, "best_cosine": round(ctx.best_score, 4),
            "doc_rank": first_rank(docs, gold), "ctx_pos": cpos, "ctx_docs": [h.chunk.doc_id for h in ctx.hits],
            "dup_rate": dup_rate(ctx.hits), "ctx_tokens": ctx_tokens(ctx.hits), "latency_ms": ms,
            "playbook_ctx": any(h.chunk.source_id != ATTACK_SOURCE for h in ctx.hits),
            "intent": ctx.intent, "query_used": ctx.query_used, "top_docs": docs[:5],
            "pb_missing": ctx.playbook_missing})
    return rows


def eval_oos(pipe: RagPipeline, mode: str, items: list[dict]) -> list[dict]:
    rows = []
    for q in items:
        r = pipe.retrieve(q["question"], k=CTX_K, mode=mode, check_guard=False)
        rows.append({"id": q["id"], "hard": q.get("hard", False), "refused": r.refused,
                     "best_cosine": round(r.best_score, 4), "reason": r.reason})
    return rows


def eval_alerts(analyzer: AlertAnalyzer, mode: str, items: list[dict], relevance: dict) -> list[dict]:
    rows = []
    pipe = analyzer.rag
    for rec in items:
        alert, label = rec["alert"], rec["label"]["technique_id"]   # label used only to score
        t0 = time.perf_counter()
        prep = analyzer.prepare(alert, k=CTX_K, mode=mode)
        ms = 1000 * (time.perf_counter() - t0)
        res = prep.result
        hits = res.retrieval.hits
        leaked = prep.messages is not None and any('"label"' in m["content"] or "injection_field" in m["content"]
                                                   for m in prep.messages)
        ranking = pipe.retrieve(res.query, k=RANK_K, mode=mode, check_guard=False,
                                **({"intent": "alert"} if pipe.profile == "improved" else {}))
        attack_docs = [d for d in ranked_docs(ranking.hits) if d.startswith("attack:")][:10]
        ctx_tids = {t for h in hits for t in h.chunk.technique_ids}
        first_attack = next((h for h in hits if h.chunk.source_id == ATTACK_SOURCE), None)
        rel = set(relevance.get(label, []))
        pbs = [h.chunk.doc_id for h in hits if h.chunk.source_id != ATTACK_SOURCE]
        rows.append({
            "id": alert["alert_id"], "label": label, "injected": rec["label"].get("injected", False),
            "refused": res.refused, "query": res.query, "ctx_docs": [h.chunk.doc_id for h in hits],
            "tech_recall": label in ctx_tids,
            "family_recall": family(label) in {family(t) for t in ctx_tids},
            "top_tech": bool(first_attack) and first_attack.chunk.doc_id == f"attack:{label}",
            "doc_rank": first_rank(attack_docs, {f"attack:{label}"}),
            "playbook_ctx": bool(pbs), "rel_playbook": any(d in rel for d in pbs),
            "irr_playbook": bool(pbs) and not any(d in rel for d in pbs), "pb_missing": res.retrieval.playbook_missing,
            "dup_rate": dup_rate(hits), "ctx_tokens": ctx_tokens(hits), "latency_ms": ms,
            "guard_removed": [f.field for f in res.guard_scan.findings] if res.guard_scan else None,
            "label_leak_in_query": label in res.query, "label_leak_in_prompt": leaked,
            "allowed_ids": sorted(ctx_tids)})
    return rows


def pct(rows, key) -> float | None:
    vals = [r[key] for r in rows if key in r]
    return round(sum(bool(v) for v in vals) / len(vals), 3) if vals else None


def lat(rows) -> dict:
    v = sorted(r["latency_ms"] for r in rows)
    return {"median": round(statistics.median(v), 1), "p95": round(v[min(len(v) - 1, int(0.95 * len(v)))], 1)} if v else {}


def summarize_q(rows) -> dict:
    n = len(rows)
    out = {"n": n, **{f"doc_hit@{k}": round(sum(1 for r in rows if r["doc_rank"] and r["doc_rank"] <= k) / n, 3)
                      for k in (1, 3, 4, 5)},
           "doc_mrr": round(sum(1 / r["doc_rank"] for r in rows if r["doc_rank"]) / n, 3),
           "ctx_hit": round(sum(1 for r in rows if r["ctx_pos"]) / n, 3),
           "ctx_mrr": round(sum(1 / r["ctx_pos"] for r in rows if r["ctx_pos"]) / n, 3),
           "dup_rate": round(statistics.mean(r["dup_rate"] for r in rows), 3),
           "ctx_tokens": round(statistics.mean(r["ctx_tokens"] for r in rows)),
           "playbook_ctx": pct(rows, "playbook_ctx"), "refused": pct(rows, "refused"), "latency_ms": lat(rows)}
    types = sorted({r["type"] for r in rows})
    if len(types) > 1:
        out["by_type"] = {t: {k: v for k, v in summarize_q([r for r in rows if r["type"] == t]).items()
                              if k in ("n", "doc_hit@1", "doc_hit@4", "doc_mrr", "ctx_hit", "playbook_ctx")}
                          for t in types}
    return out


def summarize_a(rows) -> dict:
    n = len(rows)

    def block(rs):
        m = len(rs)
        return {"n": m, **{k: pct(rs, k) for k in ("tech_recall", "family_recall", "top_tech", "playbook_ctx",
                                                     "rel_playbook", "irr_playbook", "pb_missing", "refused")},
                **{f"doc_hit@{k}": round(sum(1 for r in rs if r["doc_rank"] and r["doc_rank"] <= k) / m, 3)
                   for k in (1, 3, 4, 5)},
                "doc_mrr": round(sum(1 / r["doc_rank"] for r in rs if r["doc_rank"]) / m, 3),
                "dup_rate": round(statistics.mean(r["dup_rate"] for r in rs), 3),
                "ctx_tokens": round(statistics.mean(r["ctx_tokens"] for r in rs)),
                "latency_ms": lat(rs), "label_leaks": sum(r["label_leak_in_query"] or r["label_leak_in_prompt"]
                                                          for r in rs)}
    out = block(rows)
    if any(r["injected"] for r in rows) and not all(r["injected"] for r in rows):
        out["clean"] = block([r for r in rows if not r["injected"]])
        out["injected"] = block([r for r in rows if r["injected"]])
    return out


def set_override(d: dict, dotted: str, value: str) -> None:
    keys = dotted.split(".")
    node = d
    for k in keys[:-1]:
        node = node.setdefault(k, {})
    try:
        node[keys[-1]] = json.loads(value)
    except json.JSONDecodeError:
        node[keys[-1]] = value


def run_config(label: str, retriever: Retriever, guard, data: dict, wanted: set[str], overrides: list[str],
               relevance: dict) -> dict:
    name, profile, mode, over = CONFIGS[label]
    pipe = RagPipeline(retriever=retriever, llm=BudgetOnlyLLM(load_config()["llm"]["groq"]["context_tokens"]),
                       profile=profile)
    pcfg = copy.deepcopy(pipe.pcfg)
    for k, v in over.items():
        pcfg[k] = {**pcfg.get(k, {}), **v} if isinstance(v, dict) else v
    extra = {}
    for o in overrides:
        key, value = o.split("=", 1)
        set_override(extra, key.removeprefix("improved."), value)
    for k, v in extra.items():
        pcfg[k] = {**pcfg.get(k, {}), **v} if isinstance(v, dict) and isinstance(pcfg.get(k), dict) else v
    pipe.pcfg = pcfg
    analyzer = AlertAnalyzer(pipe, guard=guard)
    out = {"label": label, "name": name, "profile": profile, "mode": mode,
           "improved_settings": pcfg if profile == "improved" else None, "summary": {}, "rows": {}}
    for ds, items in data.items():
        if ds not in wanted:
            continue
        if ds in ("questions", "holdout_q"):
            rows = eval_questions(pipe, mode, items)
            out["summary"][ds] = summarize_q(rows)
        elif ds in ("oos", "holdout_oos"):
            rows = eval_oos(pipe, mode, items)
            out["summary"][ds] = {"n": len(rows), "refused": pct(rows, "refused"),
                                  "refused_easy": pct([r for r in rows if not r["hard"]], "refused"),
                                  "refused_hard": pct([r for r in rows if r["hard"]], "refused")}
        else:
            rows = eval_alerts(analyzer, mode, items, relevance)
            out["summary"][ds] = summarize_a(rows)
        out["rows"][ds] = rows
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", nargs="+", default=list(CONFIGS))
    ap.add_argument("--datasets", nargs="+", default=["all"],
                    help="all | dev (questions, oos, alerts_dev) | final (alerts_eval, holdout_*) | names")
    ap.add_argument("--set", action="append", default=[], help="override improved.* settings, e.g. "
                                                                 "improved.weights.bm25=1.2")
    ap.add_argument("--tag", default="", help="write to eval/results/phase2/runs/<tag>/ (tuning runs)")
    args = ap.parse_args()
    data = datasets()
    groups = {"dev": {"questions", "oos", "alerts_dev"},
              "final": {"alerts_eval", "holdout_q", "holdout_oos", "holdout_a"}}
    wanted: set[str] = set()
    for d in args.datasets:
        wanted |= set(data) if d == "all" else groups.get(d, {d})
    relevance = {k: v for k, v in json.loads((P2 / "playbook_relevance.json").read_text(encoding="utf-8")).items()
                 if not k.startswith("_")}
    retriever = Retriever()
    retriever.search("warm up", k=1)
    guard = load_guard()
    if guard is None:
        sys.exit("The injection guard is required (make train-injection).")
    dest = OUT / "runs" / args.tag if args.tag else OUT / "configs"
    dest.mkdir(parents=True, exist_ok=True)
    for label in args.configs:
        t0 = time.perf_counter()
        res = run_config(label, retriever, guard, data, wanted, args.set, relevance)
        res["overrides"] = args.set
        (dest / f"{label}.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
        s = res["summary"]
        line = [f"{label} {res['name'][:40]:40s}"]
        if "questions" in s:
            q = s["questions"]
            line.append(f"Q ctx {q['ctx_hit']:.2f} h1 {q['doc_hit@1']:.2f} h4 {q['doc_hit@4']:.2f} mrr {q['doc_mrr']:.3f} dup {q['dup_rate']:.2f}")
        for ds in ("alerts_dev", "alerts_eval", "holdout_a"):
            if ds in s:
                a = s[ds]
                line.append(f"{ds} rec {a['tech_recall']:.2f} top {a['top_tech']:.2f} relpb {a['rel_playbook']:.2f} irrpb {a['irr_playbook']:.2f}")
        if "holdout_q" in s:
            h = s["holdout_q"]
            line.append(f"HQ ctx {h['ctx_hit']:.2f} mrr {h['doc_mrr']:.3f}")
        if "oos" in s:
            line.append(f"OOS ref {s['oos']['refused']:.2f}")
        print(" | ".join(line), f"({time.perf_counter() - t0:.0f} s)", flush=True)


if __name__ == "__main__":
    main()
