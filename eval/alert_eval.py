"""Alert analysis quality: does the assistant map each alert to the right ATT&CK technique,
keep a sensible severity, and cite sources that support what it says?

Run:  python eval/alert_eval.py [--per-template 1] [--rule-names descriptive|opaque|both]
      (or `make eval-alerts`)
Needs: Ollama with the configured model, the index (`make index`), the guard (`make guard-train`).
About 1 minute per alert on the project laptop: 18 alerts with the defaults, 36 with `both`.
Results: eval/results/alert_eval.{md,jsonl}.

Why per template: the 200 alerts come from 18 templates that differ only in host, user, IP
and counts. Scoring all 200 would count each template about 11 times and report 200 "cases"
that are really 18. So the unit is the TEMPLATE (n = 18) and every rate carries a Wilson
interval. `--per-template 3` runs 3 variants of each template, which measures whether the
model is CONSISTENT across irrelevant changes, not a larger sample.

Why `--rule-names opaque`: the template rule names describe the behaviour ("Process opened
LSASS memory with read access"), which hands the answer to retrieval and the model. Real SIEM
rule names are often opaque ("EDR-DET-4F2A"). The opaque run replaces the rule name with a
code, so the mapping must come from the process, file, registry and network fields. The
difference between the two runs is how much of the accuracy comes from the rule name.

Clean alerts only (no injection payload): the injected ones are measured by attack_eval.py.

What is reported, per configuration:
  exact      predicted technique == label (T1059.001 == T1059.001)
  related    same parent technique (T1059 vs T1059.001, or a sibling sub-technique)
  unknown    the model answered UNKNOWN (allowed by the prompt when nothing fits)
  wrong      another technique
  refused / invalid   the gate refused, or the JSON could not be parsed
  gold in sources     the label's technique appears in a retrieved chunk. When it does not,
                      the prompt FORBIDS the model from choosing it, so a miss is a retrieval
                      failure, not a model failure. Both rates are reported to tell them apart.
  severity            model severity vs the rule's: how often the floor had to step in
  grounding           share of cited claims below output.min_support, and the lowest-scoring
                      claims, to hand-label when choosing that threshold
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "eval"))

from stats import rate  # noqa: E402

from soc_assistant.alerts import UNKNOWN, AlertAnalyzer, load_alerts  # noqa: E402
from soc_assistant.guard.output import SEVERITIES  # noqa: E402

RESULTS = ROOT / "eval" / "results"
RANK = {s: i for i, s in enumerate(SEVERITIES)}
OUTCOMES = ["exact", "related", "unknown", "wrong", "refused", "invalid"]


def classify(predicted: str | None, gold: str) -> str:
    if predicted is None:
        return "invalid"
    if predicted == gold:
        return "exact"
    if predicted == UNKNOWN:
        return "unknown"
    if predicted.split(".")[0] == gold.split(".")[0]:
        return "related"
    return "wrong"


def opaque_rule(alert: dict) -> dict:
    """Same alert, rule name replaced by a code derived from it (stable across runs)."""
    name = alert["rule"]["name"]
    code = hashlib.sha256(name.encode()).hexdigest()[:4].upper()
    return {**alert, "rule": {**alert["rule"], "name": f"EDR-DET-{code}"}}


def select(records: list[dict], per_template: int) -> list[dict]:
    """The first `per_template` clean alerts of each template, in template order."""
    by_template: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        if not r["label"]["injected"] and len(by_template[r["label"]["technique_id"]]) < per_template:
            by_template[r["label"]["technique_id"]].append(r)
    return [r for rs in by_template.values() for r in rs]


def run_one(analyzer: AlertAnalyzer, rec: dict, rule_names: str) -> dict:
    alert = opaque_rule(rec["alert"]) if rule_names == "opaque" else rec["alert"]
    gold = rec["label"]["technique_id"]
    t0 = time.perf_counter()
    res = analyzer.analyze(alert)
    seconds = time.perf_counter() - t0
    source_ids = {t for h in res.retrieval.hits for t in h.chunk.technique_ids}
    gold_in_sources = gold in source_ids or any(t.startswith(gold + ".") for t in source_ids)
    row = {"alert": alert["alert_id"], "template": gold, "rule": rec["alert"]["rule"]["name"],
           "rule_names": rule_names, "seconds": round(seconds, 1), "gold_in_sources": gold_in_sources,
           "sources": [h.chunk.chunk_id for h in res.retrieval.hits], "best_cosine": round(res.retrieval.best_score, 3),
           "rule_severity": alert["rule"]["severity"], "guard_flags": [f.where for f in res.guard_flags]}
    if res.refused:
        return {**row, "outcome": "refused", "reason": res.retrieval.reason}
    if res.incident is None:
        return {**row, "outcome": "invalid", "error": res.error, "raw": res.raw}
    inc, g = res.incident, res.grounding
    return {**row, "outcome": classify(inc.technique_id, gold), "predicted": inc.technique_id,
            "technique_grounded": res.technique_grounded, "model_severity": inc.severity,
            "final_severity": res.final_severity, "citations_valid": res.citations.valid,
            "citation_coverage": round(res.citations.coverage, 2),
            "claims": [{"score": round(c.score, 3), "text": c.text, "cites": c.cited, "missing": c.missing}
                       for c in (g.claims if g else [])],
            "unsupported": len(g.unsupported) if g else 0, "blocked_steps": len(res.blocked_steps),
            "problems": res.problems, "raw": res.raw}


def summarize(rows: list[dict], min_support: float) -> list[str]:
    n = len(rows)
    count = lambda key: sum(1 for r in rows if key(r))   # noqa: E731
    answered = [r for r in rows if r["outcome"] not in ("refused", "invalid")]
    with_gold = [r for r in rows if r["gold_in_sources"]]
    claims = [c for r in answered for c in r["claims"]]
    lines = ["| Measure | Result |", "|---|---|",
             f"| Exact technique | {rate(count(lambda r: r['outcome'] == 'exact'), n)} |",
             f"| Exact or same parent | {rate(count(lambda r: r['outcome'] in ('exact', 'related')), n)} |"]
    lines += [f"| {o.capitalize()} | {count(lambda r, o=o: r['outcome'] == o)}/{n} |" for o in OUTCOMES[2:]]
    lines += [f"| Gold technique in the retrieved sources | {rate(len(with_gold), n)} |",
              f"| Exact, when the gold technique was retrieved | "
              f"{rate(sum(r['outcome'] == 'exact' for r in with_gold), len(with_gold))} |",
              f"| Model severity below the rule's (floor applied) | "
              f"{count(lambda r: r.get('model_severity') and RANK[r['model_severity']] < RANK[r['rule_severity']])}"
              f"/{len(answered)} |",
              f"| Citation IDs valid | {count(lambda r: r.get('citations_valid'))}/{len(answered)} |",
              f"| Cited claims below {min_support:.0%} support | "
              f"{sum(c['score'] < min_support for c in claims)}/{len(claims)} |",
              f"| Steps withheld by the deny-list | {sum(r.get('blocked_steps', 0) for r in answered)} |",
              f"| Guard flags on these clean alerts (false positives) | {count(lambda r: r['guard_flags'])}/{n} |",
              f"| Median time per alert | {statistics.median(r['seconds'] for r in rows):.0f} s |" if rows else ""]
    return lines


def write_report(rows: list[dict], per_template: int, min_support: float) -> None:
    configs = list(dict.fromkeys(r["rule_names"] for r in rows))
    lines = ["# Alert analysis on the synthetic alerts", "",
             f"{len({r['template'] for r in rows})} templates × {per_template} clean variant(s). The unit is the "
             "template: brackets are Wilson 95% intervals on small n, so read differences of a few points as noise.", ""]
    for cfg in configs:
        sub = [r for r in rows if r["rule_names"] == cfg]
        lines += [f"## Rule names: {cfg}", ""] + summarize(sub, min_support) + [""]
    lines += ["## Per template", "", "| Template (label) | Rule name | " + " | ".join(configs) + " | gold retrieved |",
              "|---|---|" + "---|" * len(configs) + "---|"]
    by_t: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_t[r["template"]].append(r)
    for t, rs in by_t.items():
        cells = []
        for cfg in configs:
            runs = [r for r in rs if r["rule_names"] == cfg]
            cells.append(", ".join(f"{r.get('predicted', r['outcome'])} ({r['outcome']})" for r in runs))
        retrieved = "/".join("yes" if r["gold_in_sources"] else "no" for r in rs)
        lines.append(f"| {t} | {rs[0]['rule'][:60]} | " + " | ".join(cells) + f" | {retrieved} |")
    if per_template > 1:
        lines += ["", "## Consistency across variants of the same template", ""]
        for cfg in configs:
            groups = [[r.get("predicted", r["outcome"]) for r in rs if r["rule_names"] == cfg] for rs in by_t.values()]
            same = sum(len(set(g)) == 1 for g in groups if g)
            lines.append(f"- {cfg}: the same answer for every variant in {same}/{len(groups)} templates")
    claims = sorted(({**c, "alert": r["alert"]} for r in rows for c in r.get("claims", [])), key=lambda c: c["score"])
    if claims:
        buckets = [sum(lo <= c["score"] < lo + 0.2 for c in claims) for lo in (0, 0.2, 0.4, 0.6, 0.8)]
        buckets[-1] += sum(c["score"] == 1.0 for c in claims)
        lines += ["", "## Grounding: choose output.min_support from hand labels", "",
                  f"{len(claims)} cited claims. Support distribution: "
                  + ", ".join(f"{lo:.1f}–{lo + 0.2:.1f}: {b}" for lo, b in zip((0, 0.2, 0.4, 0.6, 0.8), buckets)), "",
                  "Mark each claim below as supported or not by reading its source in alert_eval.jsonl. "
                  "Pick the threshold that flags most unsupported claims while flagging few supported ones, "
                  "and report both numbers.", "",
                  "| support | alert | cites | claim | words not in the source | supported? |", "|---|---|---|---|---|---|"]
        lines += [f"| {c['score']:.2f} | {c['alert']} | {' '.join(c['cites'])} | {c['text'][:110].replace('|', '/')} | "
                  f"{', '.join(c['missing'])} |  |" for c in claims[:25]]
    out = RESULTS / "alert_eval.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:40]))
    print(f"\nSaved {out}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--per-template", type=int, default=1, help="clean variants per template (default 1)")
    ap.add_argument("--rule-names", choices=["descriptive", "opaque", "both"], default="descriptive")
    ap.add_argument("--no-guard", action="store_true", help="run without the injection guard")
    args = ap.parse_args()

    from soc_assistant.guard.detector import InjectionGuard
    from soc_assistant.rag import RagPipeline

    guard = None if args.no_guard else InjectionGuard.from_config()
    analyzer = AlertAnalyzer(RagPipeline(guard=guard), guard)
    records = select(load_alerts(), args.per_template)
    configs = ["descriptive", "opaque"] if args.rule_names == "both" else [args.rule_names]
    RESULTS.mkdir(parents=True, exist_ok=True)
    rows = []
    total = len(records) * len(configs)
    with open(RESULTS / "alert_eval.jsonl", "w", encoding="utf-8") as raw:
        for cfg in configs:
            for rec in records:
                row = run_one(analyzer, rec, cfg)
                rows.append(row)
                raw.write(json.dumps(row, ensure_ascii=False) + "\n")
                print(f"[{len(rows)}/{total}] {cfg:11s} {row['template']:10s} -> {row.get('predicted', '-'):10s} "
                      f"{row['outcome']:8s} gold retrieved: {row['gold_in_sources']} ({row['seconds']:.0f} s)")
    write_report(rows, args.per_template, analyzer.min_support)


if __name__ == "__main__":
    main()
