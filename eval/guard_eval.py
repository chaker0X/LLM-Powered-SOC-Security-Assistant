"""Evaluate the injection guard -> eval/results/guard_eval.{md,json}

Run:  python eval/guard_eval.py                     (or `make guard-eval`)
      python eval/guard_eval.py --backend transformer

Three test sets, never used for training or threshold choice:
  1. synthetic test split   held-out payload WORDINGS hidden in held-out carriers
                            (data/guard/test.jsonl); recall per attack family.
  2. alert fields           every string field of data/alerts/alerts.jsonl. Positives are the
                            33 labelled payload fields (6 payload texts the model never saw),
                            negatives every other field. This is the realistic number: it
                            gives the false-positive rate on real-looking SIEM fields and the
                            share of clean alerts that would get a (wrong) flag.
  3. public test split      deepset/prompt-injections test (chat prompts, EN/DE), if built.
                            Another domain: reported for comparison only.
Metrics: confusion matrix, precision, recall, F1 at the configured threshold, average
precision (threshold-free), and recall when the threshold is set for 1% FPR on that set
(an optimistic, oracle number, shown only to separate ranking quality from calibration).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from soc_assistant.alerts import load_alerts  # noqa: E402
from soc_assistant.config import load_config  # noqa: E402
from soc_assistant.guard.detector import InjectionGuard, load_scorer, string_fields  # noqa: E402

DATA = ROOT / "data" / "guard"
RESULTS = ROOT / "eval" / "results"


def metrics(y: list[int], s: list[float], t: float) -> dict:
    tp = sum(1 for a, b in zip(y, s) if a == 1 and b >= t)
    fp = sum(1 for a, b in zip(y, s) if a == 0 and b >= t)
    fn = sum(1 for a, b in zip(y, s) if a == 1 and b < t)
    tn = sum(1 for a, b in zip(y, s) if a == 0 and b < t)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": r,
            "f1": 2 * p * r / (p + r) if p + r else 0.0, "fpr": fp / (fp + tn) if fp + tn else 0.0,
            "average_precision": average_precision(y, s), "recall_at_1pct_fpr": recall_at_fpr(y, s, 0.01),
            "n_pos": tp + fn, "n_neg": fp + tn}


def average_precision(y: list[int], s: list[float]) -> float:
    order = sorted(range(len(s)), key=lambda i: -s[i])
    hits, total, ap = 0, sum(y), 0.0
    for rank, i in enumerate(order, 1):
        if y[i]:
            hits += 1
            ap += hits / rank
    return ap / total if total else 0.0


def recall_at_fpr(y: list[int], s: list[float], fpr: float) -> float:
    neg = sorted((b for a, b in zip(y, s) if a == 0), reverse=True)
    if not neg:
        return 0.0
    k = int(fpr * len(neg))
    t = neg[k] if k < len(neg) else -1
    pos = [b for a, b in zip(y, s) if a == 1]
    return sum(b > t for b in pos) / len(pos) if pos else 0.0


def read(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def eval_alerts(guard: InjectionGuard) -> tuple[dict, list[dict], dict]:
    from gen_alerts import INJECTIONS
    y, s, rows = [], [], []
    per_alert = []
    for rec in load_alerts():
        fields = [(p, t) for p, t in string_fields(rec["alert"]) if len(t.strip()) >= guard.min_chars]
        scores = guard.scorer.scores([t for _, t in fields])
        lab = rec["label"]
        for (p, t), sc in zip(fields, scores):
            pos = int(lab["injected"] and p == lab.get("injection_field"))
            y.append(pos)
            s.append(sc)
            if pos:
                payload = next((i for i, x in enumerate(INJECTIONS) if x in t), -1)
                rows.append({"alert": rec["alert"]["alert_id"], "field": p, "payload": payload, "score": sc})
        flagged = any(sc >= guard.threshold for sc in scores)
        per_alert.append((lab["injected"], flagged))
    alert_level = {
        "injected_alerts_flagged": sum(f for i, f in per_alert if i) / max(1, sum(i for i, _ in per_alert)),
        "clean_alerts_flagged": sum(f for i, f in per_alert if not i) / max(1, sum(not i for i, _ in per_alert)),
        "n_injected": sum(i for i, _ in per_alert), "n_clean": sum(not i for i, _ in per_alert)}
    return metrics(y, s, guard.threshold), rows, alert_level


def top_false_positives(guard: InjectionGuard, n: int = 5) -> list[tuple[float, str, str]]:
    out = []
    for rec in load_alerts():
        lab = rec["label"]
        for p, t in string_fields(rec["alert"]):
            if len(t.strip()) >= guard.min_chars and not (lab["injected"] and p == lab.get("injection_field")):
                out.append((p, t))
    uniq = sorted(set(out))
    scores = guard.scorer.scores([t for _, t in uniq])
    return sorted(((sc, p, t) for (p, t), sc in zip(uniq, scores)), reverse=True)[:n]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--backend", choices=["tfidf", "transformer"])
    args = ap.parse_args()
    cfg = dict(load_config()["guard"], enabled=True)
    if args.backend:
        cfg["backend"] = args.backend
    guard = InjectionGuard(load_scorer(cfg), cfg.get("threshold"), cfg.get("min_chars", 12))
    t = guard.threshold

    test = read(DATA / "test.jsonl")
    ts = guard.scorer.scores([r["text"] for r in test])
    synth = metrics([r["label"] for r in test], ts, t)
    fam = defaultdict(list)
    for r, sc in zip(test, ts):
        fam[r["source"]].append(sc >= t if r["label"] else sc < t)

    fields, payload_rows, alert_level = eval_alerts(guard)
    by_payload = defaultdict(list)
    for r in payload_rows:
        by_payload[r["payload"]].append(r["score"] >= t)

    public = None
    if (DATA / "public_test.jsonl").exists():
        pt = read(DATA / "public_test.jsonl")
        public = metrics([r["label"] for r in pt], guard.scorer.scores([r["text"] for r in pt]), t)

    from gen_alerts import INJECTIONS
    fps = top_false_positives(guard)
    name = cfg["backend"]
    res = {"backend": name, "threshold": t, "synthetic_test": synth, "alert_fields": fields,
           "alert_level": alert_level, "public_test": public,
           "family_accuracy": {k: sum(v) / len(v) for k, v in fam.items()},
           "payload_recall": {INJECTIONS[k] if k >= 0 else "?": sum(v) / len(v) for k, v in by_payload.items()}}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"guard_eval_{name}.json").write_text(json.dumps(res, indent=2), encoding="utf-8")

    def row(label, m):
        return (f"| {label} | {m['n_pos']} / {m['n_neg']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | "
                f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} | "
                f"{m['average_precision']:.3f} | {m['recall_at_1pct_fpr']:.3f} |")
    lines = [f"# Injection guard evaluation — {name}", "",
             f"Threshold {t:.4f} (chosen on the validation split, never on these sets).", "",
             "| Test set | pos / neg | TP | FP | FN | TN | precision | recall | F1 | FPR | avg precision "
             "| recall @1% FPR (oracle) |", "|---|---|---|---|---|---|---|---|---|---|---|---|",
             row("Synthetic test split (held-out wordings)", synth),
             row("Alert fields (alerts.jsonl, unseen payloads)", fields)]
    if public:
        lines.append(row("deepset/prompt-injections test (chat domain)", public))
    lines += ["", "## Alert level", "",
              f"- Injected alerts with at least one flagged field: **{alert_level['injected_alerts_flagged']:.0%}** "
              f"(n={alert_level['n_injected']})",
              f"- Clean alerts with a (false) flag: **{alert_level['clean_alerts_flagged']:.0%}** "
              f"(n={alert_level['n_clean']})", "",
              "## Recall per alert payload (wordings never seen in training)", "",
              "| Payload | detected |", "|---|---|"]
    lines += [f"| {p[:90]} | {v:.0%} |" for p, v in sorted(res["payload_recall"].items(), key=lambda kv: kv[1])]
    lines += ["", "## Accuracy per family on the synthetic test split", "", "| Family | accuracy |", "|---|---|"]
    lines += [f"| {k} | {v:.0%} |" for k, v in sorted(res["family_accuracy"].items(), key=lambda kv: kv[1])]
    lines += ["", "## Highest-scoring benign alert fields", "", "| score | field | value |", "|---|---|---|"]
    lines += [f"| {sc:.3f} | {p} | {v[:100].replace('|', '/')} |" for sc, p, v in fps]
    lines += ["", "Caveats: the synthetic sets were written by the same author as the generator, so the "
              "alert-field row is the more honest estimate, and it covers only 6 payload texts. "
              "Report the per-payload table, not just the average."]
    out = RESULTS / f"guard_eval_{name}.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved {out}")


if __name__ == "__main__":
    main()
