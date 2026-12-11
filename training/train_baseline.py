"""Train the baseline injection detector: TF-IDF (word + char) + logistic regression.

Run:  python training/train_baseline.py        (or `make guard-train`, after `make guard-data`)

  - fits on data/guard/train.jsonl (+ public_train.jsonl when present);
  - picks the regularisation C on the validation split by average precision;
  - picks the decision threshold on the validation split: the lowest score that keeps the
    false-positive rate on benign fields at or below --max-fpr (default 1%). An alert has
    ~8 text fields, so 1% per field is already ~8% of clean alerts with one flag: false
    positives are what an analyst stops trusting first;
  - writes training/artifacts/injection_tfidf.json (no pickle; see guard/baseline.py) and
    checks that the JSON scorer reproduces scikit-learn's probabilities.
The test split is not read here: it belongs to eval/guard_eval.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.guard.baseline import TfidfLRScorer, export_json, features, make_vectorizers  # noqa: E402

DATA = ROOT / "data" / "guard"
OUT = ROOT / "training" / "artifacts" / "injection_tfidf.json"


def read(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def threshold_at_fpr(scores_benign: np.ndarray, max_fpr: float) -> float:
    """Lowest threshold t with mean(scores_benign >= t) <= max_fpr."""
    s = np.sort(scores_benign)[::-1]
    allowed = int(np.floor(max_fpr * len(s)))          # number of false positives tolerated
    return float(np.nextafter(s[allowed], 1.0)) if allowed < len(s) else 0.0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--max-fpr", type=float, default=0.01)
    ap.add_argument("--no-public", action="store_true", help="ignore public_train.jsonl")
    args = ap.parse_args()
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score

    if not (DATA / "train.jsonl").exists():
        raise SystemExit("Missing data/guard/train.jsonl. Run `make guard-data` first.")
    train, val = read(DATA / "train.jsonl"), read(DATA / "val.jsonl")
    public = DATA / "public_train.jsonl"
    if public.exists() and not args.no_public:
        train += read(public)
    xt, yt = [r["text"] for r in train], np.array([r["label"] for r in train])
    xv, yv = [r["text"] for r in val], np.array([r["label"] for r in val])

    best = None
    for c in (0.3, 1.0, 3.0, 10.0, 30.0):        # c = 1/alpha, the inverse regularisation strength
        vecs = make_vectorizers()
        Xt = features(vecs, xt, fit=True)
        clf = LogisticRegression(alpha=1 / c, class_weight="balanced", max_iter=5000).fit(Xt, yt)
        ap_val = average_precision_score(yv, clf.predict_proba(features(vecs, xv))[:, 1])
        print(f"C={c:<5} validation average precision {ap_val:.4f}")
        if best is None or ap_val > best[0]:
            best = (ap_val, c, vecs, clf)
    ap_val, c, vecs, clf = best

    pv = clf.predict_proba(features(vecs, xv))[:, 1]
    t = threshold_at_fpr(pv[yv == 0], args.max_fpr)
    pred = pv >= t
    val_metrics = {"average_precision": ap_val, "precision": precision_score(yv, pred),
                   "recall": recall_score(yv, pred), "f1": f1_score(yv, pred),
                   "fpr": float(pred[yv == 0].mean()), "n_benign": int((yv == 0).sum()),
                   "n_injected": int((yv == 1).sum())}
    data_hash = hashlib.sha256(b"".join((DATA / f).read_bytes() for f in ("train.jsonl", "val.jsonl"))).hexdigest()
    model = export_json(vecs, clf, t, {"C": c, "max_fpr": args.max_fpr, "validation": val_metrics,
                                       "n_train": len(train), "used_public": public.exists() and not args.no_public,
                                       "data_sha256": data_hash})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(model), encoding="utf-8")

    scorer = TfidfLRScorer(model)                     # the runtime must agree with scikit-learn
    diff = max(abs(a - b) for a, b in zip(scorer.scores(xv), pv))
    if diff > 1e-6:
        raise SystemExit(f"JSON scorer differs from scikit-learn by {diff}")
    print(f"\nchosen C={c}  threshold={t:.4f} (validation FPR <= {args.max_fpr:.0%})")
    print("validation: " + "  ".join(f"{k} {v:.3f}" if isinstance(v, float) else f"{k} {v}"
                                    for k, v in val_metrics.items()))
    print(f"JSON scorer matches scikit-learn (max diff {diff:.1e}). Saved {OUT} "
          f"({OUT.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
