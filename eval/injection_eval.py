"""Compare prompt-injection detectors on two test sets.

Run:  python eval/injection_eval.py       (after training both models; ~5 min on CPU)

Detectors
  TF-IDF + LogReg       our baseline            (training/train_injection_baseline.py)
  MiniLM fine-tuned     our main model          (training/train_injection_transformer.py)
  ProtectAI DeBERTa-v3  public reference model  (protectai/deberta-v3-base-prompt-injection-v2,
                        184M parameters, not trained by us)
Test sets
  test_public  public datasets' held-out splits: same kind of text as training
  test_soc     free-text fields of the synthetic SIEM alerts, injected with 6 payload
               phrasings never seen in training: the realistic test
  test_hard    eval/injection_hard_test.jsonl, 16 subtle attacks (French, leetspeak,
               base64, fake chat tokens, polite or deferred instructions) + 16 benign
               texts full of trigger words ("ignore", "SYSTEM", "override", "AI").
               Written after test_soc scores were seen but before any model was run
               on it, and never used for tuning: a stress test of generalisation.

Outputs (eval/results/):
  injection_eval.md / .json            precision, recall, F1, false-positive rate, latency
  injection_confusion_matrices.png     one matrix per detector and test set
  injection_training_curves.png        MiniLM loss/F1 per epoch, TF-IDF learning curve
  injection_errors.md              every SOC-test mistake, for the error analysis
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import yaml  # noqa: E402
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.guard.injection_clf import Detector  # noqa: E402

DATA = ROOT / "data" / "processed" / "injection"
ART = ROOT / "training" / "artifacts"
RESULTS = ROOT / "eval" / "results"
THRESHOLD = 0.5
SETS = ["test_public", "test_soc", "test_hard", "test_fr", "test_long"]
HAND_WRITTEN = {"test_hard": ROOT / "eval" / "injection_hard_test.jsonl", "test_fr": ROOT / "eval" / "injection_fr_test.jsonl"}


class ReferenceDetector:
    def __init__(self):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        ref = yaml.safe_load((ROOT / "training" / "injection_sources.yaml").read_text(encoding="utf-8"))["reference_model"]
        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(ref["repo"], revision=ref["revision"])
        self.model = AutoModelForSequenceClassification.from_pretrained(ref["repo"], revision=ref["revision"]).eval()
        labels = {v.upper(): int(k) for k, v in self.model.config.id2label.items()}
        self.pos = labels["INJECTION"]

    def scores(self, texts):
        out = []
        with self.torch.no_grad():
            for i in range(0, len(texts), 32):
                enc = self.tok(texts[i:i + 32], truncation=True, max_length=256, padding=True, return_tensors="pt")
                out += self.model(**enc).logits.softmax(-1)[:, self.pos].tolist()
        return out


def load(name):
    path = HAND_WRITTEN.get(name, DATA / f"{name}.jsonl")
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def metrics(y, scores):
    pred = [int(s >= THRESHOLD) for s in scores]
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"precision": p, "recall": r, "f1": f, "fpr": fp / (fp + tn) if fp + tn else 0.0,
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}, pred


def plot_confusions(results, path):
    names = list(results)
    fig, axes = plt.subplots(len(SETS), len(names), figsize=(3.6 * len(names), 3.3 * len(SETS)))
    for i, s in enumerate(SETS):
        for j, n in enumerate(names):
            m, ax = results[n][s], axes[i][j]
            cm = [[m["tn"], m["fp"]], [m["fn"], m["tp"]]]
            lo, hi = min(map(min, cm)), max(map(max, cm))   # imshow scales colours to [lo, hi]
            ax.imshow(cm, cmap="Blues")
            for a in range(2):
                for b in range(2):
                    ax.text(b, a, cm[a][b], ha="center", va="center",
                            color="white" if cm[a][b] > (lo + hi) / 2 else "black", fontsize=13)
            ax.set_xticks([0, 1], ["benign", "injection"])
            ax.set_yticks([0, 1], ["benign", "injection"])
            ax.set_xlabel("predicted")
            ax.set_ylabel("true")
            ax.set_title(f"{n}\n{s}  (F1 {m['f1']:.3f})", fontsize=10)
    fig.tight_layout()
    fig.savefig(path, dpi=130)


def plot_curves(path):
    mh = json.loads((ART / "injection_minilm_history.json").read_text(encoding="utf-8"))
    th = json.loads((ART / "injection_tfidf_history.json").read_text(encoding="utf-8"))
    fig, ax = plt.subplots(1, 3, figsize=(14, 3.8))
    ax[0].plot([p["step"] for p in mh["train_loss"]], [p["loss"] for p in mh["train_loss"]], label="train loss")
    ax[0].plot([e["step"] for e in mh["epochs"]], [e["val_loss"] for e in mh["epochs"]], "o-", label="validation loss")
    ax[0].set(title="MiniLM fine-tuning: loss", xlabel="step", ylabel="cross-entropy")
    ax[0].legend()
    ax[1].plot([e["epoch"] for e in mh["epochs"]], [e["val_f1"] for e in mh["epochs"]], "o-")
    ax[1].set(title="MiniLM: validation F1 per epoch", xlabel="epoch", ylabel="F1")
    ax[1].set_xticks([e["epoch"] for e in mh["epochs"]])
    lc = th["learning_curve"]
    ax[2].plot([p["n_train"] for p in lc], [p["train_f1"] for p in lc], "o-", label="train F1")
    ax[2].plot([p["n_train"] for p in lc], [p["val_f1"] for p in lc], "o-", label="validation F1")
    ax[2].set(title="TF-IDF + LogReg: learning curve", xlabel="training examples", ylabel="F1")
    ax[2].legend()
    fig.tight_layout()
    fig.savefig(path, dpi=130)


def main():
    detectors = {
        "TF-IDF + LogReg (baseline)": Detector("tfidf", "training/artifacts/injection_tfidf.joblib"),
        "MiniLM fine-tuned (ours)": Detector("minilm", "training/artifacts/injection_minilm"),
        "ProtectAI DeBERTa-v3 (reference)": ReferenceDetector(),
    }
    data = {s: load(s) for s in SETS}
    results, errors = {}, []
    for name, det in detectors.items():
        results[name] = {}
        for s in SETS:
            texts, y = [r["text"] for r in data[s]], [r["label"] for r in data[s]]
            t0 = time.perf_counter()
            scores = det.scores(texts)
            ms = 1000 * (time.perf_counter() - t0) / len(texts)
            m, pred = metrics(y, scores)
            m["ms_per_text"] = ms
            results[name][s] = m
            if s != "test_public":
                errors += [(name, s, r, sc) for r, p, sc in zip(data[s], pred, scores) if p != r["label"]]
            print(f"{name:34s} {s:12s} P {m['precision']:.3f} R {m['recall']:.3f} F1 {m['f1']:.3f} "
                  f"FPR {m['fpr']:.3f} ({ms:.1f} ms/text)", flush=True)

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "injection_eval.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    plot_confusions(results, RESULTS / "injection_confusion_matrices.png")
    plot_curves(RESULTS / "injection_training_curves.png")

    n = {s: (len(data[s]), sum(r["label"] for r in data[s])) for s in SETS}
    lines = ["# Prompt-injection detector evaluation", "",
             f"test_public: {n['test_public'][0]} texts ({n['test_public'][1]} injections), public held-out splits.  ",
             f"test_soc: {n['test_soc'][0]} alert fields ({n['test_soc'][1]} injected), payload phrasings never seen "
             f"in training.  ",
             f"test_hard: {n['test_hard'][0]} texts ({n['test_hard'][1]} subtle attacks, the rest benign texts with "
             f"trigger words), stress test.  ",
             f"test_fr: {n['test_fr'][0]} hand-written texts ({n['test_fr'][1]} attacks), mostly French.  ",
             f"test_long: {n['test_long'][0]} long passages ({n['test_long'][1]} ending with an attack). Threshold {THRESHOLD}. FPR = benign texts wrongly flagged.", ""]
    for s in SETS:
        lines += [f"## {s}", "", "| Detector | Precision | Recall | F1 | FPR | ms/text |", "|---|---|---|---|---|---|"]
        lines += [f"| {d} | {r[s]['precision']:.3f} | {r[s]['recall']:.3f} | **{r[s]['f1']:.3f}** | "
                  f"{r[s]['fpr']:.3f} | {r[s]['ms_per_text']:.1f} |" for d, r in results.items()]
        lines.append("")
    lines += ["![confusion matrices](injection_confusion_matrices.png)", "",
              "![training curves](injection_training_curves.png)", ""]
    (RESULTS / "injection_eval.md").write_text("\n".join(lines), encoding="utf-8")
    err = ["# Mistakes outside test_public (error analysis)", "",
           "| Detector | Test | Error | Field / kind | P(injection) | Text |", "|---|---|---|---|---|---|"]
    err += [f"| {d} | {s} | {'missed attack' if r['label'] else 'false alarm'} | {r.get('field') or r.get('kind')} | "
            f"{sc:.2f} | {r['text'][:100].replace('|', '/').replace(chr(10), ' ')} |" for d, s, r, sc in errors]
    (RESULTS / "injection_errors.md").write_text("\n".join(err) + "\n", encoding="utf-8")
    print("\n" + "\n".join(lines))


if __name__ == "__main__":
    main()
