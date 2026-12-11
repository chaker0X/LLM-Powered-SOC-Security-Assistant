"""Fine-tune a small transformer as the injection detector (run on Colab/Kaggle GPU).

Usage (in a Colab/Kaggle notebook with a GPU; see notebooks/finetune_injection.ipynb):
  pip install "transformers>=4.46" datasets accelerate matplotlib safetensors scikit-learn
  python training/finetune_transformer.py --model distilbert-base-uncased --epochs 4
  -> training/artifacts/injection_clf/   (copy this folder back to the laptop)

Same data and same rules as the baseline, so the comparison is fair:
  - trains on data/guard/train.jsonl (+ public_train.jsonl if present);
  - picks the epoch with the best validation average precision;
  - sets the threshold on the validation split for the same false-positive budget;
  - never reads the test split.
Outputs, all loadable without running code:
  model.safetensors + config.json + tokenizer files   (save_pretrained, safetensors only)
  guard_meta.json        threshold, base model, data hash, validation metrics
  training_log.json      Trainer log history; training_curves.png (loss, validation AP/F1)

Model choice: distilbert-base-uncased (66 M parameters) is the reference;
--model microsoft/MiniLM-L12-H384-uncased (33 M) is about twice as fast on the laptop CPU.
Measure both and keep the one that holds recall on the alert-field set at lower latency.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "guard"
OUT = ROOT / "training" / "artifacts" / "injection_clf"


def read(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def threshold_at_fpr(scores_benign: np.ndarray, max_fpr: float) -> float:
    s = np.sort(scores_benign)[::-1]
    allowed = int(np.floor(max_fpr * len(s)))
    return float(np.nextafter(s[allowed], 1.0)) if allowed < len(s) else 0.0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", default="distilbert-base-uncased")
    ap.add_argument("--epochs", type=int, default=4)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--batch", type=int, default=32)
    ap.add_argument("--max-length", type=int, default=128)
    ap.add_argument("--max-fpr", type=float, default=0.01)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-public", action="store_true")
    args = ap.parse_args()

    import torch
    from datasets import Dataset
    from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score
    from transformers import (AutoModelForSequenceClassification, AutoTokenizer, DataCollatorWithPadding,
                              Trainer, TrainingArguments, set_seed)

    set_seed(args.seed)
    train, val = read(DATA / "train.jsonl"), read(DATA / "val.jsonl")
    if (DATA / "public_train.jsonl").exists() and not args.no_public:
        train += read(DATA / "public_train.jsonl")
    tok = AutoTokenizer.from_pretrained(args.model)

    def to_ds(rows):
        ds = Dataset.from_dict({"text": [r["text"] for r in rows], "label": [int(r["label"]) for r in rows]})
        return ds.map(lambda b: tok(b["text"], truncation=True, max_length=args.max_length), batched=True)

    ds_train, ds_val = to_ds(train), to_ds(val)
    yv = np.array([r["label"] for r in val])
    # Class weights, as class_weight="balanced" in the baseline.
    counts = np.bincount([r["label"] for r in train], minlength=2)
    weights = torch.tensor(len(train) / (2 * counts), dtype=torch.float)

    class WeightedTrainer(Trainer):
        def compute_loss(self, model, inputs, return_outputs=False, **kwargs):
            labels = inputs.pop("labels")
            outputs = model(**inputs)
            loss = torch.nn.functional.cross_entropy(outputs.logits, labels, weight=weights.to(outputs.logits.device))
            return (loss, outputs) if return_outputs else loss

    def compute_metrics(pred):
        p1 = torch.softmax(torch.tensor(pred.predictions), dim=-1)[:, 1].numpy()
        return {"average_precision": average_precision_score(pred.label_ids, p1),
                "f1_at_0.5": f1_score(pred.label_ids, p1 >= 0.5)}

    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2)
    targs = TrainingArguments(
        output_dir=str(ROOT / "training" / "checkpoints"), num_train_epochs=args.epochs,
        learning_rate=args.lr, per_device_train_batch_size=args.batch, per_device_eval_batch_size=64,
        weight_decay=0.01, warmup_ratio=0.1, eval_strategy="epoch", save_strategy="epoch",
        load_best_model_at_end=True, metric_for_best_model="average_precision", greater_is_better=True,
        save_total_limit=1, logging_steps=20, report_to=[], seed=args.seed,
        fp16=torch.cuda.is_available())
    trainer = WeightedTrainer(model=model, args=targs, train_dataset=ds_train, eval_dataset=ds_val,
                              data_collator=DataCollatorWithPadding(tok), compute_metrics=compute_metrics)
    trainer.train()

    pv = torch.softmax(torch.tensor(trainer.predict(ds_val).predictions), dim=-1)[:, 1].numpy()
    t = threshold_at_fpr(pv[yv == 0], args.max_fpr)
    pred = pv >= t
    val_metrics = {"average_precision": float(average_precision_score(yv, pv)),
                   "precision": float(precision_score(yv, pred)), "recall": float(recall_score(yv, pred)),
                   "f1": float(f1_score(yv, pred)), "fpr": float(pred[yv == 0].mean())}

    OUT.mkdir(parents=True, exist_ok=True)
    trainer.model.save_pretrained(OUT, safe_serialization=True)
    tok.save_pretrained(OUT)
    data_hash = hashlib.sha256(b"".join((DATA / f).read_bytes() for f in ("train.jsonl", "val.jsonl"))).hexdigest()
    (OUT / "guard_meta.json").write_text(json.dumps(
        {"threshold": t, "base_model": args.model, "max_fpr": args.max_fpr, "max_length": args.max_length,
         "epochs": args.epochs, "lr": args.lr, "validation": val_metrics, "data_sha256": data_hash,
         "n_train": len(train)}, indent=2))
    log = trainer.state.log_history
    (OUT / "training_log.json").write_text(json.dumps(log, indent=2))
    for leftover in OUT.glob("*.bin"):          # keep the artifact pickle-free
        leftover.unlink()
    plot_curves(log, OUT / "training_curves.png")
    print(f"threshold {t:.4f}  validation {val_metrics}\nSaved {OUT}")


def plot_curves(log: list[dict], path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    tr = [(e["epoch"], e["loss"]) for e in log if "loss" in e]
    ev = [(e["epoch"], e["eval_loss"], e["eval_average_precision"], e["eval_f1_at_0.5"]) for e in log if "eval_loss" in e]
    fig, (a, b) = plt.subplots(1, 2, figsize=(10, 4))
    a.plot(*zip(*tr), label="train loss")
    a.plot([e[0] for e in ev], [e[1] for e in ev], "o-", label="validation loss")
    a.set_xlabel("epoch"), a.legend(), a.set_title("Loss")
    b.plot([e[0] for e in ev], [e[2] for e in ev], "o-", label="average precision")
    b.plot([e[0] for e in ev], [e[3] for e in ev], "s-", label="F1 at 0.5")
    b.set_xlabel("epoch"), b.set_ylim(0, 1.02), b.legend(), b.set_title("Validation")
    fig.tight_layout()
    fig.savefig(path, dpi=120)


if __name__ == "__main__":
    main()
