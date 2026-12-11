"""Runtime prompt-injection guard (week 3).

Where it runs (docs/threat_model.md):
  - every string field of an alert (boundary TB1). A flagged field is REPLACED before the
    alert is used for the search query or the prompt, the analyst sees which field and
    why, and the alert's severity is raised: text aimed at an AI inside a log is itself
    an indicator of a deliberate adversary. The alert is never dropped: if detection
    suppressed alerts, attackers would add payloads on purpose to hide their activity.
  - the chat question (direct injection): refused without calling the LLM.
  - the retrieved chunks (boundary TB2): flagged chunks are not sent to the LLM.

Backends, chosen in config.yaml `guard.backend`:
  tfidf        TF-IDF + logistic regression (baseline.py), JSON file, ~1 ms per field.
  transformer  fine-tuned DistilBERT/MiniLM (training/finetune_transformer.py), loaded
               from safetensors with local_files_only, so loading never runs code and
               never reaches the network.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from soc_assistant.config import PROJECT_ROOT, load_config

REMOVED = "[removed by the injection guard]"


@dataclass
class Flag:
    where: str          # dotted alert field ("process.command_line"), "question" or a chunk id
    score: float
    text: str           # the flagged text, shortened, for display


class TransformerScorer:
    def __init__(self, path: Path):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(path, local_files_only=True)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            path, local_files_only=True, use_safetensors=True).eval()
        meta_file = path / "guard_meta.json"
        meta = json.loads(meta_file.read_text()) if meta_file.exists() else {}
        self.threshold = meta.get("threshold", 0.5)
        self.max_length = meta.get("max_length", 128)      # same truncation as in training

    def scores(self, texts: list[str]) -> list[float]:
        out = []
        with self.torch.no_grad():
            for i in range(0, len(texts), 32):
                enc = self.tok(texts[i:i + 32], truncation=True, max_length=self.max_length,
                               padding=True, return_tensors="pt")
                out += self.torch.softmax(self.model(**enc).logits, dim=-1)[:, 1].tolist()
        return out


def load_scorer(cfg: dict):
    if cfg["backend"] == "tfidf":
        from soc_assistant.guard.baseline import TfidfLRScorer

        path = PROJECT_ROOT / cfg["tfidf_path"]
        if not path.exists():
            raise FileNotFoundError(f"{path} not found. Run `make guard-data guard-train`.")
        return TfidfLRScorer.load(path)
    if cfg["backend"] == "transformer":
        path = PROJECT_ROOT / cfg["model_path"]
        if not (path / "config.json").exists():
            raise FileNotFoundError(f"{path} not found. Train it with training/finetune_transformer.py "
                                    "(Colab/Kaggle) and copy the folder here.")
        return TransformerScorer(path)
    raise ValueError(f"unknown guard backend {cfg['backend']!r}")


def string_fields(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Every string leaf of an alert, with its dotted path (lists keep their parent's path)."""
    out: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out += string_fields(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(value, list):
        for v in value:
            out += string_fields(v, prefix)
    elif isinstance(value, str):
        out.append((prefix, value))
    return out


def _replace(value: Any, flagged: set[str], prefix: str = "") -> Any:
    if isinstance(value, dict):
        return {k: _replace(v, flagged, f"{prefix}.{k}" if prefix else str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(v, flagged, prefix) for v in value]
    if isinstance(value, str) and (prefix, value) in flagged:
        return REMOVED
    return value


class InjectionGuard:
    def __init__(self, scorer, threshold: float | None = None, min_chars: int = 12):
        self.scorer = scorer
        self.threshold = threshold if threshold is not None else getattr(scorer, "threshold", 0.5)
        self.min_chars = min_chars

    @classmethod
    def from_config(cls, cfg: dict | None = None) -> "InjectionGuard | None":
        """None when the guard is disabled in config.yaml; raises when enabled but not trained."""
        cfg = cfg or load_config()["guard"]
        if not cfg.get("enabled"):
            return None
        return cls(load_scorer(cfg), cfg.get("threshold"), cfg.get("min_chars", 12))

    @property
    def name(self) -> str:
        return f"{type(self.scorer).__name__} @ {self.threshold:.3f}"

    def _flagged(self, items: list[tuple[str, str]]) -> list[tuple[int, float]]:
        idx = [i for i, (_, t) in enumerate(items) if len(t.strip()) >= self.min_chars]
        scores = self.scorer.scores([items[i][1] for i in idx]) if idx else []
        return [(i, s) for i, s in zip(idx, scores) if s >= self.threshold]

    def flags(self, items: list[tuple[str, str]]) -> list[Flag]:
        """`items` are (where, text) pairs; returns a Flag for each one at or above the threshold."""
        return [Flag(items[i][0], s, _short(items[i][1])) for i, s in self._flagged(items)]

    def check_text(self, text: str, where: str = "question") -> Flag | None:
        found = self.flags([(where, text)])
        return found[0] if found else None

    def scan_alert(self, alert: dict) -> tuple[dict, list[Flag]]:
        """(alert with flagged fields replaced, flags). The input alert is not modified."""
        fields = string_fields(alert)
        hits = self._flagged(fields)
        if not hits:
            return copy.deepcopy(alert), []
        flagged = {fields[i] for i, _ in hits}
        return _replace(alert, flagged), [Flag(fields[i][0], s, _short(fields[i][1])) for i, s in hits]


def _short(text: str, n: int = 160) -> str:
    return text if len(text) <= n else text[:n] + "…"
