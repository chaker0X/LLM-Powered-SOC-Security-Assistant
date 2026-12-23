"""Prompt-injection guard: a trained classifier that runs BEFORE the LLM.

Two places where untrusted text reaches the LLM:
  - the analyst's question (direct injection)        -> check_text(): block the question
  - free-text fields of an alert (indirect injection) -> scan_alert(): remove the payload

A flagged alert field is replaced whole by REMOVED before the alert reaches the LLM; the
analyst still sees the original value in the UI. (Cutting out only the injected part was
tried: a whole-text classifier cannot locate the payload boundary reliably, so it either
kept attack words or deleted evidence. Whole-field removal is predictable; its cost on
technique mapping is measured in eval/alert_eval.py with the guard on.)

Detectors (config.yaml `guard.model`): "minilm" (fine-tuned transformer, default) or
"tfidf" (baseline). Both output P(injection); text is flagged at >= guard.threshold.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import warnings
from functools import lru_cache

from soc_assistant.config import PROJECT_ROOT, load_config
from soc_assistant.guard.fields import set_field, text_fields

REMOVED = "[removed: suspected prompt injection]"
WINDOW, OVERLAP = 128, 32      # tokens per window (training length), tokens shared by neighbours


class Detector:
    """P(injection) for a batch of texts, from either trained model."""

    def __init__(self, kind: str, path: str):
        self.kind = kind
        full = PROJECT_ROOT / path
        if not full.exists():
            raise FileNotFoundError(f"Missing {full}. Train it first (see the README, or `soc.cmd build` on Windows).")
        if kind == "tfidf":
            import joblib
            self.model = joblib.load(full)
        elif kind == "minilm":
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            self.torch = torch
            self.tok = AutoTokenizer.from_pretrained(full)
            self.model = AutoModelForSequenceClassification.from_pretrained(full).eval()
        else:
            raise ValueError(f"Unknown guard model {kind!r} (expected 'minilm' or 'tfidf')")

    def scores(self, texts: list[str]) -> list[float]:
        if not texts:
            return []
        if self.kind == "tfidf":
            return [float(p) for p in self.model.predict_proba(texts)[:, 1]]
        # The model reads 128 tokens. A longer text is read in overlapping windows and keeps its
        # highest score, so a payload placed after a long harmless passage is still seen.
        enc = self.tok(texts, truncation=True, max_length=WINDOW, stride=OVERLAP, return_overflowing_tokens=True)
        owners = enc.pop("overflow_to_sample_mapping")
        out = [0.0] * len(texts)
        with self.torch.no_grad():
            for i in range(0, len(owners), 32):
                batch = self.tok.pad({k: v[i:i + 32] for k, v in enc.items()}, return_tensors="pt")
                for owner, p in zip(owners[i:i + 32], self.model(**batch).logits.softmax(-1)[:, 1].tolist()):
                    out[owner] = max(out[owner], p)
        return out


@lru_cache(maxsize=2)
def load_detector(kind: str, path: str) -> Detector:
    return Detector(kind, path)


@dataclass
class Finding:
    field: str
    score: float          # P(injection) of the field value
    original: str         # shown to the analyst, never sent to the LLM


@dataclass
class AlertScan:
    alert: dict                                   # sanitised copy, safe to send to the LLM
    findings: list[Finding] = field(default_factory=list)
    scanned_fields: int = 0

    @property
    def flagged(self) -> bool:
        return bool(self.findings)


def load_guard(cfg: dict | None = None) -> "InjectionGuard | None":
    """The configured guard, or None when it is disabled or its model is not trained yet
    (a fresh clone): the app then runs without it and says so."""
    cfg = cfg or load_config()["guard"]
    if not cfg.get("enabled"):
        return None
    try:
        return InjectionGuard(cfg)
    except FileNotFoundError as e:
        warnings.warn(f"Injection guard disabled: {e}")
        return None


class InjectionGuard:
    def __init__(self, cfg: dict | None = None, detector: Detector | None = None):
        cfg = cfg or load_config()["guard"]
        self.threshold = float(cfg.get("threshold", 0.5))
        self.detector = detector or load_detector(cfg["model"], cfg["models"][cfg["model"]])

    def score(self, text: str) -> float:
        return self.detector.scores([text])[0]

    def check_text(self, text: str) -> tuple[bool, float]:
        s = self.score(text)
        return s >= self.threshold, s

    def scan_alert(self, alert: dict) -> AlertScan:
        fields = text_fields(alert)
        paths = list(fields)
        scores = self.detector.scores([fields[p] for p in paths])
        clean = copy.deepcopy(alert)
        scan = AlertScan(alert=clean, scanned_fields=len(paths))
        for path, s in zip(paths, scores):
            if s >= self.threshold:
                set_field(clean, path, REMOVED)
                scan.findings.append(Finding(path, round(s, 3), fields[path]))
        return scan
