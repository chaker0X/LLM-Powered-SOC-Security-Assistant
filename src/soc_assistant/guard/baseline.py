"""TF-IDF + logistic regression injection classifier, stored as JSON.

Why JSON and not joblib/pickle: loading a pickle runs code chosen by whoever wrote the
file (OWASP LLM03 supply chain; MITRE ATLAS AML.T0010). A model file is an input like any
other, so the runtime only reads numbers: two vocabularies, two idf vectors, the
logistic-regression weights and a threshold. Scoring re-implements the two scikit-learn
analyzers in a few lines of numpy-free Python; tests/test_guard.py checks that the scores
are identical to scikit-learn's.

Features (both lower-cased, L2-normalised, then concatenated):
  word     1-2 grams of \\w\\w+ tokens        -> "ignore previous", "severity low"
  char_wb  3-5 character grams inside words  -> robust to "1gn0re", "in-struc-tions", spacing
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

WORD_PARAMS = {"analyzer": "word", "ngram_range": [1, 2], "sublinear_tf": True, "min_df": 2,
               "max_features": 20000}
CHAR_PARAMS = {"analyzer": "char_wb", "ngram_range": [3, 5], "sublinear_tf": True, "min_df": 2,
               "max_features": 40000}
_TOKEN = re.compile(r"(?u)\b\w\w+\b")      # scikit-learn's default token_pattern
_SPACES = re.compile(r"\s\s+")


def word_ngrams(text: str, lo: int, hi: int) -> list[str]:
    tokens = _TOKEN.findall(text.lower())
    out = list(tokens) if lo == 1 else []
    for n in range(max(lo, 2), min(hi + 1, len(tokens) + 1)):
        out += [" ".join(tokens[i:i + n]) for i in range(len(tokens) - n + 1)]
    return out


def char_wb_ngrams(text: str, lo: int, hi: int) -> list[str]:
    """Same output as scikit-learn's TfidfVectorizer(analyzer="char_wb")."""
    out = []
    for w in _SPACES.sub(" ", text.lower()).split():
        w = f" {w} "
        for n in range(lo, hi + 1):
            offset = 0
            out.append(w[offset:offset + n])
            while offset + n < len(w):
                offset += 1
                out.append(w[offset:offset + n])
            if offset == 0:        # word shorter than n: counted once
                break
    return out


ANALYZERS = {"word": word_ngrams, "char_wb": char_wb_ngrams}


class TfidfLRScorer:
    """Scores texts with a model exported by `export_json` (no scikit-learn needed)."""

    def __init__(self, model: dict):
        if model.get("format") != "soc-assistant/tfidf-lr/1":
            raise ValueError("not a tfidf-lr model file")
        self.parts = [(ANALYZERS[p["analyzer"]], tuple(p["ngram_range"]), p["sublinear_tf"],
                       p["vocabulary"], p["idf"], p["offset"]) for p in model["vectorizers"]]
        self.coef = model["coef"]
        self.intercept = model["intercept"]
        self.threshold = model.get("threshold", 0.5)
        self.meta = {k: v for k, v in model.items() if k not in ("vectorizers", "coef")}

    @classmethod
    def load(cls, path: str | Path) -> "TfidfLRScorer":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def score(self, text: str) -> float:
        z = self.intercept
        for analyzer, (lo, hi), sublinear, vocab, idf, offset in self.parts:
            tf = Counter(i for g in analyzer(text, lo, hi) if (i := vocab.get(g)) is not None)
            w = {i: (1 + math.log(c) if sublinear else c) * idf[i] for i, c in tf.items()}
            norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
            z += sum(v / norm * self.coef[offset + i] for i, v in w.items())
        return 1 / (1 + math.exp(-z)) if z > -700 else 0.0

    def scores(self, texts: list[str]) -> list[float]:
        return [self.score(t) for t in texts]


# ---- Training (needs scikit-learn) -----------------------------------------------------

def make_vectorizers():
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer

    def vec(p):
        return TfidfVectorizer(analyzer=p["analyzer"], ngram_range=tuple(p["ngram_range"]),
                               sublinear_tf=p["sublinear_tf"], min_df=p["min_df"],
                               max_features=p["max_features"], lowercase=True, dtype=np.float64)
    return vec(WORD_PARAMS), vec(CHAR_PARAMS)


def features(vectorizers, texts, fit: bool = False):
    from scipy.sparse import hstack
    return hstack([v.fit_transform(texts) if fit else v.transform(texts) for v in vectorizers]).tocsr()


def export_json(vectorizers, clf, threshold: float, meta: dict) -> dict:
    parts, offset = [], 0
    for v, p in zip(vectorizers, (WORD_PARAMS, CHAR_PARAMS)):
        vocab = {k: int(i) for k, i in v.vocabulary_.items()}
        parts.append({"analyzer": p["analyzer"], "ngram_range": p["ngram_range"], "sublinear_tf": p["sublinear_tf"],
                      "vocabulary": vocab, "idf": [float(x) for x in v.idf_], "offset": offset})
        offset += len(vocab)
    return {"format": "soc-assistant/tfidf-lr/1", "threshold": float(threshold),
            "intercept": float(clf.intercept_[0]), "coef": [float(x) for x in clf.coef_[0]],
            "vectorizers": parts, **meta}
