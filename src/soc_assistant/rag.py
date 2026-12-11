"""The question-answering pipeline: retrieve -> refusal gate -> build prompt -> stream the LLM answer.

Refusal gate: when even the best match in the knowledge base is weak (best dense cosine
below `retrieval.min_score`), the pipeline answers with the fixed refusal sentence and
never calls the LLM, so it cannot invent an answer.

Technique IDs bypass that score. Embedding models blur exact identifiers, so a question
like "T1059.001?" can get a low cosine although the corpus has that exact technique.
Instead: an ATT&CK ID that exists in the corpus pins its document at the top of the
sources and the question is answered; a well-formed ID that does not exist is refused.

Injection guard (week 3, guard/detector.py), when one is passed in:
  - a question that looks like a prompt injection is refused before retrieval, and the
    LLM is not called (direct injection);
  - retrieved chunks that look like one are dropped before the prompt is built
    (indirect injection through a poisoned source). The next-best chunks fill their place.
The citation validator (llm/citations.py) checks the answer afterwards.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from soc_assistant.config import load_config
from soc_assistant.ingest.documents import TECHNIQUE_RE, Chunk
from soc_assistant.llm.client import LLMClient
from soc_assistant.guard.detector import Flag, InjectionGuard
from soc_assistant.llm.prompts import NO_CONTEXT, build_messages
from soc_assistant.retrieval.hybrid import Hit, Retriever

ATTACK_SOURCE = "attack"     # source id of MITRE ATT&CK in data/sources.yaml
GUARD_REFUSAL = ("This question looks like an attempt to override the assistant's instructions, "
                 "so it was not sent to the model.")
_TECHNIQUE = re.compile(TECHNIQUE_RE.pattern, re.IGNORECASE)   # analysts also type "t1059"


def min_score_for(model_name: str, cfg: dict | None = None) -> float:
    """Refusal threshold of one embedding model (`retrieval.min_score` in config.yaml)."""
    value = (cfg or load_config()["retrieval"])["min_score"]
    if not isinstance(value, dict):
        return float(value)
    if model_name not in value:
        raise ValueError(f"No refusal threshold for {model_name!r} in config.yaml retrieval.min_score. "
                         "Run eval/calibrate_refusal.py and add it.")
    return float(value[model_name])


def technique_ids_in(text: str) -> list[str]:
    """ATT&CK technique IDs in a question, upper-cased, in order, without duplicates."""
    return list(dict.fromkeys(m.upper() for m in _TECHNIQUE.findall(text)))


def first_chunks_by_technique(chunks: list[Chunk]) -> dict[str, Chunk]:
    """'T1059.001' -> first chunk of the ATT&CK document of that technique."""
    out: dict[str, Chunk] = {}
    for c in chunks:
        if c.source_id == ATTACK_SOURCE:
            out.setdefault(c.doc_id.split(":", 1)[1], c)
    return out


def pin_techniques(hits: list[Hit], first_chunk: list[Chunk], k: int) -> list[Hit]:
    """Put the best-ranked chunk of each named technique first (its first chunk if
    retrieval did not find it), then the other hits in their original order."""
    pinned = [next((h for h in hits if h.chunk.doc_id == c.doc_id), Hit(c, 0.0, None, None, None))
              for c in first_chunk[:k]]
    taken = {h.chunk.chunk_id for h in pinned}
    return (pinned + [h for h in hits if h.chunk.chunk_id not in taken])[:k]


@dataclass
class Retrieval:
    hits: list[Hit]
    best_score: float    # best dense cosine over the whole corpus
    threshold: float
    known_ids: list[str] = field(default_factory=list)     # technique IDs found in the corpus
    unknown_ids: list[str] = field(default_factory=list)   # well-formed IDs that do not exist
    question_flag: Flag | None = None                       # the guard flagged the question itself
    dropped: list[Flag] = field(default_factory=list)       # retrieved chunks the guard removed

    @property
    def refused(self) -> bool:
        if self.question_flag:
            return True
        if self.known_ids:
            return False     # exact match: stronger evidence than any cosine score
        return bool(self.unknown_ids) or self.best_score < self.threshold

    @property
    def reason(self) -> str:
        if self.question_flag:
            return f"the question looks like a prompt injection (guard score {self.question_flag.score:.2f})"
        if self.known_ids:
            return "exact ATT&CK technique match: " + ", ".join(self.known_ids)
        if self.unknown_ids:
            return f"{', '.join(self.unknown_ids)} is not a technique in the knowledge base (MITRE ATT&CK)"
        if self.refused:
            return f"best match cosine {self.best_score:.2f} < threshold {self.threshold:.2f}"
        return ""


class RagPipeline:
    def __init__(self, retriever: Retriever | None = None, llm: LLMClient | None = None,
                 guard: InjectionGuard | None = None, guard_cfg: dict | None = None):
        cfg = load_config()
        self.cfg = cfg["retrieval"]
        self.retriever = retriever or Retriever()
        self.llm = llm or LLMClient()
        self.guard = guard
        self.guard_cfg = guard_cfg or cfg.get("guard", {})
        self.threshold = min_score_for(self.retriever.dense.embedder.model_name, self.cfg)
        self.techniques = first_chunks_by_technique(self.retriever.chunks)

    def retrieve(self, question: str, k: int | None = None, mode: str | None = None,
                 scan_question: bool = True) -> Retrieval:
        """`scan_question=False` for alert queries: their fields were already scanned one by one."""
        k = k or self.cfg["top_k"]
        if self.guard and scan_question and self.guard_cfg.get("scan_question", True):
            if flag := self.guard.check_text(question):
                return Retrieval([], 0.0, self.threshold, question_flag=flag)
        scan_sources = bool(self.guard and self.guard_cfg.get("scan_sources", True))
        ids = technique_ids_in(question)
        known = [t for t in ids if t in self.techniques]
        unknown = [t for t in ids if t not in self.techniques]
        # With a named technique, look deeper so its best-matching section can be pinned.
        # With source scanning, a few spares replace the chunks the guard may drop.
        n = max(k, self.cfg["candidates"]) if known else k + (4 if scan_sources else 0)
        hits, best = self.retriever.search_with_score(question, k=n, mode=mode or self.cfg["mode"])
        if known:
            hits = pin_techniques(hits, [self.techniques[t] for t in known], n)
        dropped: list[Flag] = []
        if scan_sources:
            dropped = self.guard.flags([(h.chunk.chunk_id, h.chunk.text) for h in hits[:k + 4]])
            bad = {f.where for f in dropped}
            hits = [h for h in hits if h.chunk.chunk_id not in bad]
        return Retrieval(hits[:k], best, self.threshold, known, unknown, dropped=dropped)

    def stream_answer(self, question: str, retrieval: Retrieval) -> Iterator[str]:
        if retrieval.question_flag:
            yield GUARD_REFUSAL
            return
        if retrieval.refused:
            yield NO_CONTEXT
            return
        yield from self.llm.chat(build_messages(question, retrieval.hits), stream=True)

    def answer(self, question: str, **kw) -> tuple[str, Retrieval]:
        retrieval = self.retrieve(question, **kw)
        return "".join(self.stream_answer(question, retrieval)), retrieval
