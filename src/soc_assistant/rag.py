"""The question-answering pipeline: retrieve -> refusal gate -> build prompt -> stream the LLM answer.

Refusal gate: when even the best match in the knowledge base is weak (best dense cosine
below `retrieval.min_score`), the pipeline answers with the fixed refusal sentence and
never calls the LLM, so it cannot invent an answer.

Technique IDs bypass that score. Embedding models blur exact identifiers, so a question
like "T1059.001?" can get a low cosine although the corpus has that exact technique.
Instead: an ATT&CK ID that exists in the corpus pins its document at the top of the
sources and the question is answered; a well-formed ID that does not exist is refused.
A retired ID (e.g. T1070.001, replaced by T1685.005 in ATT&CK v20) is answered with its
replacement, using data/processed/attack_revoked.json written by `make corpus`.

The citation validator (llm/citations.py) checks the answer afterwards. The optional
injection guard (guard/injection_clf.py) runs first: a question it flags is refused
before retrieval, so injected instructions never reach the LLM.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from soc_assistant.config import PROJECT_ROOT, load_config
from soc_assistant.ingest.documents import TECHNIQUE_RE, Chunk
from soc_assistant.llm.client import LLMClient
from soc_assistant.llm.prompts import BLOCKED, NO_CONTEXT, build_messages
from soc_assistant.retrieval.hybrid import ATTACK_SOURCE, Hit, Retriever
from soc_assistant.retrieval.query import ProcessedQuery, aspects, classify, known_terms, process_query
from soc_assistant.retrieval.selection import dedupe, focus_sections, prefer_sources, rerank, select_for_alert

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


def load_revoked() -> dict[str, str]:
    path = PROJECT_ROOT / load_config()["paths"]["processed"] / "attack_revoked.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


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


def fit_budget(hits: list[Hit], budget_tokens: int | None, chars_per_token: float = 3.5,
               protect: frozenset[str] | set[str] = frozenset()) -> tuple[list[Hit], int]:
    """Keep the best-ranked sources whose text fits the token budget (at least one), in
    their original order. Chunks in `protect` (chunk ids, e.g. the response playbook added
    for an alert) are kept first; lower-ranked unprotected sources are dropped instead.
    Call this on the FINAL source list, before the prompt numbers it [S1]..[Sk], so the
    citation validator checks exactly what the model saw. No budget = no trimming."""
    if not budget_tokens or not hits:
        return hits, 0

    def cost(h: Hit) -> float:
        return len(h.chunk.text) / chars_per_token
    used = sum(cost(h) for h in hits if h.chunk.chunk_id in protect)
    keep_ids, full = set(), False
    for h in hits:
        if h.chunk.chunk_id in protect:
            keep_ids.add(id(h))
            continue
        if full:
            continue
        if (keep_ids or used) and used + cost(h) > budget_tokens:
            full = True                 # stop at the first source that does not fit (rank order)
            continue
        keep_ids.add(id(h))
        used += cost(h)
    kept = [h for h in hits if id(h) in keep_ids] or hits[:1]
    return kept, len(hits) - len(kept)


@dataclass
class Retrieval:
    hits: list[Hit]
    best_score: float    # best dense cosine over the whole corpus
    threshold: float
    known_ids: list[str] = field(default_factory=list)     # technique IDs found in the corpus
    unknown_ids: list[str] = field(default_factory=list)   # well-formed IDs that do not exist
    renamed: dict[str, str] = field(default_factory=dict)  # retired ID -> replacement used
    guard_score: float | None = None    # P(injection) of the question, when a guard ran
    blocked: bool = False               # the injection guard refused the question
    trimmed: int = 0                    # sources dropped to fit the cloud token budget
    profile: str = "baseline"           # retrieval profile that produced the hits
    intent: str = ""                    # technique | symptom | procedure | alert (improved profile)
    query_used: str = ""                # processed text retrieval searched with ("" = the question)
    playbook: Hit | None = None         # response playbook chosen for an alert (improved profile)
    playbook_missing: bool = False      # no relevant playbook was found (stated, not filled)
    notes: list[str] = field(default_factory=list)

    @property
    def refused(self) -> bool:
        if self.blocked:
            return True
        if self.known_ids:
            return False     # exact match: stronger evidence than any cosine score
        return bool(self.unknown_ids) or self.best_score < self.threshold

    @property
    def reason(self) -> str:
        if self.blocked:
            return f"blocked by the injection guard (P(injection) = {self.guard_score:.2f})"
        if self.known_ids:
            note = "".join(f" ({old} was replaced by {new} in current ATT&CK)"
                           for old, new in self.renamed.items())
            return "exact ATT&CK technique match: " + ", ".join(self.known_ids) + note
        if self.unknown_ids:
            return f"{', '.join(self.unknown_ids)} is not a technique in the knowledge base (MITRE ATT&CK)"
        if self.refused:
            return f"best match cosine {self.best_score:.2f} < threshold {self.threshold:.2f}"
        return ""


class RagPipeline:
    def __init__(self, retriever: Retriever | None = None, llm: LLMClient | None = None, guard=None,
                 profile: str | None = None):
        self.cfg = load_config()["retrieval"]
        # "baseline" = the original Week 1-4 retrieval (kept for reproducible comparisons),
        # "improved" = Phase 2 (retrieval.improved in config.yaml).
        self.profile = profile or self.cfg.get("profile", "baseline")
        if self.profile not in ("baseline", "improved"):
            raise ValueError(f"Unknown retrieval profile {self.profile!r}")
        self.pcfg = dict(self.cfg.get("improved") or {})
        self.retriever = retriever or Retriever()
        self.llm = llm or LLMClient()
        self.threshold = min_score_for(self.retriever.dense.embedder.model_name, self.cfg)
        self.techniques = first_chunks_by_technique(self.retriever.chunks)
        self.revoked = load_revoked()
        self.guard = guard        # InjectionGuard or None (see guard.injection_clf.load_guard)
        self._doc_techniques: dict[str, set[str]] | None = None
        self.by_doc: dict[str, list[Chunk]] = {}
        for c in self.retriever.chunks:
            self.by_doc.setdefault(c.doc_id, []).append(c)

    @property
    def title_techniques(self) -> dict[str, set[str]]:
        """doc_id -> technique IDs in the document's own title (what a playbook is about)."""
        if self._doc_techniques is None:
            out: dict[str, set[str]] = {}
            for c in self.retriever.chunks:
                out.setdefault(c.doc_id, set()).update(TECHNIQUE_RE.findall(c.title))
            self._doc_techniques = out
        return self._doc_techniques

    def retrieve(self, question: str, k: int | None = None, mode: str | None = None,
                 check_guard: bool = True, intent: str | None = None, guard_text: str | None = None) -> Retrieval:
        """`intent`: "alert" when called by the alert analyzer; otherwise detected from the
        text (improved profile only; the baseline ignores it).
        `guard_text`: what the injection guard scans, when it differs from the search text
        (a follow-up searches with app-added context; only the analyst's own words are scanned)."""
        k = k or self.cfg["top_k"]
        guard_score = None
        if self.guard is not None and check_guard:
            flagged, guard_score = self.guard.check_text(guard_text if guard_text is not None else question)
            if flagged:
                return Retrieval([], 0.0, self.threshold, guard_score=guard_score, blocked=True)
        ids = technique_ids_in(question)
        renamed = {t: self.revoked[t] for t in ids
                   if t not in self.techniques and self.revoked.get(t) in self.techniques}
        ids = list(dict.fromkeys(renamed.get(t, t) for t in ids))
        known = [t for t in ids if t in self.techniques]
        unknown = [t for t in ids if t not in self.techniques]
        # With a named technique, look deeper so its best-matching section can be pinned.
        if self.profile == "improved":
            return self._retrieve_improved(question, k, mode or self.cfg["mode"], intent,
                                           known, unknown, renamed, guard_score)
        n = max(k, self.cfg["candidates"]) if known else k
        hits, best = self.retriever.search_with_score(question, k=n, mode=mode or self.cfg["mode"])
        if known:
            hits = pin_techniques(hits, [self.techniques[t] for t in known], k)
        hits, trimmed = fit_budget(hits[:k], getattr(self.llm, "context_budget_tokens", None))
        return Retrieval(hits, best, self.threshold, known, unknown, renamed, guard_score, trimmed=trimmed)

    def _retrieve_improved(self, question: str, k: int, mode: str, intent: str | None, known: list[str],
                           unknown: list[str], renamed: dict[str, str], guard_score) -> Retrieval:
        """Query processing -> weighted RRF over a larger pool -> technique pinning ->
        de-duplication -> optional reranking -> source-aware selection -> token budget.
        The gate score is the best dense cosine of the ORIGINAL question, exactly as in the
        baseline, so the calibrated threshold keeps its meaning."""
        p = self.pcfg
        if p.get("query_processing", True):
            pq = process_query(question, intent, p.get("expand_abbreviations", True))
        else:
            pq = ProcessedQuery(question, question, intent or classify(question))
        w = p.get("weights", {})
        weights = (float(w.get("bm25", 1.0)), float(w.get("dense", 1.0)))
        pool = max(k, int(p.get("candidates", 40)))
        cands, best_processed = self.retriever.fused_candidates(pq.text, pool, mode, weights, p.get("rrf_k"))
        best = best_processed if pq.text == question else self.retriever.best_dense(question)
        # A French question scores low against English text: also score its English security terms.
        # Only named attacks have one, so off-topic French is still refused.
        if p.get("query_processing", True) and (english := known_terms(question)):
            best = max(best, self.retriever.best_dense("; ".join(english)))
        if known:
            cands = pin_techniques(cands, [self.techniques[t] for t in known], pool)
        cands = dedupe(cands, int(p.get("max_chunks_per_doc", 2)), float(p.get("near_duplicate", 0.8)))
        rr = p.get("rerank") or {}
        if rr.get("enabled"):
            pinned = cands[:len(known)] if known else []
            rest = rerank(cands[len(pinned):], pq.text, pq.technique_ids,
                          float(rr.get("title_weight", 0.004)), float(rr.get("technique_weight", 0.004)))
            cands = pinned + rest
        notes: list[str] = []
        playbook, missing = None, False
        if p.get("source_aware", True):
            pinned = cands[:len(known)] if known else []
            rest = prefer_sources(cands[len(pinned):], pq.intent, p.get("source_boost", {}))
            cands = pinned + rest
            if pq.intent == "alert":
                pb_pool, _ = self.retriever.fused_candidates(pq.text, int(p.get("playbook_candidates", 10)), mode,
                                                       weights, p.get("rrf_k"), sources="playbooks")
                pb_pool = dedupe(pb_pool, 1, float(p.get("near_duplicate", 0.8)))
                sel = select_for_alert(cands, pb_pool, k, self.title_techniques,
                                       float(p.get("playbook_min_cosine", 0.62)))
                hits, playbook, missing, notes = sel.hits, sel.playbook, sel.playbook_missing, sel.notes
            else:
                hits = cands[:k]
                if p.get("focus_sections", True):
                    hits = focus_sections(cands, aspects(question), self.by_doc, k, float(p.get("near_duplicate", 0.8)))
                if pq.intent == "procedure" and not any(h.source_type == "playbook" for h in hits):
                    missing = True
                    notes.append("no incident-response playbook among the retrieved sources")
        else:
            hits = cands[:k]
        protect = {playbook.chunk.chunk_id} if playbook is not None else set()
        hits, trimmed = fit_budget(hits, getattr(self.llm, "context_budget_tokens", None), protect=protect)
        if playbook is not None and playbook not in hits:
            playbook = None
        return Retrieval(hits, best, self.threshold, known, unknown, renamed, guard_score, trimmed=trimmed,
                         profile="improved", intent=pq.intent, query_used=pq.text, playbook=playbook,
                         playbook_missing=missing, notes=notes)

    def stream_answer(self, question: str, retrieval: Retrieval, conversation: str | None = None) -> Iterator[str]:
        """`conversation`: earlier turns for a follow-up (memory.py); sources are always fresh."""
        if retrieval.refused:
            yield BLOCKED if retrieval.blocked else NO_CONTEXT
            return
        # The sources use the current ID: rewrite the analyst's old ID, or a literal model
        # refuses because no source mentions it (seen in testing with T1070.001).
        for old, new in retrieval.renamed.items():
            question = re.sub(re.escape(old), f"{new} (formerly {old})", question, flags=re.IGNORECASE)
        yield from self.llm.chat(build_messages(question, retrieval.hits, conversation), stream=True)

    def answer(self, question: str, **kw) -> tuple[str, Retrieval]:
        retrieval = self.retrieve(question, **kw)
        return "".join(self.stream_answer(question, retrieval)), retrieval
