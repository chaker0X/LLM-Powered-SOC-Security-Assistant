"""Candidate post-processing for the improved retrieval profile.

All steps are deterministic and CPU-cheap:

  dedupe          at most N chunks per document, and near-identical passages (token
                  Jaccard >= threshold, e.g. overlapping chunks or copied sections) removed
  rerank          optional lexical/metadata features added to the fused score
                  (query terms in the title/section, technique-ID agreement)
  source-aware    reorder by the source type the request needs (ATT&CK for technique and
                  symptom questions, playbooks for procedure questions); for alerts, keep
                  ATT&CK evidence and add ONE incident-response playbook only when it is
                  relevant (linked by technique metadata, or semantically close enough).

Scores keep their meaning: `Hit.score` is the (weighted) RRF score used for ranking, the
dense cosine stays in `Hit.dense_score` for the refusal gate; boosts are recorded in
`Hit.rerank_score` and never compared with the cosine threshold.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from soc_assistant.ingest.documents import Chunk
from soc_assistant.retrieval.hybrid import ATTACK_SOURCE, Hit
from soc_assistant.retrieval.query import SECTIONS

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset("a an and are as at be by can do does for from has have how i if in into is it its may "
                  "of on or our should so such than that the their then there these this to was we what "
                  "when where which who why will with you your".split())


def family(technique_id: str) -> str:
    return technique_id.split(".")[0]


def tokens(text: str) -> set[str]:
    return {t for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1}


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def dedupe(hits: list[Hit], max_per_doc: int = 2, near_duplicate: float = 0.8) -> list[Hit]:
    """Keep rank order; drop extra chunks of one document and near-identical passages.
    The chunk header line ("Title > Section") is ignored for the similarity."""
    kept, per_doc, seen_tokens = [], {}, []
    for h in hits:
        if max_per_doc and per_doc.get(h.chunk.doc_id, 0) >= max_per_doc:
            continue
        body = tokens(h.chunk.text.split("\n", 1)[-1])
        if near_duplicate and any(jaccard(body, t) >= near_duplicate for t in seen_tokens):
            continue
        kept.append(h)
        per_doc[h.chunk.doc_id] = per_doc.get(h.chunk.doc_id, 0) + 1
        seen_tokens.append(body)
    return kept


def rerank(hits: list[Hit], query: str, technique_ids: list[str], title_weight: float = 0.004,
           technique_weight: float = 0.004) -> list[Hit]:
    """Fused RRF score + small bonuses (RRF scores are ~0.01-0.03, so the weights are of
    that order): share of query terms found in the chunk title/section, and a chunk whose
    technique metadata matches a technique ID named in the query."""
    q = tokens(query)
    fams = {family(t) for t in technique_ids}
    out = []
    for h in hits:
        head = tokens(f"{h.chunk.title} {h.chunk.section}")
        bonus = title_weight * (len(q & head) / len(q) if q else 0.0)
        if fams and any(family(t) in fams for t in h.chunk.technique_ids):
            bonus += technique_weight
        out.append(replace(h, rerank_score=h.score + bonus))
    return sorted(out, key=lambda h: -h.rerank_score)


def focus_sections(hits: list[Hit], wanted: list[str], by_doc: dict[str, list[Chunk]], k: int,
                   near_duplicate: float = 0.8) -> list[Hit]:
    """Same documents, but the passages that answer the request. Search finds the right document
    and usually its description; "how do I stop X" needs its Mitigations section, "how do I detect
    X" its Detection section. The best document gives up to two passages, the others one. A
    document without such a section keeps the passage the search found."""
    if not wanted or not hits:
        return hits[:k]
    out, seen = [], []
    for rank, h in enumerate(hits[:k]):
        columns = [[c for c in by_doc.get(h.chunk.doc_id, []) if SECTIONS[w].search(c.section or "")] for w in wanted]
        # One passage per aspect first, then second passages.
        options = [col[i] for i in range(max(map(len, columns))) for col in columns if i < len(col)]
        taken = []
        for c in {c.chunk_id: c for c in options + [h.chunk]}.values():
            body = tokens(c.text.split("\n", 1)[-1])
            if len(taken) == (2 if rank == 0 else 1) or (taken and c.chunk_id == h.chunk.chunk_id):
                break
            if any(jaccard(body, t) >= near_duplicate for t in seen):
                continue                # sub-techniques often repeat the same advice
            seen.append(body)
            taken.append(h if c.chunk_id == h.chunk.chunk_id else replace(h, chunk=c, dense_score=None, bm25_rank=None, dense_rank=None))
        out += taken
    playbook = next((h for h in hits[:k] if h.source_type == "playbook"), None)
    if playbook and not any(h.source_type == "playbook" for h in out[:k]):
        out = out[:k - 1] + [playbook]
    return out[:k]


def _rank_score(h: Hit) -> float:
    return h.rerank_score if h.rerank_score is not None else h.score


def prefer_sources(hits: list[Hit], intent: str, boost: dict[str, float]) -> list[Hit]:
    """Stable re-sort: multiply the ranking score of the preferred source type by
    (1 + boost[intent]). ATT&CK is preferred for technique/symptom/alert, playbooks for
    procedure. A strongly ranked chunk of the other type can still win."""
    b = float(boost.get(intent, 0.0))
    if not b:
        return hits
    want_attack = intent != "procedure"

    def key(h: Hit) -> float:
        preferred = (h.chunk.source_id == ATTACK_SOURCE) == want_attack
        return -_rank_score(h) * (1 + b if preferred else 1.0)
    return sorted(hits, key=key)


@dataclass
class Selection:
    hits: list[Hit]
    playbook: Hit | None = None           # the playbook added for an alert, if any
    playbook_missing: bool = False        # an alert / procedure request with no relevant playbook
    notes: list[str] = field(default_factory=list)


def playbook_is_relevant(pb: Hit, attack_hits: list[Hit], title_techniques: dict[str, set[str]],
                         min_cosine: float) -> tuple[bool, str]:
    """Relevant = the playbook is ABOUT one of the evidence's technique families (technique
    IDs in the playbook's own title, e.g. "T1566 Phishing"), or it is semantically close to
    the request (dense cosine >= min_cosine). Techniques merely mentioned in a long playbook
    are not enough (they linked almost everything in testing)."""
    fams = {family(t) for h in attack_hits for t in h.chunk.technique_ids}
    linked = {family(t) for t in title_techniques.get(pb.chunk.doc_id, set())} & fams
    if linked:
        return True, "about " + ", ".join(sorted(linked))
    if pb.dense_score is not None and pb.dense_score >= min_cosine:
        return True, f"cosine {pb.dense_score:.2f}"
    return False, ""


def select_for_alert(attack_ranked: list[Hit], playbook_candidates: list[Hit], k: int,
                     title_techniques: dict[str, set[str]], min_cosine: float) -> Selection:
    """k-1 ATT&CK chunks + the best relevant playbook chunk (one linked by its title first,
    else the best one above the cosine floor), or k ATT&CK chunks and an explicit
    `playbook_missing` when no playbook qualifies (no unrelated filler)."""
    attack = [h for h in attack_ranked if h.chunk.source_id == ATTACK_SOURCE]
    head = attack[:max(k - 1, 1)]
    checks = [(pb, *playbook_is_relevant(pb, head, title_techniques, min_cosine)) for pb in playbook_candidates]
    chosen = next((c for c in checks if c[1] and c[2].startswith("about")), None) \
        or next((c for c in checks if c[1]), None)
    if chosen:
        pb, _, why = chosen
        return Selection(head + [pb], playbook=pb, notes=[f"playbook {pb.chunk.doc_id} ({why})"])
    return Selection(attack[:k], playbook_missing=True,
                     notes=["no relevant incident-response playbook found in the knowledge base"])
