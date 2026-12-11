"""Does each cited claim actually share content with the source it cites?

citations.py only checks that [S2] EXISTS. A small model can write a step the sources never
mention and still put [S2] after it; the UI would then say "Citation IDs valid" and the
analyst may trust an invented step. This module measures, for every sentence or step that
cites sources, how much of its content can be found in those sources:

    support = |claim terms found in the cited sources| / |claim terms that could be judged|

Terms are content words (stopwords removed), cut to their first 5 letters so that
"isolate / isolation / isolating" match, plus ATT&CK IDs kept whole. Words that come from the
ALERT (host names, users, process names) and do not appear in the source are left out of the
count: "Isolate WS-FIN-023" is judged on "isolate", because the host name was never going
to be in a playbook. Claims with fewer than MIN_TERMS judgeable terms are not scored.

What this is and is not:
  - a cheap, deterministic, explainable signal (it lists the missing words), with no model;
  - NOT entailment: "do NOT isolate the host [S2]" shares the same words as "isolate the host".
    A paraphrase with different vocabulary can score low while being correct.
So a low score is a WARNING ("check this step against its source"), never a block, and the
threshold (config.yaml output.min_support) must be set from hand-labelled claims:
eval/alert_eval.py lists the lowest-scoring claims for that. Stronger options for the report:
an NLI model (premise = cited chunk, hypothesis = claim) or an LLM judge on a sample.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from soc_assistant.llm.citations import _GROUP, cited_ids, split_sentences
from soc_assistant.llm.prompts import NO_CONTEXT

MIN_TERMS = 2
PREFIX = 5
_TOKEN = re.compile(r"t\d{4}(?:\.\d{3})?|[a-z][a-z0-9]+", re.IGNORECASE)
STOPWORDS = frozenset("""
a about above after again against all also an and any are as at be because been before being
below between both but by can could did do does doing done during each either else ensure etc
few for from further had has have having here how however if in into is it its itself just
may might more most must no nor not now of off on once only or other our out over own per
same shall should since so some such than that the their them then there these they this
those through thus to too under until up upon us use used using via was we were what when
where whether which while who whom why will with within without would yet you your
""".split())


def terms(text: str) -> set[str]:
    out = set()
    for tok in _TOKEN.findall(_GROUP.sub(" ", text).lower()):
        if tok[0] == "t" and tok[1:2].isdigit():
            out.add(tok)                                   # technique ID, kept whole
        elif tok not in STOPWORDS and len(tok) >= 3:
            out.add(tok[:PREFIX])
    return out


@dataclass
class ClaimSupport:
    text: str
    cited: list[str]
    score: float
    judged_terms: int
    missing: list[str] = field(default_factory=list)   # claim terms not found in the cited sources


@dataclass
class GroundingReport:
    claims: list[ClaimSupport] = field(default_factory=list)   # judged claims only
    threshold: float = 0.3
    skipped: int = 0                                            # cited claims too short to judge

    @property
    def unsupported(self) -> list[ClaimSupport]:
        return [c for c in self.claims if c.score < self.threshold]

    @property
    def mean_support(self) -> float | None:
        return sum(c.score for c in self.claims) / len(self.claims) if self.claims else None

    def problems(self) -> list[str]:
        if not self.unsupported:
            return []
        worst = min(self.unsupported, key=lambda c: c.score)
        return [f"{len(self.unsupported)} of {len(self.claims)} cited claim(s) share few words with their source "
                f"(lowest {worst.score:.0%}: \"{worst.text[:80]}\"): check them against the source"]


def check_grounding(answer: str, sources: list[str], threshold: float = 0.3,
                    exclude_text: str = "") -> GroundingReport:
    """`sources[i]` is the text the model saw as S{i+1} (title, section and chunk text).
    `exclude_text` is the alert: its words count only when the source contains them too."""
    report = GroundingReport(threshold=threshold)
    if NO_CONTEXT in answer and not cited_ids(answer):
        return report
    source_terms = [terms(s) for s in sources]
    alert_terms = terms(exclude_text) if exclude_text else set()
    for sentence in split_sentences(answer):
        ids = [i for i in cited_ids(sentence) if 1 <= int(i[1:]) <= len(sources)]
        if not ids:
            continue                                  # uncited or invalid ids: citations.py reports those
        available = set().union(*(source_terms[int(i[1:]) - 1] for i in ids))
        claim = {t for t in terms(sentence) if t in available or t not in alert_terms}
        if len(claim) < MIN_TERMS:
            report.skipped += 1
            continue
        found = claim & available
        report.claims.append(ClaimSupport(sentence, ids, len(found) / len(claim), len(claim),
                                          sorted(claim - found)[:8]))
    return report


def source_texts(hits) -> list[str]:
    """What the model saw for each source, in S1..Sk order."""
    return [f"{h.chunk.title} {h.chunk.section} {h.chunk.text}" for h in hits]
