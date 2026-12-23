"""Basic conversational memory for the chat (one browser session, kept in st.session_state).

How it works (deterministic, no extra LLM call):

1. After each ANSWERED question we keep a small Turn: the question, the answer with its old
   [S#] citations removed, and the ATT&CK technique IDs of the question and its sources (the
   topic). Blocked (injection) and refused questions are never stored. Only the last 3 turns
   are kept.
2. A new question is a FOLLOW-UP when it is short and leans on earlier context ("What should
   I check first?", "And how do I detect it?") and names no subject of its own (no technique ID).
   Anything else starts a new topic and the memory is not used for it.
3. For a follow-up:
   - retrieval searches with the question PLUS the previous question and its technique IDs,
     so fresh sources are retrieved for the same topic (e.g. T1566.001 is pinned again);
   - the prompt gets a short <conversation> block with the last turns, marked as context for
     understanding references, NOT evidence. Old answers have their [S#] removed, so the model
     can only cite the sources retrieved for this question.
Everything sent to Groq still goes through the client's outbound redaction, and the
injection guard and refusal gate run on every question as before.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_TURNS = 3
MAX_ANSWER_CHARS = 600          # per remembered answer, keeps the prompt small (token budget)
MAX_FOLLOW_UP_WORDS = 14

_CITATION = re.compile(r"\s*\[\s*S\d+(?:\s*[,;]\s*S\d+)*\s*\]", re.IGNORECASE)
_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z0-9']+")
# Words that point back to something said earlier.
_REFERENCES = {
    "it", "its", "this", "that", "these", "those", "they", "them", "their", "there", "same",
    "above", "previous", "earlier", "first", "next", "then", "also", "more", "else", "further",
    "instead", "again", "example", "examples",
}
_FOLLOW_UP_START = re.compile(
    r"^\s*(and|also|but|so|then|what about|how about|why|what else|anything else|and if|ok|okay|"
    r"tell me more|more details|give me an example|can you elaborate|elaborate)\b", re.IGNORECASE)

# The same in French, with or without accents. Pronoun + infinitive ("comment la détecter ?")
# is a reference; article + noun ("comment les pirates…") is a new subject.
_FRENCH = re.compile(
    r"^\s*pourquoi\W*$|^\s*(et|mais|donc|alors|aussi|simplifie|plus (simple|de d[ée]tails?)|"
    r"(explique|dis)([- ]moi)? (plus|mieux|[çc]a|cela|encore)|donne([- ]moi)? (un|des|plus d.) ?(autres? )?(exemples?|d[ée]tails?))\b|"
    r"\b([çc]a|cela|ceci|celui-ci|celle-ci|ensuite|d.abord|en premier|plus simplement|"
    r"cette (attaque|technique|menace|m[ée]thode)|ce (type|genre) d.attaque)\b(?! va\b)|"
    r"\b(comment|pourquoi|peut-on|faut-il|puis-je) (se |s.)?(la |le |les |l.|en )\w+(er|ir|dre|tre|ire)\b", re.IGNORECASE)


@dataclass
class Turn:
    question: str
    answer: str                         # citations stripped, truncated
    techniques: list[str] = field(default_factory=list)


def strip_citations(text: str) -> str:
    return _CITATION.sub("", text).strip()


def is_follow_up(question: str, has_history: bool) -> bool:
    """Short question that refers back to earlier context and names no subject of its own."""
    if not has_history:
        return False
    if _TECH.search(question):
        return False                    # names its own technique: new topic
    words = [w.lower() for w in _WORD.findall(question)]
    if not words or len(words) > MAX_FOLLOW_UP_WORDS:
        return False
    return bool(_FOLLOW_UP_START.search(question) or _FRENCH.search(question)) or any(w in _REFERENCES for w in words)


@dataclass
class ConversationMemory:
    max_turns: int = MAX_TURNS
    turns: list[Turn] = field(default_factory=list)

    def clear(self) -> None:
        self.turns.clear()

    def remember(self, question: str, answer: str, retrieval) -> bool:
        """Store an answered turn. Returns False (nothing stored) for blocked or refused ones."""
        if retrieval is None or getattr(retrieval, "blocked", False) or getattr(retrieval, "refused", False):
            return False
        if not answer.strip():
            return False
        techniques = list(dict.fromkeys(
            [t.upper() for t in _TECH.findall(question)]
            + list(getattr(retrieval, "known_ids", []) or [])
            + [t for h in getattr(retrieval, "hits", [])[:2] for t in h.chunk.technique_ids][:3]))
        clean = strip_citations(answer)
        if len(clean) > MAX_ANSWER_CHARS:
            clean = clean[:MAX_ANSWER_CHARS].rsplit(" ", 1)[0] + " …"
        self.turns.append(Turn(question.strip(), clean, techniques))
        del self.turns[:-self.max_turns]
        return True

    def context_for(self, question: str) -> "FollowUp | None":
        """The context to use for `question`, or None when it starts a new topic."""
        if not is_follow_up(question, bool(self.turns)):
            return None
        last = self.turns[-1]
        topic = " ".join([last.question, *last.techniques])
        return FollowUp(retrieval_query=f"{question} (follow-up about: {topic})",
                        turns=list(self.turns), topic=last.question)


@dataclass
class FollowUp:
    retrieval_query: str                # what retrieval and the refusal gate search with
    turns: list[Turn]                   # what the prompt shows as conversation context
    topic: str                          # shown in the UI: "Follow-up on: ..."

    def as_prompt_block(self) -> str:
        """Earlier turns as plain text for the prompt (escaped by the prompt builder)."""
        lines = []
        for t in self.turns:
            lines.append(f"Analyst: {t.question}")
            lines.append(f"Assistant: {t.answer}")
        return "\n".join(lines)

