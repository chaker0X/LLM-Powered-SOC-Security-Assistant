"""Local audit log: one JSON line per answer, in data/logs/audit.jsonl (git-ignored).

Why (docs/threat_model.md, objective O5): when an analyst acts on an answer, it must be
possible to reconstruct afterwards what the assistant saw and said: which sources, which
scores, what the guard and the output checks decided, and which model produced it
(NIST SP 800-53 AU-2 / AU-3). The same file is the raw data for re-calibrating the
refusal threshold on real questions.

What is NOT logged: the full alert (its id is enough to find it in the SIEM) and secrets.
The file stays on this machine, like everything else.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_assistant.config import PROJECT_ROOT, load_config


def audit_path() -> Path | None:
    cfg = load_config().get("audit", {})
    return PROJECT_ROOT / cfg.get("path", "data/logs/audit.jsonl") if cfg.get("enabled") else None


def retrieval_record(r) -> dict[str, Any]:
    return {"sources": [h.chunk.chunk_id for h in r.hits], "best_cosine": round(r.best_score, 4),
            "threshold": r.threshold, "refused": r.refused, "reason": r.reason,
            "question_flag": r.question_flag.score if r.question_flag else None,
            "dropped_sources": [f.where for f in r.dropped]}


def log_event(kind: str, path: Path | None = None, **fields: Any) -> bool:
    """Append one event. Returns False when it could not be written, so the UI can say so
    (an audit failure must be visible, NIST SP 800-53 AU-5) without breaking the answer."""
    path = path or audit_path()
    if path is None:
        return True
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "kind": kind, **fields}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        return True
    except OSError:
        return False
