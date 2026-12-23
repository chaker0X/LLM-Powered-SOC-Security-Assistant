"""Small, testable helpers for the Streamlit app (no Streamlit import here)."""

from __future__ import annotations

import re

_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")


def safe_markdown(text: str) -> str:
    """Markdown from the LLM or an alert, made safe to display: no images (they would load a
    remote URL, an exfiltration channel) and no HTML tags (Streamlit escapes them anyway)."""
    text = _IMAGE.sub("[image removed]", text or "")
    return _HTML_TAG.sub("", text)


def alert_label(record: dict) -> str:
    a = record["alert"]
    return f"{a['alert_id']} · {a['rule']['name']}"
