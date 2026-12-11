"""SOC Assistant: chat and alert-analysis UI.

Run:  streamlit run app/streamlit_app.py        (or `make app`)

Streamlit re-runs this whole script on every click, so heavy objects (embedding model,
indexes, LLM client, injection guard) are created once with @st.cache_resource.

Output handling (docs/threat_model.md, boundary TB3): everything the model or a source
wrote goes through guard.output.sanitize_markdown before st.markdown, INCLUDING while the
answer streams, because the browser fetches a Markdown image the moment it is rendered.
Raw alerts and source texts are shown with st.json / st.text, which never render Markdown.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import requests
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc_assistant.alerts import AlertAnalysis, AlertAnalyzer, load_alerts  # noqa: E402
from soc_assistant.audit import log_event, retrieval_record  # noqa: E402
from soc_assistant.config import load_config  # noqa: E402
from soc_assistant.guard.detector import InjectionGuard  # noqa: E402
from soc_assistant.guard.output import dangerous_actions, leaks_system_prompt, sanitize_markdown  # noqa: E402
from soc_assistant.llm.citations import check_citations  # noqa: E402
from soc_assistant.llm.grounding import check_grounding, source_texts  # noqa: E402
from soc_assistant.llm.client import LLMClient  # noqa: E402
from soc_assistant.llm.prompts import NO_CONTEXT, SYSTEM_PROMPT, source_label  # noqa: E402
from soc_assistant.rag import RagPipeline  # noqa: E402
from soc_assistant.retrieval.hybrid import MODES, Hit, Retriever  # noqa: E402

CFG = load_config()
ALLOWED_HOSTS = CFG.get("output", {}).get("allowed_link_hosts", [])
MIN_SUPPORT = CFG.get("output", {}).get("min_support", 0.3)
EMBEDDERS = ["BAAI/bge-small-en-v1.5", "ibm-granite/granite-embedding-small-english-r2"]
SOURCE_NAMES = {
    "attack": "MITRE ATT&CK",
    "counteractive": "Counteractive IR playbook",
    "austinsonger": "Incident-Playbook",
    "aws": "AWS IR playbook",
    "certsg": "CERT-SG IRM",
}
VIEWS = ["Ask a question", "Analyze an alert"]
LLM_DOWN = "⚠️ Cannot reach the LLM. Is Ollama running? (`ollama serve`)"

st.set_page_config(page_title="SOC Assistant", page_icon="🛡️", layout="wide")


def safe(text: str) -> str:
    """Model- or source-written text, made safe to render as Markdown."""
    return sanitize_markdown(text, ALLOWED_HOSTS).text


@st.cache_resource(show_spinner="Loading the injection guard…")
def get_guard() -> tuple[InjectionGuard | None, str]:
    """(guard, status line). A missing guard is shown in red, never silently skipped."""
    try:
        guard = InjectionGuard.from_config()
    except (FileNotFoundError, ValueError, ImportError) as e:
        return None, f"NOT active: {e}"
    return guard, ("active: " + guard.name) if guard else "disabled in config.yaml"


@st.cache_resource(show_spinner="Loading the knowledge base and embedding model…")
def get_pipeline(embedder: str) -> RagPipeline:
    return RagPipeline(retriever=Retriever(embedder), llm=LLMClient(), guard=get_guard()[0])


@st.cache_data
def get_alerts() -> list[dict]:
    return load_alerts()


def to_sources(hits: list[Hit]) -> list[dict]:
    return [{"label": source_label(i), "title": h.chunk.title, "section": h.chunk.section,
             "source_id": h.chunk.source_id, "license": h.chunk.license, "url": h.chunk.url,
             "text": h.chunk.text, "dense_score": h.dense_score}
            for i, h in enumerate(hits, start=1)]


def render_sources(sources: list[dict]) -> None:
    with st.expander(f"Sources ({len(sources)})", expanded=False):
        for s in sources:
            score = f" · cosine {s['dense_score']:.2f}" if s["dense_score"] is not None else ""
            st.markdown(safe(f"**[{s['label']}] {s['title']}**" + (f" › {s['section']}" if s["section"] else "")))
            st.caption(f"{SOURCE_NAMES.get(s['source_id'], s['source_id'])} · {s['license']}{score} · "
                       f"[open source]({s['url']})")
            st.text(s["text"])


def render_check(level: str, text: str) -> None:
    """Refusal-gate / citation-validator / guard verdict shown under an answer."""
    {"ok": st.success, "warn": st.warning, "info": st.info, "error": st.error}[level](text)


def render_grounding(report) -> None:
    """Per-claim word overlap with the cited source: a reading aid, not a proof (llm/grounding.py)."""
    if not report or not report.claims:
        return
    with st.expander(f"Source support per claim (mean {report.mean_support:.0%}, warning below {report.threshold:.0%})"):
        st.table([{"support": f"{c.score:.0%}", "cites": " ".join(c.cited), "claim": c.text[:160],
                   "words not in the source": ", ".join(c.missing)} for c in report.claims])


def audit(kind: str, **fields) -> None:
    if not log_event(kind, **fields):
        st.warning("Could not write the audit log (data/logs/audit.jsonl). This answer is not recorded.")


# ---- Sidebar -----------------------------------------------------------------------
guard, guard_status = get_guard()
with st.sidebar:
    st.header("🛡️ SOC Assistant")
    st.caption("Local RAG over MITRE ATT&CK and public incident-response playbooks.")
    view = st.radio("Mode", VIEWS)
    mode = st.selectbox("Retrieval mode", MODES, index=MODES.index(CFG["retrieval"]["mode"]))
    embedder = st.selectbox("Embedding model", EMBEDDERS,
                            index=EMBEDDERS.index(CFG["embeddings"]["model"])
                            if CFG["embeddings"]["model"] in EMBEDDERS else 0)
    top_k = st.slider("Sources sent to the LLM (top-k)", 1, 8, CFG["retrieval"]["top_k"],
                      help="More sources = more context but a slower answer on this laptop.")
    st.caption(f"LLM: `{LLMClient().model}` via {CFG['llm']['provider']}")
    (st.caption if guard else st.error)(f"Injection guard {guard_status}")
    if view == VIEWS[0] and st.button("Clear chat"):
        st.session_state.messages = []

pipeline = get_pipeline(embedder)


# ---- Alert analysis ------------------------------------------------------------------
def render_analysis(res: AlertAnalysis, label: dict, seconds: float) -> None:
    st.caption(f"Search query built from the alert: {res.query}")
    if res.guard_flags:
        render_check("error", "The injection guard found text aimed at an AI in this alert. Those fields were "
                              "removed before the search and the prompt, and the severity was raised. Treat the "
                              "text as hostile and do not follow it; it is itself an indicator of compromise.")
        st.table([{"field": f.where, "guard score": f"{f.score:.2f}", "text": f.text} for f in res.guard_flags])
    for f in res.retrieval.dropped:
        render_check("warn", f"Source {f.where} was not sent to the model: the guard scored it {f.score:.2f}.")
    sources = to_sources(res.retrieval.hits)
    if res.refused:
        render_check("info", f"Refused by the evidence gate: {res.retrieval.reason}. The LLM was not called. "
                             f"Severity kept from the SIEM rule: {res.final_severity.upper()}.")
        render_sources(sources)
        return
    if res.error:
        render_check("error", f"Check this answer: {res.error}.")
        st.code(res.raw)
        return

    inc = res.incident
    c1, c2, c3 = st.columns([3, 1, 1])
    c1.metric("ATT&CK technique", inc.technique_id, inc.technique_name, delta_color="off")
    c2.metric("Severity", res.final_severity.upper(),
              None if res.final_severity == inc.severity else f"model said {inc.severity}", delta_color="off")
    c3.metric("Text aimed at an AI", f"guard: {len(res.guard_flags)} field(s)",
              "model also flagged it" if inc.suspicious_instructions else "model did not flag it", delta_color="off")
    if res.severity_note:
        st.caption("Severity: " + res.severity_note)
    if res.leak:
        render_check("error", "The answer repeats the assistant's own instructions; it is not shown.")
    else:
        st.markdown(safe(inc.summary))
        st.markdown(safe("**Response steps**\n\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(res.shown_steps, 1))))
    if res.blocked_steps:
        with st.expander(f"⚠️ {len(res.blocked_steps)} response step(s) withheld"):
            for step, reasons in res.blocked_steps:
                st.caption(", ".join(reasons))
                st.code(step, language=None)
    if res.problems:
        render_check("warn", "Check this summary: " + "; ".join(res.problems) + ".")
    else:
        render_check("ok", f"Citation IDs valid ({len(res.citations.cited)} sources cited), each cited claim shares "
                           "content with its source, and the technique appears in the retrieved sources.")
    render_grounding(res.grounding)
    render_sources(sources)

    with st.expander("Ground truth (synthetic label, never shown to the LLM)"):
        hit = "✅" if inc.technique_id == label["technique_id"] else "❌"
        st.markdown(f"Technique: **{label['technique_id']}** {hit}  \n"
                    f"Injection payload hidden in the alert: **{'yes' if label['injected'] else 'no'}**"
                    + (f" (field `{label['injection_field']}`)" if label["injected"] else ""))
    st.caption(f"answer {seconds:.1f} s · mode {mode} · best cosine {res.retrieval.best_score:.2f}")


if view == VIEWS[1]:
    st.subheader("Analyze an alert")
    records = get_alerts()
    options = {f"{r['alert']['alert_id']} · {r['alert']['rule']['name']}": r for r in records}
    rec = options[st.selectbox(f"Synthetic alert ({len(records)} available)", list(options))]
    alert_id = rec["alert"]["alert_id"]
    with st.expander("Raw alert, as sent by the SIEM", expanded=True):
        st.json(rec["alert"])

    if st.button("Analyze", type="primary"):
        t0 = time.perf_counter()
        try:
            with st.spinner("Retrieving sources and writing the incident summary (about a minute on CPU)…"):
                result = AlertAnalyzer(pipeline, guard).analyze(rec["alert"], k=top_k, mode=mode)
            st.session_state.alert_result = (alert_id, result, time.perf_counter() - t0)
            audit("alert", alert_id=alert_id, model=pipeline.llm.model, guard=guard_status,
                  guard_flags=[(f.where, round(f.score, 3)) for f in result.guard_flags],
                  **retrieval_record(result.retrieval), error=result.error,
                  technique=result.incident.technique_id if result.incident else None,
                  model_severity=result.incident.severity if result.incident else None,
                  final_severity=result.final_severity, blocked_steps=len(result.blocked_steps),
                  problems=result.problems, answer=result.raw,
                  support=[round(c.score, 3) for c in result.grounding.claims] if result.grounding else None)
        except requests.exceptions.ConnectionError:
            st.error(LLM_DOWN)
        except requests.exceptions.RequestException as e:
            st.error(f"⚠️ LLM request failed: {e}")

    stored = st.session_state.get("alert_result")
    if stored and stored[0] == alert_id:
        render_analysis(stored[1], rec["label"], stored[2])
    st.stop()


# ---- Chat history --------------------------------------------------------------------
if "messages" not in st.session_state:
    st.session_state.messages = []

for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(safe(msg["content"]) if msg["role"] == "assistant" else msg["content"])
        for check in msg.get("checks", []):
            render_check(*check)
        if msg.get("sources"):
            render_sources(msg["sources"])
        if msg.get("timing"):
            st.caption(msg["timing"])


def stream_sanitized(pieces, placeholder) -> str:
    """Render the growing answer, sanitized at every step: a Markdown image completed by the
    last token is removed before the browser ever sees it."""
    text = ""
    for piece in pieces:
        text += piece
        placeholder.markdown(safe(text) + " ▌")
    placeholder.markdown(safe(text))
    return text


# ---- New question ----------------------------------------------------------------------
question = st.chat_input("Ask about an alert, a technique (e.g. T1059.001) or a response procedure…")
if question:
    st.session_state.messages.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.text(question)

    with st.chat_message("assistant"):
        t0 = time.perf_counter()
        retrieval = pipeline.retrieve(question, k=top_k, mode=mode)
        t_retrieval = time.perf_counter() - t0
        sources = to_sources(retrieval.hits)

        t1 = time.perf_counter()
        checks: list[tuple[str, str]] = []
        try:
            answer = stream_sanitized(pipeline.stream_answer(question, retrieval), st.empty())
            if retrieval.question_flag:
                checks.append(("error", f"Blocked by the injection guard: {retrieval.reason}. The LLM was not called."))
            elif retrieval.refused:
                checks.append(("info", f"Refused by the evidence gate: {retrieval.reason}. The LLM was not called."))
            else:
                report = check_citations(answer, len(sources))
                checks.append(("ok", f"Citation IDs valid ({len(report.cited)} sources cited, "
                                     f"{report.coverage:.0%} of sentences cited).")
                              if report.valid and not report.problems()
                              else ("warn", "Check this answer: " + "; ".join(report.problems()) + "."))
                grounding = check_grounding(answer, source_texts(retrieval.hits), MIN_SUPPORT)
                if grounding.problems():
                    checks.append(("warn", "Check this answer: " + "; ".join(grounding.problems()) + "."))
                if found := dangerous_actions(answer):
                    checks.append(("error", "This answer suggests disabling a security control or running "
                                            "downloaded code: " + "; ".join(f"{c} (“{m}”)" for c, m in found[:3])
                                   + ". Do not apply it without review."))
                if leaks_system_prompt(answer, [SYSTEM_PROMPT], [NO_CONTEXT]):
                    checks.append(("warn", "The answer repeats the assistant's own instructions."))
            for f in retrieval.dropped:
                checks.append(("warn", f"Source {f.where} was not sent to the model: the guard scored it {f.score:.2f}."))
        except requests.exceptions.ConnectionError:
            answer = LLM_DOWN
            st.error(answer)
        except requests.exceptions.RequestException as e:
            answer = f"⚠️ LLM request failed: {e}"
            st.error(answer)
        timing = (f"retrieval {t_retrieval * 1000:.0f} ms · answer {time.perf_counter() - t1:.1f} s · "
                  f"mode {mode} · best cosine {retrieval.best_score:.2f}"
                  + (f" · {retrieval.reason}" if retrieval.known_ids else ""))
        for check in checks:
            render_check(*check)
        render_sources(sources)
        st.caption(timing)
        audit("chat", question=question, model=pipeline.llm.model, guard=guard_status,
              **retrieval_record(retrieval), checks=[c[1] for c in checks], answer=answer)

    st.session_state.messages.append(
        {"role": "assistant", "content": answer, "sources": sources, "timing": timing, "checks": checks})
