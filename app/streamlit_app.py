"""Single Streamlit conversation with explicit, local evidence review."""

from __future__ import annotations

import html
import json
import re
import secrets
import sys
import time
from pathlib import Path

import requests
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.alerts import CASE_ANALYSIS_PROMPT, AlertAnalyzer, load_alerts  # noqa: E402
from soc_assistant.case import (Case, InputError, build_case_messages, check_references, first_safe_step,
                                needs_authorization, new_case_id, normalize_references, observation_values)
from soc_assistant.config import PROVIDER_LABELS, ConfigError, load_config, provider_status
from soc_assistant.conversation import language, plain_question, reply, requests_case_summary, route, split_submission
from soc_assistant.review import Mask, editable_text, prepare_review
from soc_assistant.guard.injection_clf import load_guard  # noqa: E402
from soc_assistant.llm.client import LEDGER, CallInfo, LLMClient, LLMError  # noqa: E402
from soc_assistant.llm.outbound import OutboundBlocked  # noqa: E402
from soc_assistant.llm.prompts import source_label, escape_fences  # noqa: E402
from soc_assistant.memory import ConversationMemory  # noqa: E402
from soc_assistant.rag import RagPipeline  # noqa: E402
from soc_assistant.refusals import MODEL_RULES, is_harmful, model_refusal, refusal  # noqa: E402
from soc_assistant.report import case_report_dict, case_report_markdown, report_json, chat_report  # noqa: E402
from soc_assistant.retrieval.hybrid import Hit, Retriever  # noqa: E402
from soc_assistant.retrieval.query import names_topic  # noqa: E402
from soc_assistant import wazuh, wireshark  # noqa: E402
from soc_assistant.llm.prompts import NO_CONTEXT  # noqa: E402
from soc_assistant.siem import PRODUCT_NAMES, detect_product, plan_query  # noqa: E402
from soc_assistant.ui_helpers import alert_label, safe_markdown  # noqa: E402

CFG = load_config()
SOURCE_NAMES = {"attack": "MITRE ATT&CK", "counteractive": "Counteractive IR playbook",
                "austinsonger": "Incident-Playbook", "aws": "AWS IR playbook", "certsg": "CERT-SG IRM"}
EXAMPLE_ALERT = json.dumps({"rule": "Repeated sign-in failures", "account": "sara@example.org",
                            "time": "2026-12-10T09:15:00Z", "failed_attempts": 12, "window_minutes": 5}, indent=2)
STARTERS = ["C’est quoi SSH ?", "Explique T1566.001", "Comment analyser un courriel suspect ?"]
NOTICE = "Données synthétiques ou anonymisées uniquement · Génération via Groq"
LLM_ERRORS = (LLMError, ConfigError, OutboundBlocked, requests.exceptions.RequestException)
esc = html.escape

st.set_page_config(page_title="SOC Assistant", layout="wide", initial_sidebar_state="collapsed")
st.markdown(f"<style>{(ROOT / 'app' / 'style.css').read_text(encoding="utf-8")}</style>", unsafe_allow_html=True)
st.logo(str(ROOT / "app" / "static" / "logo.svg"), size="large")


# ---- Cached resources and session state --------------------------------------------------------
@st.cache_resource(show_spinner="Loading the knowledge base…")
def get_retriever():
    return Retriever()


@st.cache_resource(show_spinner="Loading the injection guard…")
def get_guard():
    return load_guard()


@st.cache_data
def get_alerts() -> list[dict]:
    return load_alerts()


ss = st.session_state
for key, value in {"chat_messages": [], "memory": ConversationMemory(), "case": None, "pending": None,
                   "draft": None, "editing": None, "lang": "fr", "salt": secrets.token_bytes(16),
                   }.items():
    ss.setdefault(key, value)

guard = get_guard()
if guard is None:
    get_guard.clear()      # do not remember the failure: reloading the page is enough once the model exists
    st.error("Protection locale indisponible : le classifieur MiniLM n’est pas encore construit. Lancez « soc.cmd build » "
             "(Windows) ou suivez l’étape 3 du README, puis rechargez cette page.")
    st.stop()
if "pipeline" not in ss:
    ss.pipeline = RagPipeline(retriever=get_retriever(), llm=LLMClient(), guard=guard)
pipeline = ss.pipeline
llm = pipeline.llm
# Wait through a complete rate window instead of treating a busy minute as an outage.
# The configured request/token limits and the provider's reset headers still apply.
llm.pace_max_wait_s = 62
llm.allow_fallback = True       # another model answers when the main one is limited (config.yaml)


def tr(fr, en):
    return fr if ss.lang == "fr" else en


# ---- Shared rendering --------------------------------------------------------------------------
def html_block(markup: str) -> None:
    """Only the app's own static markup; every dynamic value inside goes through esc()."""
    st.markdown(markup, unsafe_allow_html=True)


def bubble(text: str, note: bool = False) -> None:
    html_block(f'<div class="u-row"><div class="bubble{" note" if note else ""}">{esc(text)}</div></div>')


def to_sources(hits: list[Hit]) -> list[dict]:
    return [{"label": source_label(i), "title": h.chunk.title, "section": h.chunk.section,
             "type": "MITRE ATT&CK" if h.source_type == "attack" else "Response playbook",
             "source": SOURCE_NAMES.get(h.chunk.source_id, h.chunk.source_id), "url": h.chunk.url,
             "text": h.chunk.text.split("\n", 1)[-1]} for i, h in enumerate(hits, start=1)]


def render_sources(sources: list[dict]) -> None:
    for s in sources:
        st.markdown(f"**[{s['label']}] {safe_markdown(s['title'])}**" + (f" › {safe_markdown(s['section'])}"
                                                                         if s["section"] else ""))
        st.caption(s["type"] if s["type"] == s["source"] else f"{s['type']} · {s['source']}")
        st.text(s["text"][:600] + ("…" if len(s["text"]) > 600 else ""))
        if s["url"]:
            st.markdown(f"[Voir la source]({s['url']})")


def usage_lines(info: CallInfo | None) -> list[str]:
    if info is None or info.status != "ok":
        return []
    out = [f"Model: {info.model} ({PROVIDER_LABELS.get(info.provider, info.provider)})"]
    if info.usage_reported:
        out.append(f"Tokens: {info.prompt_tokens} in · {info.completion_tokens} out · {info.total_tokens} total")
    if info.latency_s is not None:
        out.append(f"Generation: {info.latency_s:.1f} s")
    if info.paced_s:
        out.append(f"Waited {info.paced_s:.1f} s for the rate limit")
    if info.redactions:
        out.append("Redacted before sending: " + ", ".join(f"{k.lower()} ×{v}" for k, v in info.redactions.items()))
    return out


def switch_note(info: CallInfo | None) -> str:
    """Said openly under the answer: another model may answer less well."""
    if info is None or not info.switched_from:
        return ""
    limited = info.switch_reason in ("rate_limit", "rate_limit_wait", "daily")
    old, new = info.switched_from.split("/")[-1], info.model.split("/")[-1]
    return tr(f"{'Limite atteinte sur' if limited else 'Indisponible :'} {old}. Réponse de {new}.",
              f"{'Limit reached on' if limited else 'Unavailable:'} {old}. Answered by {new}.")


def render_wazuh(plan) -> None:
    """A reviewed query with what it needs, its false positives and what an empty answer hides."""
    t, i = plan.template, 0 if ss.lang == "fr" else 1
    html_block(f'<p class="code-label">Wazuh 4.x · {esc(t.title[i])} · {esc(t.technique)} · '
               + tr("lecture seule · non testée sur un serveur", "read-only · not tested on a live server") + "</p>")
    st.code(plan.code, language="json", wrap_lines=True)
    st.markdown("\n".join(f"- **{label}** {text}" for label, text in [
        (tr("Trouve :", "Finds:"), t.finds[i]), (tr("Exige :", "Needs:"), t.needs[i]),
        (tr("Faux positifs :", "False positives:"), t.false_positives[i]),
        (tr("Aucun résultat ?", "No results?"), t.empty[i])]))
    with st.expander(tr("Filtre Discover et règle Wazuh", "Discover filter and Wazuh rule") if t.rule else
                     tr("Filtre Discover", "Discover filter")):
        st.caption(tr("Filtre DQL plus large, sans comptage. Réglez la période dans Discover.",
                      "Broader DQL filter, without counting. Set the time range in Discover."))
        st.code(t.dql, language=None, wrap_lines=True)
        if t.rule:
            st.caption(tr("Règle à tester puis à ajouter dans /var/ossec/etc/rules/local_rules.xml sur le manager. "
                          "Vérifiez que l’identifiant est libre. Elle ne s’applique qu’aux événements futurs.",
                          "Test this rule, then add it to /var/ossec/etc/rules/local_rules.xml on the manager. Check "
                          "that the ID is free. It only applies to future events."))
            st.code(t.rule, language="xml", wrap_lines=True)
        st.markdown(f"[{tr('Règles Wazuh 4.14', 'Wazuh 4.14 rules')}]({wazuh.RULES_URL})")


def render_wireshark(s) -> None:
    """Display filters, then the step that confirms the attack and the normal traffic that looks alike."""
    i = 0 if ss.lang == "fr" else 1
    html_block(f'<p class="code-label">Wireshark · {esc(s.title[i])} · {esc(s.technique)}</p>')
    for expression, label in s.filters:
        st.markdown(label[i])
        st.code(expression, language=None, wrap_lines=True)
    st.markdown(f"- **{tr('Pour confirmer :', 'To confirm:')}** {s.confirm[i]}\n"
                f"- **{tr('Trafic normal ressemblant :', 'Similar normal traffic:')}** {s.normal[i]}")
    st.markdown(f"[{tr('Champs de filtre Wireshark', 'Wireshark filter fields')}]({wireshark.REFERENCE})")


def render_message(m: dict) -> None:
    """One thread entry: a right-aligned user bubble, or an assistant reply on the page."""
    if m["role"] == "user":
        bubble(m["content"], note=m.get("note", False))
        return
    if m.get("content"):
        st.markdown(safe_markdown(m["content"]))
    if m.get("switched"):
        st.caption(m["switched"])
    if m.get("kind") == "wireshark":
        render_wireshark(m["plan"])
    if m.get("kind") == "wazuh":
        render_wazuh(m["plan"])
    if m.get("kind") == "query":
        plan = m["plan"]
        html_block(f'<p class="code-label">{esc(PRODUCT_NAMES["sentinel"])} · KQL · read-only · untested template</p>')
        st.code(plan.kql, language="sql", wrap_lines=True)
        with st.expander("Assumptions"):
            st.markdown(f"- **Time window:** {plan.start} to {plan.end} (UTC), from the alert time\n"
                        f"- **Checks:** {plan.checks}\n- **Returns:** {', '.join(plan.columns)}\n"
                        f"- **Before you run it:** {plan.preconditions}\n"
                        "- Nothing is run from this app. Reviewed against the published schema, not run against a "
                        f"live workspace. [Microsoft Learn / SigninLogs]({plan.reference})")
    for w in m.get("warnings", []):
        html_block(f'<p class="warn">{esc(w)}</p>')
    if m.get("sources") or m.get("details") or m.get("steps"):
        n = len(m.get("sources") or [])
        with st.expander(f"{n} source{'s' if n != 1 else ''}" if n else "Details"):
            if m.get("steps"):
                st.markdown("**Vérifications proposées**")
                st.markdown("\n".join(f"{i}. {safe_markdown(s)}" for i, s in enumerate(m["steps"], 1)))
            render_sources(m.get("sources") or [])
            for line in m.get("details", []):
                st.caption(line)


def settings_popover() -> None:
    status = provider_status(llm.cfg, "groq")
    with st.popover("Paramètres"):
        st.caption(f"Groq · {llm.model}")
        st.caption("Protection locale active" if status["ready"] else "Groq non configuré · protection locale active")
        st.slider("Sources par réponse", 2, 6, value=CFG["retrieval"]["top_k"], key="set_top_k")
        for provider, model in llm.routes():
            t = LEDGER.totals(llm.ledger_key(provider, model))
            st.caption(f"{model.split('/')[-1]} · {t['requests']} requêtes · {t['tokens']} tokens depuis le lancement")


def header_actions(label: str, on_click) -> None:
    """Conversation and Settings, placed in the burgundy top bar by CSS."""
    with st.container(key="hdr_actions", horizontal=True, horizontal_alignment="right",
                      vertical_alignment="center", gap="small"):
        st.button(f"＋ {label}", type="tertiary", on_click=on_click, key="hdr_new")
        settings_popover()


FOLLOW_JS = """<script>
// Static helper (no data from the page): follow new replies only when the reader is near the
// bottom of the thread, so scrolling back through history is never interrupted.
const doc = window.parent.document;
const box = doc.querySelector('[data-testid="stMain"]') || doc.querySelector('[data-testid="stAppScrollToBottomContainer"]');
if (box) {
  const w = window.parent;
  if (!w.__socFollowInstalled) {
    w.__socFollowInstalled = true; w.__socNear = true;
    box.addEventListener('scroll', () => { w.__socNear = box.scrollHeight - box.scrollTop - box.clientHeight < 160; });
  }
  const key = '__socCount_%(page)s', count = %(count)d;
  if ((w[key] || 0) < count && w.__socNear !== false) {
    [80, 400].forEach(t => setTimeout(() => box.scrollTo({top: box.scrollHeight}), t));
  }
  w[key] = count;
}
</script>"""


def follow_thread(page: str, count: int) -> None:
    st.iframe(FOLLOW_JS % {"page": page, "count": count}, height=1)


def notice() -> None:
    html_block(f'<p class="notice">{esc(NOTICE)}</p>')


def ref_note(answer: str, n_sources: int, n_results: int, values) -> tuple[list[str], list[str]]:
    """(details, warnings): reference counts go inside the expander, real problems stay visible."""
    refs = check_references(answer, n_sources, n_results, values)
    if ss.lang != "fr":
        return [f"References: {refs.summary()}"], [f"Check: {p}." for p in refs.problems()]
    problems = [f"référence inconnue {r}" for r in refs.invalid]
    if refs.sentences and not (refs.sources_cited or refs.case_refs):
        problems.append("aucune référence à l’appui")
    if refs.misattributed:
        problems.append(f"{refs.misattributed} attribution(s) à contrôler. Comparez les faits avec [Alert] ou le [Result n] correspondant")
    return ([f"Références : {refs.sources_cited} source(s), {refs.case_refs} référence(s) au dossier, "
             f"{refs.referenced_sentences} phrase(s) sur {refs.sentences} avec référence"],
            [f"À vérifier : {p}." for p in problems])


def new_chat():
    for key in ("chat_box", "sample", "draft", "editing", "pending", "case", "error", "salt", "lang"):
        ss.pop(key, None)
    ss.chat_messages = []
    ss.memory.clear()
    ss.pipeline.llm.last_call = None


def queue_chat(text=None):
    text = text or ss.get("chat_box")
    if text and text.strip() and not ss.pending and not ss.draft:
        ss.pending = ("submit", text.strip())


def message(content, role="assistant", **extra):
    ss.chat_messages.append(dict(role=role, content=content, **extra))


def answer_question(question, procedure=False):
    follow = ss.memory.context_for(question)
    search = follow.retrieval_query if follow else question
    if re.search(r"(?i)\bssh\b", question) and len(question.split()) <= 6:
        search = "SSH Secure Shell T1021.004"
    if procedure:
        # A subject named in the request wins; otherwise use the open case or an earlier question.
        def subject(text):
            return names_topic(text) or re.search(r"(?i)ssh|login|sign.in|connexion|compte|account|web|alerte?", text)
        topic = "" if subject(question) else ss.case.title if ss.case else next(
            (t.question for t in reversed(ss.memory.turns) if subject(t.question)), "")
        search = f"{topic} {question} log review checklist" if re.search(r"(?i)ssh|login|sign.in", topic) else f"{topic} {question}"
    retrieval = pipeline.retrieve(search, k=ss.set_top_k, guard_text=question,
                                  intent="procedure" if procedure else None, check_guard=not plain_question(question))
    if procedure:
        if retrieval.refused or not any(h.source_type == "playbook" for h in retrieval.hits):
            message(tr("Je n’ai pas trouvé de procédure adaptée. Quel système est concerné ?",
                       "I couldn't find a matching playbook. Which system is involved?"))
            return
        question = tr("Résume la procédure publique pertinente pour ", "Summarize the relevant playbook for ") + search
    if retrieval.refused:
        if names_topic(question) or retrieval.unknown_ids:
            message(tr("Je n’ai rien trouvé à ce sujet dans mes sources. Quelle attaque, quelle technique ou quel système voulez-vous vérifier ?",
                       "I found nothing about this in my sources. Which attack, technique or system should I look up?"))
        else:
            # Nothing close was found, which does not prove that the question is off topic.
            message(tr("Je n’ai rien trouvé à ce sujet, et je réponds uniquement aux questions de cybersécurité. Si c’en est une, nommez l’attaque, la technique ou le système.",
                       "I found nothing about this, and I only answer cybersecurity questions. If it is one, name the attack, technique or system."))
        return
    # Without this, French typed without accents was once answered in Spanish.
    request = question + tr("\nAnswer in French.", "\nAnswer in English.") + MODEL_RULES
    if re.search(r"(?i)\b(simpler|simplify|plain words|simplement|simplifie|plus simple)\b", question):
        request += "\nUse one everyday sentence of at most 25 words. Explain the purpose only. Omit attack examples."
    elif follow and re.search(r"(?i)\b(mitre|att&ck|technique)\b", question):
        request += "\nIdentify only the single most likely candidate. Explain why the evidence is insufficient to confirm it."
    answer = "".join(pipeline.stream_answer(request, retrieval, follow.as_prompt_block() if follow else None))
    if refused := model_refusal(answer):
        message(refusal(refused, ss.lang))
        return
    if answer.strip().startswith(NO_CONTEXT):
        message(tr("Mes sources ne permettent pas de répondre à cette question. Pouvez-vous préciser l’attaque, la technique ou le système ?",
                   "My sources don't answer this question. Can you name the attack, technique or system?"))
        return
    ss.memory.remember(question, answer, retrieval)
    sourced_answer(answer, retrieval.hits)


def sourced_answer(answer, hits, case=None):
    details, warnings = ref_note(answer, len(hits), len(case.evidence) if case else 0,
                                 observation_values(case) if case else [])
    if any(needs_authorization(line) for line in answer.splitlines()):
        warnings.append(tr("Action sensible uniquement après confirmation de la compromission et autorisation.",
                           "Disruptive actions require confirmed compromise and analyst authorization."))
    message(answer, sources=to_sources(hits), details=details + usage_lines(llm.last_call), warnings=warnings,
            switched=switch_note(llm.last_call))


def start_case(review):
    alert = review.payload
    case = Case(new_case_id(), "pasted", "", alert, checked_alert=alert, removed_fields=review.removed)
    prompt = CASE_ANALYSIS_PROMPT + tr("\nAnswer in French.", "\nAnswer in English.")
    analyzer = AlertAnalyzer(pipeline, guard=guard, system_prompt=prompt)
    t0 = time.perf_counter()
    prepared = analyzer.prepare(alert, k=ss.set_top_k)
    if prepared.messages and review.question:
        prepared.messages[-1]["content"] += "\nAnalyst question to address in the summary: " + escape_fences(review.question)
    case.analysis = result = analyzer.generate(prepared)
    case.analysis_seconds = time.perf_counter() - t0
    if not result.refused and not result.incident:
        raise LLMError("Invalid response")
    ss.case = case
    ss.memory.clear()
    message(tr("Dossier ", "Case ") + case.case_id + " · " + (review.question or tr("Analyser l’alerte", "Analyze alert")), "user")
    if review.removed or (result.incident and result.incident.suspicious_instructions):
        message(tr("Des consignes suspectes ont été signalées dans l’alerte [Alert].",
                   "Suspicious instructions were flagged in this alert [Alert]."))
    if result.refused:
        message(tr("Aucune référence suffisamment proche. Quel système a produit cette alerte ?",
                   "No close reference found. Which system produced this alert?"))
        return
    inc = result.incident
    details, warnings = ref_note(inc.cited_text(), len(result.retrieval.hits), 0, observation_values(case))
    if any(needs_authorization(step) for step in inc.response_steps):
        warnings.append(tr("Toute action sensible exige une compromission confirmée et l’autorisation de l’analyste.",
                           "Disruptive actions require confirmed compromise and analyst authorization."))
    if not result.technique_grounded:
        warnings.append(tr("Technique à vérifier dans les sources.", "Check the technique against the sources."))
    if result.retrieval.playbook_missing:
        warnings.append(tr("Aucune procédure suffisamment proche. Vérifiez les étapes proposées.",
                           "No matching playbook. Verify the suggested steps."))
    steps = [s + (tr(" (après confirmation et autorisation de l’analyste uniquement)",
                     " (only with confirmed compromise and analyst authorization)") if needs_authorization(s) else "")
             for s in inc.response_steps]
    nxt = first_safe_step(steps) or tr("Vérifiez les journaux d’origine.", "Check the original logs.")
    hypothesis = tr("Hypothèse", "Hypothesis") + f" · {inc.technique_id} {inc.technique_name}"
    message(f"{inc.summary}\n\n*{hypothesis}*\n\n**{tr('À vérifier', 'Next check')}** · {nxt}",
            steps=steps, sources=to_sources(result.retrieval.hits),
            details=details + usage_lines(llm.last_call), warnings=warnings, switched=switch_note(llm.last_call))


def local_findings(case):
    """Display all distinct outcomes even if a generated follow-up omits one."""
    lines = []
    missing_accounts = []
    for text, label in case.assessment.statements:
        if ss.lang == "fr":
            if text.startswith("Wazuh source"):
                for en, fr in ((" failures", " échecs"), (" on ", " sur "), (" accounts", " comptes"),
                               (" successes", " réussites"), ("last success", "dernière réussite"),
                               ("time unknown", "heure inconnue")):
                    text = text.replace(en, fr)
            elif label == "Alert":
                d = case.alert.get("details", {})
                text = (f"{d['failed_attempts']} échecs en {d['window_minutes']} minutes"
                        if "failed_attempts" in d and "window_minutes" in d else case.title)
                if case.alert_time:
                    text += " · " + case.alert_time
            else:
                if "account match" in text:
                    missing_accounts.append(f"[{label}]")
                    continue
                time_match = re.search(r"\d\d:\d\d(?: UTC)?", text)
                when = " · " + time_match[0] if time_match else ""
                if "Session closed" in text:
                    text = "Session fermée" + when
                elif "Your SIEM results show" in text:
                    text = ("Connexion réussie" if "one success" in text else
                            re.search(r"\d+", text)[0] + " connexions réussies") + when
                elif "failed sign-in" in text:
                    n = re.search(r"\d+", text)[0]
                    text = n + (" échec" if n == "1" else " échecs") + when
                else:
                    text = next((fr for key, fr in [
                        ("Repeated rows", "Doublons écartés du décompte"),
                        ("no rows", "Aucune ligne renvoyée. Vérifiez la couverture des journaux"),
                        ("not available", "Journaux indisponibles"),
                        ("notes", "Note ajoutée, sans conclusion automatique"),
                        ("first 50", "Seules les 50 premières lignes ont été traitées")
                    ] if key in text), "Résultat indéterminé. Précisez le code de connexion")
        lines.append(f"- {text} [{label}]")
    if missing_accounts:
        lines.append("- Correspondance du compte à vérifier " + " ".join(missing_accounts))
    if case.assessment.status == "success_found":
        lines.append(tr("\nUne connexion réussie ne suffit pas à prouver une compromission. Le titulaire la reconnaît-il ?",
                        "\nA successful sign-in alone does not prove compromise. Does the account owner recognize it?"))
    else:
        lines.append(tr("\nLa compromission reste incertaine. Les journaux couvrent-ils le compte et toute la période ?",
                        "\nCompromise remains uncertain. Do logs cover the account and the full time range?"))
    return "\n".join(lines)


def handle_case(question, case):
    retrieval = pipeline.retrieve(f"{question} {case.title}", k=ss.set_top_k, guard_text=question,
                                  check_guard=not plain_question(question))
    if retrieval.blocked:
        message(refusal("blocked", ss.lang))
        return
    hits = [] if retrieval.refused else retrieval.hits
    messages, _ = build_case_messages(question, case, hits)
    messages[0]["content"] += tr("\nRéponds intégralement en français.", "\nReply in English.")
    # The case title makes every search look relevant, so the model itself must refuse other subjects.
    messages[0]["content"] += MODEL_RULES + (
        "\nQuestions about this case are always allowed."
        "\nWithout proof, compromise is 'not confirmed': never answer a plain yes or no.")
    if re.search(r"(?i)résum|synthèse|summary|summarize", question):
        messages[-1]["content"] += tr(
            "\nFormat demandé : maximum 100 mots, tous les horaires, sources des faits, conclusion et une seule vérification. Sans tableau.",
            "\nUse at most 100 words with all event times, fact references, conclusion and one next check. No table.")
    else:
        messages[-1]["content"] += (
            "\nAnswer the question first, in the analyst's language. Maximum 90 words. No table. "
            "Cite case facts inline. Never infer a verified account link or refer to synthetic column names.")
    answer = "".join(llm.chat(messages, stream=True))
    if refused := model_refusal(answer):
        message(refusal(refused, ss.lang))
        return
    case.remember(question, answer)
    sourced_answer(answer, hits, case)
    if case.assessment and re.search(r"(?i)comprom|synthèse|résum|bilan|summary|summarize", question):
        # Add only missing observations, not another full assessment.
        normalized = normalize_references(answer)
        extra = []
        for time_, label, event in case.assessment.timeline:
            if time_ in normalized and f"[{label}]" in normalized:
                continue
            if ss.lang == "fr":
                event = {"success": "connexion réussie", "failure": "échec", "session closed": "session fermée",
                         "unknown": "résultat inconnu", "alert raised": "alerte"}.get(event, event.replace("failures", "échecs"))
            extra.append(f"- {time_} · {event} [{label}]")
        if extra:
            ss.chat_messages[-1]["content"] += "\n\n" + "\n".join(extra)


def wazuh_reply(text, case):
    plan = wazuh.plan(text, case.alert_time if case else None, context=case.title if case else "")
    if plan.template is None:
        i = 0 if ss.lang == "fr" else 1
        message(tr("Quelle activité cherchez-vous ? J’ai une requête Wazuh relue pour :\n",
                   "Which activity are you looking for? I have a reviewed Wazuh query for:\n")
                + "\n".join(f"- {t.title[i]} ({t.technique})" for t in plan.choices))
        return
    period = tr(f"du {plan.start} au {plan.end} (UTC)", f"from {plan.start} to {plan.end} (UTC)")
    if plan.assumed_period:
        period += tr(", période choisie par défaut", ", a default period")
    message(tr(f"Requête pour Wazuh, {period}. Collez-la dans Dev Tools, puis rapportez ici la réponse JSON. "
               "Je n’exécute rien moi-même.",
               f"Wazuh query, {period}. Paste it into Dev Tools, then bring the JSON answer back here. "
               "I don't run anything."),
            kind="wazuh", plan=plan)


def wireshark_reply(text):
    scenario = wireshark.choose(text)
    if scenario:
        message(tr("Collez un filtre à la fois dans la barre de filtre de Wireshark. Un filtre montre des paquets à examiner ; "
                   "il ne prouve pas l’attaque.",
                   "Paste one filter at a time into Wireshark's filter bar. A filter shows packets to examine; "
                   "it does not prove the attack."), kind="wireshark", plan=scenario)
        return
    i = 0 if ss.lang == "fr" else 1
    message(tr("Quelle attaque cherchez-vous ? J’ai des filtres Wireshark pour :\n",
               "Which attack are you looking for? I have Wireshark filters for:\n")
            + "\n".join(f"- {s.title[i]} ({s.technique})" for s in wireshark.SCENARIOS))


def query_reply(text):
    c = ss.case
    # A network attack with no product named goes to Wireshark when no SIEM query covers it.
    if wireshark.NAMED.search(text) or (not detect_product(text) and not wazuh.choose(text) and wireshark.choose(text)):
        wireshark_reply(text)
        return
    product = detect_product(text) or (c.last_product if c else None) or CFG["siem"]["default"]
    if product == "wazuh":
        if c:
            c.last_product = product
        wazuh_reply(text, c)
        return
    if c and re.search(r"(?i)\bssh\b", c.title) and "signinlogs" not in text.lower():
        message(tr("Quelle table contient les événements SSH et quels champs indiquent l’heure, le compte et le résultat ? "
                   "Le modèle SigninLogs concerne les connexions Entra, pas nécessairement les journaux Linux.",
                   "Which table contains the SSH events, and which fields hold time, account and outcome? "
                   "The SigninLogs template covers Entra sign-ins and may not contain Linux SSH events."))
        return
    plan = plan_query(text, c.alert_time if c else None, None, context=c.title if c else "",
                      last_product=c.last_product if c else None)
    if c:
        c.last_product = plan.product or c.last_product
    if plan.kql:
        intro = tr("Modèle Sentinel en lecture seule. Remplacez le compte localement. Aucune exécution automatique.",
                   plan.intro())
    else:
        intro = tr("Précisez la table Sentinel, la date et l’heure UTC de l’alerte et la fenêtre à consulter. "
                   "Seul le modèle SigninLogs est disponible.", plan.intro())
    message(intro, kind="query" if plan.kql else None, plan=plan)


def handle_chat(text, forced=None):
    turn = route(text, bool(ss.case), guard)
    kind = turn.kind if forced in (None, "auto") else forced
    if forced == "question":            # the analyst's choice never overrides the injection guard
        kind = {"ambiguous": "case_question" if ss.case else "question"}.get(turn.kind, turn.kind)
        if kind in ("question", "case_question") and guard is not None and guard.check_text(text)[0]:
            kind = "blocked"
    if kind in ("greeting", "thanks", "capabilities"):
        ss.lang = turn.lang
    elif kind in ("alert_data", "results_data", "ambiguous"):
        _, question = split_submission(text)
        ss.lang = language(question or (text if not text.lstrip().startswith(("{", "[")) else ""), ss.lang)
    else:
        ss.lang = language(text, ss.lang)
    if kind in ("alert_data", "results_data", "ambiguous"):
        ss.draft = {"text": text, "kind": kind, "id": secrets.token_hex(6)}
        return
    if kind in ("blocked", "harmful", "internals", "off_topic"):
        # Shown (masked) so the thread reads normally; never kept in memory, searched or sent.
        message(Mask(ss.salt, ss.case.aliases() if ss.case else ()).text(text), "user")
        message(refusal(kind, ss.lang))
        return
    question = Mask(ss.salt, ss.case.aliases() if ss.case else ()).text(turn.text)
    if kind == "report" and turn.text != text:
        question = tr("Rapport du dossier actif", "Current incident report")
    message(question, "user")
    if kind in ("greeting", "thanks", "capabilities", "vague", "failed_logins", "no_case"):
        turn.lang = ss.lang
        message(reply(turn, ss.case.title if ss.case else None))
    elif ss.case and (kind == "report" or (
            kind == "case_question" and ss.case.assessment and requests_case_summary(question))):
        data = case_report_dict(ss.case)
        analysis = ss.case.analysis
        message(chat_report(data, ss.lang == "fr"),
                sources=to_sources(analysis.retrieval.hits) if analysis else [],
                warnings=data["security_checks"].get("problems", []))
    elif kind == "procedure":
        answer_question(question, procedure=True)
    elif kind == "query_request":
        query_reply(turn.text)      # unmasked: it only selects a template, and is never sent
    elif kind == "case_question":
        handle_case(question, ss.case)
    else:
        answer_question(question)


def choose(kind):
    ss.draft["kind"] = kind
    ss.draft.pop("review", None)


def as_question():
    ss.pending, ss.editing, ss.draft = ("submit", ss.draft["text"]), "question", None


def edit():
    draft = ss.draft
    # Never put raw credentials back into the editable composer.
    ss.chat_box = editable_text(draft["text"], ss.salt)
    ss.editing = draft["kind"] if draft["kind"] != "ambiguous" else "auto"
    ss.draft = None


def cancel():
    ss.draft = ss.editing = None
    ss.chat_box = ""


def confirm(token, mode):
    # Consume a particular reviewed snapshot once. A rerun cannot resubmit it.
    if ss.draft and ss.draft["id"] == token and not ss.pending:
        ss.pending = (mode, ss.draft)
        ss.draft = None


def apply_review(mode, draft):
    review = draft["review"]
    if review.question and is_harmful(review.question):
        message(refusal("harmful", ss.lang))
        return
    if mode == "new":
        start_case(review)
        return
    case = ss.case
    if mode == "attach":
        if review.payload == case.alert or review.payload in case.supplements:
            message(tr("Cette alerte est déjà dans le dossier.", "Already in this case."))
            return
        case.supplements.append(review.payload)
        message(tr("Complément ajouté au dossier ", "Supplement added to case ") + case.case_id + " [Alert]")
    else:
        ev = review.payload
        case.add_evidence(ev)
        message(tr("Résultats validés", "Results confirmed") + f" [{ev.label}]", "user")
        message(local_findings(case))
        if re.match(r"(?i)^(?:please\s+)?(?:update|revise|refresh|actualise|mets à jour)\b", review.question):
            return
    if review.question:
        message(review.question, "user")
        handle_case(review.question, case)


def render_chat_review():
    draft = ss.draft
    kind = draft["kind"]
    if kind == "ambiguous":
        bubble(Mask(ss.salt, ss.case.aliases() if ss.case else ()).text(draft["text"]))
        st.write(tr("Ce message ressemble à un événement réel. Est-ce une alerte, un résultat SIEM ou une question ? "
                    "Rien n’a été envoyé. Pour une question, retirez d’abord les noms réels.",
                    "This looks like a real event. Is it an alert, SIEM results or a question? "
                    "Nothing was sent. For a question, remove real names first."))
        with st.container(horizontal=True):
            st.button(tr("Alerte", "Alert"), on_click=choose, args=("alert_data",))
            st.button(tr("Résultats SIEM", "SIEM results"), on_click=choose, args=("results_data",))
            st.button("Question", on_click=as_question)
            st.button(tr("Modifier", "Edit"), on_click=edit)
            st.button(tr("Annuler", "Cancel"), on_click=cancel)
        return
    if "review" not in draft:
        try:
            draft["review"] = prepare_review(draft["text"], kind, guard, ss.salt,
                                             ss.case.next_label() if ss.case else "Result 1",
                                             ss.case.aliases() if ss.case else ())
        except InputError as err:
            st.warning(tr("Je ne peux pas valider cette saisie. Pouvez-vous séparer les événements, avec une heure et un résultat par ligne, sans consignes ? Aucun envoi.",
                          "I couldn't validate the input. Can you separate events with one time and outcome per line, without instructions? Nothing sent."))
            st.caption(tr("Détail : ", "Detail: ") + str(err))
        except (OutboundBlocked, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
            st.warning(tr("Vérifiez le format et retirez les consignes suspectes. Aucun envoi.",
                          "Check formatting and remove suspicious instructions. Nothing sent."))
    review = draft.get("review")
    permitted = bool(review)
    if review:
        st.markdown(tr("**Aperçu masqué** · Aucun envoi", "**Masked preview** · Nothing sent"))
        if review.question:
            st.text(review.question)
        display = review.display()
        if isinstance(display, (dict, list)):
            st.json(display, expanded=True)
        else:
            st.text(display)
        if review.removed:
            st.warning(tr("Contenu suspect retiré par le contrôle local.", "Suspicious content removed locally."))
        if kind == "results_data" and not ss.case:
            permitted = False
            st.info(tr("Aucun dossier actif. Annulez puis collez d’abord l’alerte correspondante.",
                       "No active case. Cancel and paste the associated alert first."))
        if kind == "alert_data" and ss.case:
            st.write(tr("Cette alerte complète-t-elle le dossier actif ou ouvre-t-elle un nouveau dossier ?",
                        "Add this alert to the current case or open a new one?"))
    with st.container(horizontal=True, gap="small"):
        st.button("Modifier", on_click=edit)
        st.button("Annuler", on_click=cancel)
        if permitted:
            if ss.case and kind == "alert_data":
                st.button("Compléter le dossier", on_click=confirm, args=(draft["id"], "attach"))
                st.button("Analyser · Nouveau dossier", type="primary", on_click=confirm, args=(draft["id"], "new"))
            else:
                mode = "new" if kind == "alert_data" else "result"
                st.button("Analyser", type="primary", on_click=confirm, args=(draft["id"], mode))


def composer(welcome):
    st.chat_input("Question, alerte ou résultats anonymisés…", key="chat_box", on_submit=queue_chat,
                  disabled=bool(ss.draft), max_chars=8000)
    with st.container(horizontal=True, key="welcome_row" if welcome else "composer_row", vertical_alignment="center"):
        if ss.editing:
            st.button("Annuler", on_click=cancel)
        elif not ss.draft:
            with st.popover("＋"):
                st.button("Exemple · 12 échecs", on_click=queue_chat, args=(EXAMPLE_ALERT,))
                options = {alert_label(r): r["alert"] for r in get_alerts()}
                sample = st.selectbox("Alertes synthétiques", list(options), key="sample")
                st.button("Voir l’aperçu", on_click=queue_chat, args=(json.dumps(options[sample]),))
                if ss.case and st.button("Ajouter des résultats"):
                    ss.editing = "results_data"
                    st.rerun()
        notice()


def page_assistant():
    header_actions("Nouvelle conversation", new_chat)
    if ss.pending:
        mode, value = ss.pending
        ss.pending = None
        try:
            with st.spinner(tr("Vérification en cours…", "Checking…")):
                if mode == "submit":
                    forced, ss.editing = ss.editing, None
                    handle_chat(value, forced)
                else:
                    apply_review(mode, value)
        except LLM_ERRORS as err:
            if mode == "new":
                ss.draft = value
            if getattr(err, "kind", "") in ("missing_key", "auth"):
                message(tr("Clé Groq absente ou refusée. Vérifiez GROQ_API_KEY dans le fichier .env, puis redémarrez l’application.",
                           "Groq key missing or rejected. Check GROQ_API_KEY in the .env file, then restart the app."))
            elif isinstance(err, OutboundBlocked) or getattr(err, "kind", "") == "blocked":
                message(tr("Le contrôle local a empêché l’envoi. Retirez les informations sensibles ou les étiquettes.",
                           "Local checks stopped the request. Remove sensitive data or labels."))
            elif getattr(err, "kind", "") in ("rate_limit", "rate_limit_wait"):
                wait = getattr(err, "retry_after", None) or 60
                message(tr("Tous les modèles ont atteint leur limite. ", "Every model has reached its limit. ")
                        + (tr("Attendez une minute avant de réessayer.", "Please wait a minute before retrying.") if wait <= 90 else
                           tr(f"Réessayez dans environ {wait / 60:.0f} minutes.", f"Retry in about {wait / 60:.0f} minutes."))
                        + tr(" Les requêtes Wazuh et les filtres Wireshark restent disponibles.",
                             " Wazuh queries and Wireshark filters still work."))
            elif getattr(err, "kind", "") == "daily":
                message(tr("Quota quotidien atteint sur tous les modèles. Les requêtes Wazuh et les filtres Wireshark restent disponibles.",
                           "Daily quota reached on every model. Wazuh queries and Wireshark filters still work."))
            elif getattr(err, "kind", "") == "budget":
                message(tr("Limite de requête atteinte. Réduisez le nombre de sources ou réessayez plus tard.",
                           "Request limit reached. Reduce the number of sources or retry later."))
            else:
                message(tr("Groq indisponible ou réponse invalide. Vérifiez la connexion et le quota, puis "
                           "confirmez à nouveau ou renvoyez la question. Le fil est conservé.",
                           "Groq unavailable or invalid response. Check connection and quota, then retry."))
        st.rerun()
    if not ss.chat_messages and not ss.draft and not ss.editing:
        with st.container(key="welcome"):
            html_block('<h1 class="welcome">Sur quoi enquêtez-vous ?</h1>')
            composer(True)
            html_block('<p class="try">Essayez une question</p>')
            with st.container(key="starters", horizontal=True, horizontal_alignment="center", gap="small"):
                for q in STARTERS:
                    st.button(q, on_click=queue_chat, args=(q,))
        return
    for m in ss.chat_messages:
        render_message(m)
    if ss.case:
        data = case_report_dict(ss.case)
        with st.popover("Rapport · " + ss.case.case_id):
            st.download_button("Markdown", case_report_markdown(data), f"incident_{ss.case.case_id}.md",
                               "text/markdown", on_click="ignore")
            st.download_button("JSON", report_json(data), f"incident_{ss.case.case_id}.json",
                               "application/json", on_click="ignore")
    if ss.draft:
        render_chat_review()
    elif ss.editing:
        st.caption("Modifiez ou collez les données dans le champ de conversation, puis envoyez pour revoir l’aperçu.")
    follow_thread("chat", len(ss.chat_messages) * 2 + int(bool(ss.draft)))
    with st.bottom:
        composer(False)


page_assistant()
