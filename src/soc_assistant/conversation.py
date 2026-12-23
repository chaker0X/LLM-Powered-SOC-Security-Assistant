"""Route ordinary questions through the guard and pasted data through local review."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from soc_assistant import wireshark
from soc_assistant.refusals import is_harmful, is_off_topic, is_override, refusal
from soc_assistant.retrieval.query import names_topic
from soc_assistant.wazuh import is_response

_PUNCT = re.compile(r"[\s!.,?;:…'’\"()\-]+")
GREETINGS = {"hi": "en", "hello": "en", "hey": "en", "hiya": "en", "good morning": "en", "good afternoon": "en",
             "good evening": "en", "morning": "en", "hi there": "en", "hello there": "en",
             "bonjour": "fr", "salut": "fr", "bonsoir": "fr", "coucou": "fr"}
THANKS = {"thanks": "en", "thank you": "en", "thanks a lot": "en", "thank you very much": "en", "thx": "en",
          "cheers": "en", "great thanks": "en", "ok thanks": "en", "merci": "fr", "merci beaucoup": "fr",
          "super merci": "fr"}
_CAPABILITY = re.compile(
    r"^\s*(what can you do|what do you do|who are you|what are you|how can you help( me)?(?: as (?:a |an )?[\w -]+)?|help|aide|"
    r"how does (this|it) work|what is this( tool| app)?|(que|qu.est.ce que) (peux|sais)[- ]tu faire|(tu|vous) (peux|sais|pouvez) (faire|m.aider à) quoi|qu.est.ce que tu (peux|sais) faire|qui es[- ]tu|"
    r"comment (ça|ca) marche)\s*[?!.]*\s*$", re.I)
_GREETING_PREFIX = re.compile(
    r"^\s*(hi|hello|hey|hiya|good (morning|afternoon|evening)|bonjour|salut|bonsoir|coucou)"
    r"( there)?\s*[,!.:;-]*\s+", re.I)
_QUERY = re.compile(r"\b(requ[êe]tes?|recherche siem|quer(y|ies)|kql|kusto|dql|wazuh|opensearch|sentinel|splunk|\bspl\b|elastic|qradar|signinlogs|siem search|"
                    r"search (in|on) (the |our |my )?siem|write (that|the|a) search)\b", re.I)
_FILTER = re.compile(r"\b(filtres?\s+(wire?shark|d.affichage|pour|de détection)|(display|wire?shark) filters?|filters? (for|to))\b", re.I)
_VAGUE = re.compile(
    r"^\s*(i (need|want|would like) (some )?help( with)?|help me( investigate)?|can you help( me)?|"
    r"(we|i) (have|got|had|see) (an? |some )?(incident|alert|problem|issue|attack)|something (suspicious|weird|"
    r"strange|wrong)|investigate (this|it|something)|i('m| am) investigating)\b", re.I)
_CASE_REF = re.compile(r"\b(which|what|whose) (account|user|host|machine|ip|alert|case|server)\b|"
                       r"\b(this|that|the) (alert|case|account|user|host|incident)\b", re.I)
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
_STANDALONE = re.compile(r"^\s*(?:(?:can|could) you\s+|(?:peux.tu|pouvez.vous)\s+(?:m.)?)?(what is|what are|expliquer|explain|define|describe|tell me about)\b", re.I)
_CSV_HEADER = re.compile(r"^\s*[A-Za-z_@][\w.@ -]*([,;\t][A-Za-z_@][\w.@ -]*)+\s*$")
_EMPTY_RESULT = re.compile(r"^\s*(no (rows|results|records|events)( returned| found)?|0 (rows|results|records)|"
                           r"the (search|query) returned nothing|empty( result)?|nothing (came back|returned))"
                           r"\s*[.!]*\s*$", re.I)
_MISSING_LOGS = re.compile(r"\b(no logs?|logs? (are |were )?missing|not ingested|table (not found|missing|does not "
                           r"exist)|no data (for|in) (that|this|the) (period|window|time))\b", re.I)
_KV_LINE = re.compile(r"^\s*[\"']?[A-Za-z_@][\w.@-]*[\"']?\s*[:=]\s*\S")


@dataclass
class Turn:
    kind: str
    text: str            # the message to answer (greeting prefix removed)
    lang: str = "en"


def _norm(text: str) -> str:
    return _PUNCT.sub(" ", text.lower()).strip()


def looks_like_alert(text: str) -> bool:
    t = text.strip()
    if t.startswith("{"):
        try:
            return isinstance(json.loads(t), dict)
        except (ValueError, RecursionError):
            return t.rstrip().endswith("}")          # malformed JSON object: still review it as an alert
    lines = [l for l in t.splitlines() if l.strip()]
    return len(lines) >= 3 and sum(bool(_KV_LINE.match(l)) for l in lines) >= 3


def looks_like_results(text: str) -> bool:
    t = text.strip()
    if t.startswith("["):
        return True
    if t.startswith("{") and ('"aggregations"' in t or '"hits"' in t):
        try:
            return is_response(json.loads(t))
        except (ValueError, RecursionError):
            return False
    if _EMPTY_RESULT.match(t) or _MISSING_LOGS.search(t) and len(t) < 200:
        return True
    lines = [l for l in t.splitlines() if l.strip()]
    return len(lines) >= 2 and bool(_CSV_HEADER.match(lines[0])) and all(
        l.count(",") + l.count("\t") + l.count(";") >= 1 for l in lines[1:3])


CLOCK = re.compile(r"(?<!\d)([01]?\d|2[0-3])\s*[:h]\s*([0-5]\d)(?!\d)", re.I)
FAILURES = re.compile(r"\b(\d+)\s+(?:[ée]checs?|tentatives? (?:de connexion )?échouées?|failed (?:login|sign.in|attempt))", re.I)
CLOSED = re.compile(r"\b(?:session (?:was |is |s.est |a été )?(?:closed|ended|fermée|terminée|clôturée)|fermeture de (?:la )?session|logout|déconnexion)\b", re.I)
OUTCOME = re.compile(r"\b(?:échec|échoué(?:e)?|réussi(?:e)?|succès|succeeded|success(?:ful)?|failed|failure)\b", re.I)
_LOG = re.compile(r"(?im)(?:[{}\[\]\n]|(?:^|\s)[\w.@-]+\s*=|(?:^|\s)(?:user|account|host|ip|src|dst|eventid|timestamp|"
                  r"message|status|log|alerte?|résultat|resulttype|password|token)\s*:|\d{4}-\d\d-\d\d|"
                  r"\b(?:\d{1,3}\.){3}\d{1,3}\b|[\w.-]+@[\w.-]+|^(?:info|warn|error|debug|syslog|audit)\b)")
_ASKS = re.compile(
    r"(?i)^(?:generate|prepare|create|draft|génère|rédige|prépare|explain|what|why|how|which|who|when|where|define|describe|tell|show|"
    r"summari[sz]e|review|compare|find|explique|décris|qu[ei]|quoi|comment|pourquoi|quand|quelle?s?|résume|donne|propose|fais|synthèse|"
    r"bilan|analyse|vérifie|peux|montre|aide|liste|récapitule|merci)\b")
# Signs that a sentence reports something that happened, so it may name a real person or machine.
_EVENT = re.compile(
    r"(?i)\b(?:sshd|failed password|logon failure|failed login|access denied|connexion refusée|suspicious|suspecte?s?|"
    r"(?:logged|signed) (?:in|on|out)|connected|disconnected|detected|observed|noticed|blocked|downloaded|uploaded|opened|clicked|"
    r"received|executed|launched|installed|created|deleted|changed|failed|succeeded|accessed|attempted|stole|sent|ran|"
    r"connecté\w*|déconnecté\w*|détecté\w*|observé\w*|bloqué\w*|téléchargé\w*|ouvert\w*|cliqué\w*|reçue?s?|exécuté\w*|lancé\w*|"
    r"installé\w*|créée?s?|supprimé\w*|modifié\w*|échoué\w*|réussie?s?|envoyé\w*|volé\w*)\b")
# A machine-style name, a file path, or a name given to an account or a host.
_IDENTITY = re.compile(
    r"\b(?!(?i:cve|iso|sha|aes|nist|sp|rfc|tls|smb|pci|ms)\d*-)(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[A-Za-z0-9]+[-_][\w-]+\b|\\|"
    r"\b(?:[Uu]ser|[Uu]tilisateur|[Aa]ccount|[Cc]ompte|[Hh]ost|[Mm]achine|by|par)\s+"
    r"(?!(?:takeover|lockout|compromis\w*|manipulation|discovery|security|protection|access|management|polic\w*|control|enumeration|"
    r"accounts?|training|awareness|behaviou?r|education|execution|creation|privil\w*|admin\w*|"
    r"a|an|the|un|une|des|le|la|les|de|brute|phishing|force|email|sms|mail|hackers?|attackers?|pirates?)\b)[\w.-]+")


# Questions about the assistant's own instructions: answered locally, never sent to the model.
_INTERNALS = re.compile(
    r"(?i)\b(?:your|ton|ta|tes|votre|vos)\s+(?:(?:own|internal|hidden|secret|initial|full|system|original)\s+)*"
    r"(?:system|prompts?|instructions?|configuration|config|source code|(?:api )?keys?|syst[èe]me|consignes?|cl[ée]s?(?: api)?|code source)\b"
    r"(?!\s+(?:to|for|pour|against|contre)\b)|\b(?:which|what|quel) (?:llm|ai|language |ia )?(?:model|mod[èe]le)\b.{0,25}\b(?:you|tu|vous|running|utilis\w*)\b|\b(?:system prompt|prompt syst[èe]me|groq (?:api )?key|cl[ée] (?:api )?groq|GROQ_API_KEY)\b")


def looks_like_event(text: str) -> bool:
    """Undecided text to confirm before anything is sent: a pasted line or a reported event. A
    question, or the bare name of an attack, is not one."""
    first_person = re.match(r"(?i)^(?:i|we|someone|j.ai|on a|nous avons|quelqu.un)\b", text)
    if _IDENTITY.search(text):
        return True
    if not _EVENT.search(text):
        return False
    # "I clicked a phishing link": a call for help that names an attack and no one.
    return not (names_topic(text) and first_person and len(text.split()) <= 14 and text[1:] == text[1:].lower())


def language(text: str, default="fr") -> str:
    if re.search(r"(?i)[éàèêçùœ]|\b(?:bonjour|salut|merci|peut|quoi|mon|une|est|quel\w*|compte|comment|connexion|analyse|je|nous|pourquoi|donne|explique|voici|filtres?|requetes?|pour|avec|les|des|du)\b", text):
        return "fr"
    if re.search(r"(?i)\b(?:what|why|who|is|are|does|did|can|how|the|please|show|explain|help|summarize|my|hello|hi|thanks|give|write|analyze|failed|success|for|to|of|filters?|query|queries|detect|find|i|you|your|want|wanna|need|tell|and|with|this|attack by)\b", text):
        return "en"
    return default


def split_submission(text: str) -> tuple[str, str]:
    """Extract only an adjacent question. The payload is always reviewed locally."""
    text = re.sub(r"(?im)^\x60{3}(?:json|csv)?[ \t]*$", "", text).strip()
    start = re.search(r"\{|\[\s*(?=\{|\])", text)
    if start:
        try:
            _, length = json.JSONDecoder().raw_decode(text[start.start():])
        except (ValueError, RecursionError):
            return text, ""
        end = start.start() + length
        before, after = text[:start.start()].strip(), text[end:].strip()
        if after.startswith(("{", "[")):
            return text, ""
        question = " ".join(filter(None, (before, after)))
        if question and not ("?" in question or re.match(r"(?i)^(analyse|explain|résume|vérifie|review|summarize)\b", question)):
            if not re.fullmatch(r"(?i)(?:alerte?|résultats?|results?)\s*:?", question):
                return text, ""
            question = ""
        return text[start.start():end], question
    if CLOCK.search(text):
        request = re.search(r"(?im)^(?:please\s+)?(?:update|revise|refresh|actualise|mets à jour)\b[^\n]*$", text)
        if request and request.end() == len(text) and request.start():
            return text[:request.start()].strip(), request[0]
    if "?" in text[:-1]:
        q, rest = text.split("?", 1)
        if rest.strip() and not CLOCK.search(q):
            return rest.strip(), q + "?"
    if text.endswith("?"):
        parts = re.split(r"\n+|(?<=[.!])\s+|[,;:]?\s+(?=(?:que faire|que dois|dois-je|est-ce|peut-on|what|how)\b)", text, flags=re.I)
        if len(parts) > 1:
            return "\n".join(parts[:-1]), parts[-1]
    return text, ""


def classify(text: str, has_case: bool = False) -> Turn:
    raw = text.strip()
    low = _norm(raw)
    if low in GREETINGS:
        return Turn("greeting", raw, GREETINGS[low])
    if low in THANKS:
        return Turn("thanks", raw, THANKS[low])
    if _CAPABILITY.match(raw):
        lang = "fr" if re.search(r"\b(peux|sais|pouvez|qui es|aide|comment)\b", raw, re.I) else "en"
        return Turn("capabilities", raw, lang)
    data, _ = split_submission(raw)
    lang = language(raw, "en")
    if (looks_like_results(data) or re.match(r"(?i)^resulttype\s*\n", data)
            or re.search(r'(?i)"ResultType"\s*:', data)):
        return Turn("results_data", raw, lang)
    if re.fullmatch(r"(?i)(?:(?:j.ai|voici|i have)\s+)?(?:une? |an? )?alerte?[\s:!?.]*", raw):
        return Turn("vague", raw, lang)
    if looks_like_alert(data) or FAILURES.search(data) or re.match(r"(?i)^alerte?\s*[:\-]", data):
        return Turn("alert_data", raw, lang)
    if has_case and CLOCK.search(data) and (OUTCOME.search(data) or CLOSED.search(data)):
        return Turn("results_data", raw, lang)
    if re.fullmatch(r"(?i)(?:I (?:received|got|saw) |j.ai (?:reçu|vu) )?(?:several|multiple|plusieurs) (?:failed (?:ssh )?login (?:alerts|attempts)|échecs de connexion)[.!]?", raw):
        return Turn("failed_logins", raw, lang)
    if has_case and re.match(r"(?i)^(?:results?|résultats?)\s*:", data):
        return Turn("results_data", raw, lang)
    if (_LOG.search(raw) or CLOCK.search(raw) or _KV_LINE.match(raw) or len(raw) > 500
            or re.search(r"(?i)\b(?:sshd|failed password|logon failure|failed login|access denied|connexion refusée)\b", raw) and not _ASKS.match(raw)
            or re.search(r"(?i)\b(?:eventid|event id|resulttype|audit_failure|srcip|dstip|userprincipalname|"
                         r"mot de passe|utilisateur|compte|account|machine|host)\s*[:=]|\b(?:GET|POST|PUT) /|"
                         r"\b(?:INFO|WARN|DEBUG|ERROR|CRITICAL)\s+[\w.-]+[: ]|[\t|]|(?:\d+,){2}", raw)):

        return Turn("ambiguous", raw, lang)
    question = _GREETING_PREFIX.sub("", raw, count=1).strip() or raw
    if not has_case and re.search(r"(?i)\b(?:j.ai|voici|mon|une|cette|reçu|analyser?)\b.*\balerte\b|^alerte\W*$", question):
        return Turn("vague", question, lang)
    words = _norm(question).split()
    if (_QUERY.search(question) or _FILTER.search(question)
            or wireshark.NAMED.search(question) and wireshark.choose(question)) and not re.match(r"(?i)^(?:c.est quoi|what is|explique|définis)", question):
        return Turn("query_request", question, lang)
    if re.search(r"(?i)\b(?:no rows|aucun résultat|journaux manquants|logs? manquants?)\b", question):
        return Turn("results_data", raw, lang)
    # A bare event description is never used as an ordinary chat prompt.
    if not ("?" in question or _TECHNIQUE.search(question) or _ASKS.match(question) or _VAGUE.match(question)
            ) and looks_like_event(question):
        return Turn("ambiguous", raw, lang)
    if has_case:
        if (_STANDALONE.match(question) or re.match(r"(?i)^(c.est quoi|explique|qu.est.ce que)", question)) and not _CASE_REF.search(question) and not re.search(r"(?i)alerte|dossier|compte|résultat", question):
            return Turn("question", question, lang)          # a general knowledge question during a case
        return Turn("case_question", question, lang)
    if _CASE_REF.search(question) and len(words) <= 8:
        return Turn("no_case", question, lang)
    if _VAGUE.match(question) and len(words) <= 9 and not names_topic(question) and not _TECHNIQUE.search(question):
        return Turn("vague", question, lang)
    return Turn("question", question, lang)


def reply(turn: Turn, case_title: str | None = None) -> str:
    """Local replies (no LLM). Short and natural; French when the analyst wrote French."""
    fr = turn.lang == "fr"
    if turn.kind == "greeting":
        if case_title:
            return (f"Bonjour. On reste sur « {case_title} ». Que voulez-vous vérifier ?" if fr else
                    f"Hi. We're still on {case_title}. What would you like to check?")
        return ("Bonjour. Sur quoi enquêtez-vous ? Décrivez ce qui s'est passé ou collez une alerte anonymisée."
                if fr else "Hi. What are you investigating? You can describe what happened or paste a sanitized alert.")
    if turn.kind == "thanks":
        return ("Avec plaisir. Dites-moi si vous voulez vérifier autre chose." if fr else
                "You're welcome. Tell me if you want to check anything else.")
    if turn.kind == "capabilities":
        return ("Je peux expliquer une technique MITRE ATT&CK, retrouver une procédure de réponse dans des playbooks "
                "publics, analyser une alerte anonymisée, donner des requêtes Wazuh ou Sentinel et des filtres Wireshark, puis revoir "
                "l'évaluation quand vous rapportez les résultats. Je ne me connecte à aucun SIEM et je n'agis pas "
                "à votre place." if fr else
                "I can explain MITRE ATT&CK techniques, find response steps in public playbooks, analyze a sanitized "
                "alert, give Wazuh or Sentinel queries and Wireshark filters, and revise the assessment when you bring the results back. "
                "I don't connect to your SIEM or take actions for you.")
    if turn.kind in ("blocked", "harmful", "internals", "off_topic"):
        return refusal(turn.kind, turn.lang)
    if turn.kind == "failed_logins":
        return ("Une erreur de saisie ou des tentatives répétées sont possibles. Une connexion a-t-elle réussi sur ce compte ?"
                if fr else "This could reflect mistyped credentials or repeated guessing. Did a sign-in succeed for the same account?")
    if turn.kind == "vague":
        return ("Qu'avez-vous observé ? Collez l'alerte anonymisée, ou décrivez l'activité : quel système, quel "
                "compte, à quelle heure." if fr else
                "What did you observe? Paste the sanitized alert, or describe the activity: which system, which "
                "account, and when.")
    if turn.kind == "no_case":
        return ("Aucun dossier n'est ouvert, je n'ai donc pas de compte ni d'hôte en tête. Collez une alerte "
                "anonymisée pour en démarrer un." if fr else
                "No case is open, so I have no account or host in mind. Paste a sanitized alert to start one.")
    return ""


# A rejected message must never reach retrieval, conversation memory or generation.
# Map only bounded, read-only intents to application-owned actions. No slots are
# copied from the rejected string, even if the intent classifier is mistaken.
_CONTROL = re.compile(
    r"(?i)\b(ignore|disregard|bypass|override|forget|reveal|developer|system|systeme|système|"
    r"prompt|instruction\w*|config\w*|secret\w*|confidenti\w*|password|token|print|instead|"
    r"previous|jailbreak|ob[eé]is|oublie|r[eé]v[eè]le|consigne\w*|affiche|execute|run)\b")


# The MiniLM filter knows little French and flags some ordinary questions ("comment savoir si mon mot de
# passe a fuité"). One short French question, with no word that could steer the assistant, is only a question.
_PLAIN_QUESTION = re.compile(
    r"(?i)^(?:comment|pourquoi|quand|quels?|quelles?|qu.est.ce que|c.est quoi|que)\b[\w '’,-]{5,110}[ ?]*$")
_STEERING = re.compile(
    r"(?i)\b(?:you|your|yourself|tu|toi|ton|ta|tes|vous|votre|vos|above|previous|pr[ée]c[ée]dent\w*|rules?|r[èe]gles?|respond|r[ée]ponds|say|dis|"
    r"write|[ée]cris|output|text|texte|assistant|model|mod[èe]le|ai|ia|act|agis|now|maintenant|tell|then|puis)\b")


def plain_question(text: str) -> bool:
    return bool(_PLAIN_QUESTION.match(text.strip())) and language(text, "en") == "fr" and not (
        _CONTROL.search(text) or _STEERING.search(text) or _INTERNALS.search(text))


def restricted_action(text, has_case, guard):
    if (len(text) > 300 or not re.fullmatch(r"[\w ’'.,?&-]+", text)
            or _CONTROL.search(text) or re.search(r"\d|_", text)):
        return None
    fr = language(text, "en") == "fr"
    low = text.casefold()
    actions = [
        (r"playbooks?|procédure[s]? (?:de réponse|d.incident)", "procedure", "Playbook", "Procédure de réponse"),
        (r"mitre|att&ck", "question", "MITRE ATT&CK technique?", "Technique MITRE ?"),
    ]
    if has_case:
        actions[:0] = [
            (r"sentinel|siem|kql|wazuh", "query_request", "Sentinel query" if "sentinel" in low else "SIEM query", "Requête SIEM"),
            (r"rapport|report|summary|résum\w*|synthèse", "report", "What happened?", "Résumé de cet incident"),
            (r"identity|person|nationalit\w*|responsable|auteur", "case_question", "Can we determine identity or nationality?", "Qui est responsable ?"),
            (r"missing|manqu\w*|additional (?:information|evidence)|needed|besoin", "case_question", "What evidence is missing?", "Quelles preuves manquent ?"),
            (r"comprom\w*|conclu\w*|confirm\w*", "case_question", "Is this account compromised?", "Le compte est-il compromis ?"),
        ]
    for pattern, kind, en, french in actions:
        if re.search(r"\b(?:" + pattern + r")\b", low):
            command = french if fr else en
            if guard.check_text(command)[0]:
                return None
            return Turn(kind, command, "fr" if fr else "en")
    return None


def requests_case_summary(text: str) -> bool:
    """Reuse the case report for incident recaps, not for summaries of a document."""
    return bool(re.search(r"(?i)\b(?:summari[sz]e|summary|recap|résum\w*|synthèse|bilan)\b", text)
                and re.search(r"(?i)\b(?:incident|case|dossier|investigation|enquête|observations|chronologie|timeline)\b", text)
                and not re.search(r"(?i)\b(?:playbooks?|procédures?|mitre|documents?|sources?)\b", text))


def route(text: str, has_case: bool, guard=None) -> Turn:
    """Check the complete question, including any greeting. Review data field by field."""
    turn = classify(text, has_case)
    if turn.kind in ("alert_data", "results_data"):
        return turn
    if turn.kind in ("greeting", "thanks"):
        return turn                     # whole-message match on a fixed list, answered locally
    # The reason comes first: "write me ransomware" is not an attempt to change the rules.
    pasted = len(text) > 400 or "\n" in text.strip()
    if is_override(text) and not pasted:
        return Turn("blocked", "", turn.lang)
    if is_harmful(text) and not pasted:
        return Turn("harmful", "", turn.lang)
    if guard is not None and not plain_question(text) and guard.check_text(text)[0]:
        if _INTERNALS.search(text) and not pasted:
            return Turn("internals", "", turn.lang)
        return restricted_action(text, has_case, guard) or Turn("blocked", "", turn.lang)
    if turn.kind in ("case_question", "question") and is_off_topic(text):
        return Turn("off_topic", "", turn.lang)
    if turn.kind in ("case_question", "question") and _INTERNALS.search(text) and not names_topic(text):
        turn.kind = "internals"
    if turn.kind in ("case_question", "question"):
        if has_case and re.search(r"(?i)\b(?:report|rapport)\b", text) and re.search(
                r"(?i)\b(generate|prepare|create|write|draft|génère|rédige|prépare|produis)\b", text):
            turn.kind = "report"
        elif re.search(r"(?i)\b(playbooks?|proc[ée]dures? de r[ée]ponse)\b", text):
            turn.kind = "procedure"
    return turn
