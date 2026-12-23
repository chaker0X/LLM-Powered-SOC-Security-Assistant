"""Deterministic query processing (no LLM, no network).

- normalise blank space, spelling variants of security terms ("power shell", "e-mail"),
  and ATT&CK technique IDs ("t1059.001" -> "T1059.001");
- expand common SOC abbreviations by APPENDING their long form ("RDP" keeps "RDP" and
  adds "remote desktop protocol"), so exact keyword matches are never lost;
- classify the request, to choose which sources to prefer:
    technique  explain / detect / mitigate a technique, or a technique ID was given
    symptom    a description of observed behaviour (prefers ATT&CK too)
    procedure  "how do we respond / contain / investigate ...": prefers playbooks
    alert      set by the alert analyzer (needs both ATT&CK evidence and a procedure)

The original text is always kept (ProcessedQuery.original): the refusal gate and the
prompt use it; only retrieval uses the processed text. Words are never removed, so
negations ("not", "without") survive.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


# Generic SOC abbreviations -> long form. General vocabulary, not tied to any benchmark item.
ABBREVIATIONS = {
    "c2": "command and control", "cnc": "command and control",
    "rdp": "remote desktop protocol", "smb": "server message block", "ssh": "secure shell",
    "mfa": "multi-factor authentication", "2fa": "two-factor authentication",
    "sso": "single sign-on", "iam": "identity and access management",
    "ddos": "distributed denial of service", "dos": "denial of service",
    "bec": "business email compromise", "ato": "account takeover",
    "av": "antivirus", "edr": "endpoint detection and response", "xdr": "extended detection and response",
    "uac": "user account control", "wmi": "windows management instrumentation",
    "gpo": "group policy object", "dc": "domain controller",
    "spn": "service principal name", "tgs": "kerberos service ticket", "tgt": "kerberos ticket granting ticket",
    "ntlm": "ntlm authentication", "vpn": "virtual private network", "dlp": "data loss prevention",
    "ioc": "indicator of compromise", "iocs": "indicators of compromise", "ttp": "tactics techniques procedures",
    "pii": "personal data", "apt": "advanced persistent threat", "rce": "remote code execution",
    "sqli": "sql injection", "xss": "cross-site scripting", "lfi": "local file inclusion",
    "exfil": "exfiltration", "privesc": "privilege escalation", "creds": "credentials",
    "pwd": "password", "vm": "virtual machine", "ec2": "ec2 instance", "s3": "s3 bucket",
    "siem": "security information and event management", "soc": "security operations center",
    "lolbin": "living off the land binary", "lolbins": "living off the land binaries",
}
# Spelling variants -> one form (both ways of writing are common in alerts and questions).
VARIANTS = [
    (re.compile(r"\bpower\s+shell\b", re.I), "powershell"),
    (re.compile(r"\be-mail(s?)\b", re.I), r"email\1"),
    (re.compile(r"\blog-?in(s?)\b|\blog in\b", re.I), r"login\1"),
    (re.compile(r"\banti-virus\b", re.I), "antivirus"),
    (re.compile(r"\bmal-ware\b", re.I), "malware"),
    (re.compile(r"\bpass-the-hash\b", re.I), "pass the hash"),
    (re.compile(r"\bpass-the-ticket\b", re.I), "pass the ticket"),
]
# French security terms, and common names of attacks that MITRE calls something else -> the English of
# the knowledge base (matched without accents). The search models only read English; these are appended
# like abbreviations. General vocabulary only.
SYNONYMS = [(re.compile(r"\b(?:" + fr + r")\b"), en) for fr, en in {
    r"forces? brutes?": "brute force", r"hameconnage|filoutage": "phishing",
    r"rancongiciels?|rancons?": "ransomware", r"logiciels? malveillants?|maliciels?": "malware",
    r"vols? (?:d.identifiants|de mots? de passe)|identifiants voles": "credential dumping stolen credentials",
    r"pulverisation de mots? de passe": "password spraying", r"mots? de passe": "password",
    r"mouvements? lateral|mouvements? lateraux|deplacement lateral": "lateral movement",
    r"tunnel(?:s|isation)? dns": "dns tunneling", r"(?:usurpation|empoisonnement) (?:d.)?arp": "arp spoofing adversary-in-the-middle",
    r"homme du milieu|homme au milieu": "adversary-in-the-middle", r"denis? de service": "denial of service",
    r"injections? (?:de |en )?sql": "sql injection exploit public-facing application",
    r"exfiltrations?|fuites? de donnees|vols? de donnees": "data exfiltration",
    r"(?:elevation|escalade) (?:de |des )?privileges?": "privilege escalation",
    r"enregistreurs? de frappes?": "keylogger keylogging input capture", r"(?:scan|balayage|analyse) (?:de |des )?ports?": "port scanning network service discovery",
    r"injections? (?:de )?process(?:us)?": "process injection", r"portes? derobees?": "backdoor",
    r"keylog\w*": "input capture keylogging", r"sql injection|sqli": "exploit public-facing application",
    r"arp (?:spoof|poison)\w*|man.in.the.middle|mitm": "adversary-in-the-middle arp cache poisoning",
    r"port.?scan\w*|network scan\w*": "network service discovery active scanning",
    r"cryptojack\w*|cryptomin\w*": "resource hijacking", r"evil twin": "adversary-in-the-middle evil twin",
    r"(?:cheval|chevaux) de troie": "trojan malware", r"virus": "malware", r"ingenierie sociale": "social engineering",
    r"menaces? internes?": "insider threat", r"taches? planifiees?": "scheduled task", r"persistance": "persistence",
    r"defiguration|defacement": "website defacement", r"compromission (?:de |d.un )?comptes?|comptes? compromis": "compromised account",
    r"bureau a distance": "remote desktop protocol", r"usurpation d.identite": "impersonation",
    r"chaine d.approvisionnement": "supply chain compromise", r"botnets?|reseau de zombies": "botnet",
    r"courriels? (?:suspects?|frauduleux|malveillants?)": "phishing email", r"pieces? jointes?": "attachment",
    r"(?:la|le|de|sans) (?:mfa|2fa)|double authentification|authentification (?:multifacteurs?|a deux facteurs|forte)": "multi-factor authentication",
    r"journaux": "logs", r"pare.feu": "firewall", r"deni de service distribue": "distributed denial of service",
}.items()]
# Attacks people name, in either language: enough to know that a short message is a question.
_TOPIC = re.compile(
    r"\b(?:brute.?forc\w*|\w*phish\w*|ransom\w*|malwares?|spywares?|rootkits?|trojans?|worms?|botnets?|backdoors?|"
    r"(?:password|credential|arp|dns|ip|email|session|dll|process|sql|command|code|cache)[ -](?:spray\w*|stuff\w*|dump\w*|theft|"
    r"spoof\w*|poison\w*|tunnel\w*|hijack\w*|inject\w*|sideload\w*|guess\w*|crack\w*)|"
    r"lateral movement|pass.the.(?:hash|ticket)|kerberoast\w*|as-?rep.?roast\w*|golden ticket|dcsync|mimikatz|cobalt strike|"
    r"d?dos|denial of service|sqli|xss|csrf|ssrf|rce|exfil\w*|data (?:leak|breach)|privilege escalation|privesc|"
    r"keylog\w*|web.?shells?|port.?scan\w*|scans? de ports?|beacon\w*|c2|command and control|man.in.the.middle|mitm|spoofing|sniffing|insider threats?|"
    r"social engineering|supply chain|zero.?day|defacement|cryptojack\w*|cryptomin\w*|evil twin|persistence)\b", re.I)


def plain(text: str) -> str:
    """Lower case without accents, to match French however it is typed."""
    return "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if not unicodedata.combining(c)).replace("’", "'")


def known_terms(text: str) -> list[str]:
    low = plain(text)
    return list(dict.fromkeys(en for pattern, en in SYNONYMS if pattern.search(low)))


def names_topic(text: str) -> bool:
    return bool(_TOPIC.search(text) or known_terms(text))


# What the analyst wants to do about the topic -> which section of a document answers it.
ASPECTS = [
    ("respond", re.compile(
        r"\b(?:respon[ds]\w*|react\w*|contain\w*|remediat\w*|eradicat\w*|recover\w*|clean ?up|what now|playbooks?|"
        r"(?:deal|cope) with|handle|fac(?:e|ing)|what (?:should|do|can|must) (?:i|we) do|"
        r"reagir|repondre|reponse|contenir|eradiquer|remedier|recuperer|faire face|gerer|que (?:dois.je |doit.on |peut.on )?faire|infecte\w*)\b")),
    ("protect", re.compile(
        r"\b(?:prevent\w*|protect\w*|defen[dcs]\w*|mitigat\w*|stop\w*|avoid\w*|block\w*|secur(?:e|ing)|harden\w*|fight\w*|"
        r"counter\w*|against|safe from|fac(?:e|ing)|faire face|(?:deal|cope) with|handle|limit|reduce|best practices?|"
        r"proteg\w*|protection|defendre|empecher|eviter|bloquer|arreter|securiser|lutter|combattre|prevenir|se premunir|contre|"
        r"attenu\w*|reduire|bonnes pratiques|parades?|mesures)\b")),
    ("detect", re.compile(
        r"\b(?:detect\w*|spot\w*|identify|recogni[sz]e|signs?|indicators?|symptoms?|iocs?|logs?|event ids?|monitor\w*|hunt\w*|"
        r"investigat\w*|find out|notice|know if|tell if|reperer|identifier|reconnaitre|signes?|indicateurs?|surveill\w*|"
        r"journaux|traces?|enqueter|savoir si|remarquer)\b")),
]
SECTIONS = {
    "protect": re.compile(r"mitigation|prepar|prevent|harden", re.I),
    "detect": re.compile(r"detect|identif|investigat|analy", re.I),
    "respond": re.compile(r"contain|remediat|eradicat|recover|respon|mitigation", re.I),
}


def aspects(text: str) -> list[str]:
    """protect / detect / respond, as asked. Empty for a definition or a bare topic."""
    low = plain(text)
    return [name for name, pattern in ASPECTS if pattern.search(low)]


_TECHNIQUE = re.compile(r"\bt(\d{4})(\.\d{3})?\b", re.I)
_WORD = re.compile(r"[A-Za-z0-9]+")
_BLANK = re.compile(r"\s+")

_PROCEDURE = re.compile(
    r"\bhow (?:do|should|can|to|would|could) (?:i|we|you|the soc|an analyst|a soc analyst|our team)?\s*"
    r"(?:respond|handle|contain|investigate|stop|clean|recover|remediate|react|prioriti[sz]e|prevent|"
    r"deal|tell|get|take|block|notify|escalate|triage|eradicate)"
    r"|\bwhat (?:should|do|must) (?:i|we|the soc|an analyst|a soc analyst)\b|\bwhat now\b"
    r"|\b(?:first|response|investigation|containment|notification|remediation|recovery) steps?\b"
    r"|\bsteps (?:should|to)\b|\bresponse (?:procedure|plan|process)\b|\bplaybook\b|\bincident response\b"
    r"|\bwhat (?:are the )?(?:steps|actions)\b|\bhow to (?:respond|handle|contain|investigate|recover)\b",
    re.I)
_TECHNIQUE_Q = re.compile(
    r"^\s*(?:what is|what are|explain|describe|define)\b|\b(?:detect|detection|mitigat\w*|tactic|technique|"
    r"sub-technique|spot|signature)\b", re.I)


@dataclass
class ProcessedQuery:
    original: str
    text: str                       # what retrieval searches with
    intent: str
    technique_ids: list[str] = field(default_factory=list)
    expansions: list[str] = field(default_factory=list)


def normalize(text: str) -> str:
    text = _BLANK.sub(" ", text).strip()
    for pattern, repl in VARIANTS:
        text = pattern.sub(repl, text)
    return _TECHNIQUE.sub(lambda m: "T" + m.group(1) + (m.group(2) or ""), text)


def classify(text: str) -> str:
    """technique | symptom | procedure (rule-based; procedure wording wins)."""
    if _PROCEDURE.search(text):
        return "procedure"
    if _TECHNIQUE.search(text) or _TECHNIQUE_Q.search(text):
        return "technique"
    return "symptom"


def expand(text: str) -> list[str]:
    seen, out = set(), []
    lower = text.lower()
    for w in _WORD.findall(text):
        long = ABBREVIATIONS.get(w.lower())
        if long and long not in lower and long not in seen:
            seen.add(long)
            out.append(long)
    return out + [t for t in known_terms(text) if t not in lower]


def process_query(text: str, intent: str | None = None, expand_abbreviations: bool = True) -> ProcessedQuery:
    norm = normalize(text)
    extra = expand(norm) if expand_abbreviations else []
    ids = list(dict.fromkeys(m.group(0).upper() for m in _TECHNIQUE.finditer(norm)))
    search = norm + (" (" + "; ".join(extra) + ")" if extra else "")
    return ProcessedQuery(original=text, text=search, intent=intent or classify(norm),
                          technique_ids=ids, expansions=extra)
