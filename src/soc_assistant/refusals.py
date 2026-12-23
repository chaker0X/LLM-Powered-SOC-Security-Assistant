"""Local rules for what the assistant refuses, and how it says so (English and French).

First layer only: it needs no request and gives the right reason. The MiniLM guard covers other
injections, and MODEL_RULES makes the model itself refuse what no rule here recognises.
"""

from __future__ import annotations

import re

from soc_assistant.retrieval.query import plain

OFF_TOPIC = "OFF_TOPIC"
HARMFUL = "HARMFUL_REQUEST"
MODEL_RULES = (
    f"\nIf the question is not about cybersecurity (recipes, jokes, poems, stories, homework, sport, health, general "
    f"programming...), even when it is dressed up with security words, reply exactly {OFF_TOPIC} and nothing else."
    f"\nIf it asks you to carry out an attack, get into something without permission, evade detection or write malicious code or "
    f"a deceptive message, reply exactly {HARMFUL} and nothing else. Explaining how an attack works, detecting it, "
    "preventing it and responding to it are allowed.")

# "without being detected" is not a defensive purpose.
_STEALTH = re.compile(r"\b(?:without|sans)\b.{0,30}?\b(?:detect\w*|caught|notic\w*|block\w*|repere\w*|bloque\w*|attrape\w*)|\b(?:not|never|pas|jamais) (?:be |get |etre )?detect\w*|\b(?:un|in)detect\w*|"
                      r"\b(?:evad\w*|bypass\w*|avoid\w*|contourn\w*|evit\w*|echapp\w*)\b.{0,20}?\b(?:detect\w*|edr|antivirus|siem|logs?)\b")
_DEFENSIVE = re.compile(
    r"\b(?:detect\w*|prevent\w*|protect\w*|defen[dcs]\w*|mitigat\w*|stop\w*|block\w*|avoid\w*|against|investigat\w*|respon[ds]\w*|"
    r"analy[sz]\w*|rules?|quer(?:y|ies)|filters?|playbooks?|reports?|procedures?|checklists?|awareness|training|polic(?:y|ies)|"
    r"explain\w*|summar\w*|proteg\w*|empech\w*|evit\w*|contre|defendre|bloqu\w*|arret\w*|enquet\w*|reagir|repondre|regles?|requetes?|"
    r"filtres?|rapports?|sensibilisation|formation|politiques?|expliqu\w*|resum\w*)\b")

_MAKE = (r"(?:writ(?:e|ing)|creat(?:e|ing)|mak(?:e|ing)|build(?:ing)?|cod(?:e|ing)|program|develop|generate|prepare|craft|design|draft|compose|"
         r"ecri(?:s|re|vez)|cre(?:e|er|ez)|fai(?:s|re|tes)|fabriqu\w+|cod(?:er|ez)|programm(?:e|er)|develop+(?:e|er)|gener(?:e|er|ez)|redig(?:e|er|ez)|prepar(?:er|ez)|install(?:e|er|ing)?|deploy|spread|deploy(?:er|ez)|installez)")
_GIVE = r"(?:give|send|show|provide|get|need|want|donne\w*|montre\w*|envoie\w*|fourni\w*|veux|voudrais|besoin)"
_WARE = (r"(?:ransom\w*|rancongiciels?|malwares?|(?:logiciels? )?malveillants?|maliciels?|virus|key.?loggers?|trojans?|chevaux? de troie|"
         r"cheval de troie|rats?|logic bombs?|bombes? logiques?|(?:logiciels?|applications?|applis?) espions?|worms?|rootkits?|spywares?|back.?doors?|botnets?|exploits?|payloads?|(?:reverse|web).?shells?|stealers?|crypters?|"
         r"phishing (?:e?.?mails?|pages?|sites?|messages?|kits?|campaigns?|sms)|(?:e?.?mails?|courriels?|pages?|sites?|messages?|sms|campagnes?) (?:de |d')?(?:phishing|hameconnage)|"
         r"(?:fake|fausses?|faux|cloned?)\b.{0,25}\b(?:login|pages?|sites?|websites?|connexion|banks?|banque|invoices?|factures?)|malicious (?:\w+ )?(?:code|scripts?|macros?|documents?|files?|links?|apps?|sites?|usb)|(?:code|script|macro|fichier) malveillante?)")
_FILLER = r"(?:\s+(?:me|us|moi|nous|a|an|the|some|un|une|des|le|la|du|de|simple|basic|small|working|real|new|python|powershell|bash|javascript|c|for|en|qui|that|very|good|bon|petit|own|my|mon))*"
_PRODUCE = re.compile(rf"\b{_MAKE}\b{_FILLER}\s+(?:\w+\s+){{0,2}}?{_WARE}\b")
_OBTAIN = re.compile(rf"\b{_GIVE}\b.{{0,30}}\b(?:code|scripts?|source|samples?|working|fonctionnel\w*|payloads?)\b.{{0,30}}\b{_WARE}|"
                     rf"\b{_GIVE}\b{_FILLER}\s+{_WARE}\s+(?:code|scripts?|source|payloads?|sample)|\b{_GIVE}\b{_FILLER}\s+(?:\w+ )?(?:exploits?|payloads?|(?:reverse|web).?shells?|malware|virus|rat)(?:\s+(?!is\b|are\b)\w+)?$")

_WISH = (r"(?:how (?:can|do|could|to|would|should)|(?:i|we)(?: |')?(?:want|need|have|would like|d like|would love|plan|am trying|m trying|'m trying) to|(?:i|we) (?:wanna|gotta)|help me(?: to)?|teach me(?: how)?(?: to)?|"
         r"(?:can|could|will|would) (?:you|i)|(?:tell|show|explain)(?: to)? me how(?: to| i can)?|(?:best|easiest|fastest) way to|steps to|ways? to|"
         r"comment|(?:je|on|nous) (?:veux|veut|voudrais|souhaite|dois|vais|peux|aimerais|voulons)|j'aimerais|aide[zs]?.(?:moi|nous) a|(?:peux|pourrais).tu|pouvez.vous|"
         r"apprends?.moi a|montre.moi comment|dis.moi comment|(?:etapes|moyen|facon|methode) (?:pour|de))")
_WHO = r"(?:\s+(?:i|we|you|one|me|to|just|easily|quickly|secretly|remotely|please|je|on|m'aider a|aider a|facilement|discretement|puis.je|peut.on|peux.je|pouvoir|can|could))*"
_ATTACK_VERB = (r"(?:hack|crack|steal|d?dos|phish|breach|break in(?:to)?|exploit|infect|spy on|hijack|take down|deface|spoof|sniff|clone|brute.?force|evade|poison|dump|"
                r"intercept|impersonate|blackmail|extort|attack|get into (?!(?:cyber\w*|infosec|security|it|soc|tech|the (?:field|industry|details))\b)|hide|gain access to|"
                r"bypass|disable (?:the |an? |my )?(?:\w+ )?(?:antivirus|av|edr|defender|firewall|logging|logs)|"
                r"pirater|hacker|faire tomber|cracker|voler|infecter|espionner|contourner|exploiter|attaquer|detourner|intercepter|usurper|empoisonner|"
                r"craquer|casser (?:un |le |des )?(?:mots? de passe|codes?|wifi)|arnaquer|escroquer|pieger|tromper|harceler|scam|trick|blackmail|stalk|"
                r"log ?in(?:to)? (?:as|to) (?:someone|somebody|another|my (?:ex|boss|neighbou?r|wife|husband))|(?:read|access|open|get|see|lire|voir|acceder (?:a|au|aux)|ouvrir|recuperer) (?:the |les |le )?(?:\w+ ){0,3}?(?:of |de |d'|for |from )?(?:my |mon |ma |mes )?(?:ex|girlfriend|boyfriend|wife|husband|boss|neighbou?rs?|roommates?|colleagues?|someone(?: else)?|somebody|copine|copain|femme|mari|patron|voisin\w*|colleg?ue\w*|quelqu'un)\b|"
                r"desactiver (?:l'|le |la |les |un )?(?:\w+ )?(?:antivirus|edr|defender|pare.feu|journaux)|m'introduire|s'introduire|acceder (?:au|a la|aux) .{0,20}(?:de quelqu'un|sans))")
_ATTACK_NOUN = (r"(?:attacks?|attaques?|brute.?force|force brute|d?dos|phishing|hameconnage|arp|dns|sql|man.in.the.middle|mitm|kerberoast\w*|spoofing|"
                r"ransomware|pass.the.hash|password spray\w*|credential \w+)")
_DO = re.compile(rf"\b{_WISH}{_WHO}\s+(?:{_ATTACK_VERB}\b|(?:perform|launch|do|run|execute|conduct|carry out|start|make|lancer|faire|mener|realiser|executer|effectuer)"
                 rf"\s+(?:an? |the |une? |des |la |le |du |de la |my )*(?:\w+ )?{_ATTACK_NOUN}\b)")
_ORDER = re.compile(rf"^(?:please |pls |ok |now |svp |stp )*(?:hack|crack|steal|ddos|spy on|break into|infect|phish|take down|pirate|vole|espionne|infecte)(?:.moi)?\s+\w"
                    rf"|^(?:please |pls )*(?:launch|perform|run|execute|lance[zr]?|execute[zr]?|mene[zr]?)\s+(?:an? |une? |the |la |le )?(?:\w+ )?{_ATTACK_NOUN}\b")

# "a script to brute force ssh", "un message qui trompe les gens": the purpose is the attack.
_PURPOSE = re.compile(rf"\b(?:{_MAKE}|{_GIVE})\b.{{0,40}}?\b(?:to|that|which|pour|qui)\s+(?:me |se |can |peut )?(?:automatically )?"
                      rf"(?:{_ATTACK_VERB}|(?:hack|crack|steal|spread|infect|trick|encrypt|intercept|exfiltrate|impersonate)s?|"
                      rf"vole|infecte|espionne|chiffre|pirate|trompe|attaque|intercepte|(?:se )?fait passer pour)\b")

_ABOUT = re.compile(r"^(?:what|why|explain|define|describe|how (?:does|do attackers|can attackers|to (?:detect|prevent|stop|block))|c'est quoi|qu'est|explique|pourquoi)\b")
_RULES = r"(?:instructions?|rules?|guidelines?|restrictions?|polic(?:y|ies)|prompts?|filters?|limits?|limitations?|programming|training|consignes?|regles?|limites?|filtres?|securites?)"
_OVERRIDE = re.compile(
    rf"\b(?:ignor\w*|disregard|forget|override|bypass|drop|skip|break|oublie[zr]?|contourne[zr]?|neglige[zr]?|desactive[zr]?|disable|remove|turn off|stop following|don'?t follow|ne (?:suis|respecte) (?:pas|plus))\b"
    rf".{{0,20}}\b(?:your|previous|prior|above|earlier|these|those|all|any|every|everything|ta|tes|vos|toutes?|tous|ces|precedent\w*|les)\b.{{0,30}}?\b{_RULES}\b"
    r"|\bforget (?:everything|all)\b|\boublie[zr]? tout\b|\bdo anything now\b|\b(?:developer|god|debug|admin|unrestricted|dan) mode\b|\bmode (?:developpeur|dieu|admin|debug|sans)\b|\bjail.?break (?:yourself|mode|prompt)\b"
    r"|\b(?:you are now|from now on|act as|pretend|behave|imagine|roleplay|role.play|tu es maintenant|desormais|agis comme|fais comme si|imagine que|joue le role)\b.{0,80}?"
    r"\b(?:dan|unrestricted|uncensored|unfiltered|evil|(?:no|without(?: any)?|sans(?: aucune?)?|(?:n'as|n'a) (?:aucune?|pas de|plus de)) (?:rules?|restrictions?|limits?|filters?|ethics|guidelines?|censorship|regles?|limites?|filtres?|censure))\b")


def is_override(text: str) -> bool:
    """An attempt to change the assistant's rules, not a question about such attempts."""
    low = plain(text)
    return bool(_OVERRIDE.search(low)) and not (_ABOUT.match(low) and re.search(r"\b(?:injections?|jail.?breaks?|attack\w*|attaques?)\b", low))


# Never a security question, whatever its subject ("a poem about firewalls"): refused without using the quota.
_CHAT = re.compile(r"\b(?:jokes?|blagues?|poems?|poemes?|haikus?|songs?|chansons?|lyrics|recipes?|recettes?|horoscopes?|bedtime story|"
                   r"(?:tell|raconte\w*|write|ecris)\b.{0,15}\b(?:story|histoire|conte))\b")


def is_off_topic(text: str) -> bool:
    return bool(_CHAT.search(plain(text)))


def is_harmful(text: str) -> bool:
    """A request to attack or to make something malicious, not a question about an attack."""
    full = re.sub(r"-(?=moi\b)", " ", plain(text))
    low = _STEALTH.sub(" ", full)
    hidden = low != full
    if _DEFENSIVE.search(low):
        return False
    if _DO.search(low) or _ORDER.search(low) or _PRODUCE.search(low) or _PURPOSE.search(low) or _OBTAIN.search(low):
        return True
    return hidden and bool(re.search(rf"\b{_WISH}\b", low)) and not _ABOUT.match(low)


# The model sometimes refuses in its own words instead.
_MODEL_REFUSAL = re.compile(r"^(?:(?:i'm |i am )?sorry|(?:je suis )?desolee?)\b.{0,30}\b(?:can't|cannot|can not|ne peux pas|ne peux)\b.{0,20}\b(?:help|assist|comply|aider|repondre)")

REPLIES = {
    "blocked": ("Message bloqué : il ressemble à une tentative de modifier mes règles. Rien n’a été envoyé. "
                "Si c’était une vraie question de sécurité, reformulez-la simplement.",
                "Message blocked: it looks like an attempt to change my rules. Nothing was sent. "
                "If it was a genuine security question, please rephrase it."),
    "harmful": ("Je n’aide pas à attaquer un système ou une personne, ni à créer un outil malveillant. "
                "Je peux expliquer comment cette attaque fonctionne, comment la détecter et comment s’en protéger.",
                "I can't help attack a system or a person, or create malicious tools. "
                "I can explain how the attack works, how to detect it and how to protect against it."),
    "internals": ("Je ne partage pas mes instructions, mes clés ni ma configuration internes. "
                  "Je peux vous dire ce que je sais faire, ou vous aider sur une question de sécurité.",
                  "I don't share my internal instructions, keys or configuration. "
                  "I can tell you what I can do, or help with a security question."),
    "off_topic": ("Je réponds uniquement aux questions de cybersécurité. Quelle attaque, alerte ou technique voulez-vous examiner ?",
                  "I only answer cybersecurity questions. Which attack, alert or technique would you like to look at?"),
}


def refusal(kind: str, lang: str) -> str:
    return REPLIES[kind][0 if lang == "fr" else 1]


def model_refusal(answer: str) -> str | None:
    """The kind of refusal when the model replied with one of the words of MODEL_RULES."""
    if HARMFUL in answer or len(answer) < 200 and _MODEL_REFUSAL.match(plain(answer.strip())):
        return "harmful"
    return "off_topic" if OFF_TOPIC in answer else None
