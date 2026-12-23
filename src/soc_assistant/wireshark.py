"""Wireshark: reviewed display filters for well-known network attacks (no LLM).

A display filter selects packets. It cannot count or compare them, so a scan or a tunnel is
never proven by the filter alone: each scenario also says which statistics window to open and
which normal traffic looks the same. The user's text only chooses a scenario; it never enters
a filter. Every filter is run through tshark in tests/test_wireshark.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REFERENCE = "https://www.wireshark.org/docs/dfref/"
NAMED = re.compile(r"\b(wire?shark|t-?shark|pcap(ng)?s?|display filters?|filtres? d.affichage)\b", re.I)
SYN = "tcp.flags.syn == 1 && tcp.flags.ack == 0"


@dataclass(frozen=True)
class Scenario:
    key: str
    technique: str
    title: tuple[str, str]                          # (French, English), like every text below
    match: re.Pattern
    filters: tuple[tuple[str, tuple[str, str]], ...]    # (filter, what it shows)
    confirm: tuple[str, str]
    normal: tuple[str, str]


def _s(key, technique, title, match, filters, confirm, normal) -> Scenario:
    return Scenario(key, technique, title, re.compile(match, re.I), tuple(filters), confirm, normal)


# Order matters: the first scenario that matches the request wins, so precise names come first.
SCENARIOS = [
    _s("arp_spoofing", "T1557.002", ("Usurpation ARP", "ARP spoofing"),
       r"\barp\b.*(spoof|poison|usurp|empoison|cache)|(spoof|poison|usurp|empoison)\w*.*\barp\b|T1557\.002|man.in.the.middle|\bmitm\b|homme du milieu",
       [("arp.duplicate-address-detected",
         ("Une même adresse IP annoncée par deux adresses MAC", "One IP address claimed by two MAC addresses")),
        ("arp.opcode == 2 && arp.src.hw_mac != eth.src",
         ("Réponse ARP dont l’expéditeur ne correspond pas à la trame", "ARP reply whose sender differs from the frame")),
        ("arp.opcode == 2", ("Toutes les réponses ARP, pour repérer une répétition régulière",
                             "All ARP replies, to spot a steady repetition"))],
       ("Notez la MAC qui revendique l’IP de la passerelle et comparez-la à la vraie MAC du routeur.",
        "Note which MAC claims the gateway IP and compare it with the router's real MAC."),
       ("Redondance de routeurs (VRRP, HSRP), carte réseau remplacée, IP réattribuée par DHCP.",
        "Router redundancy (VRRP, HSRP), a replaced network card, an IP reassigned by DHCP.")),
    _s("dns_tunneling", "T1071.004", ("Tunnel DNS", "DNS tunneling"),
       r"\bdns\b.*(tun+el|exfil)|(tun+el|exfil)\w*.*\bdns\b|T1071\.004|iodine|dnscat",
       [("dns.flags.response == 0 && dns.qry.name.len > 50 && !mdns",
         ("Requêtes avec un nom très long", "Queries with a very long name")),
        ("dns.flags.response == 0 && dns.qry.type in {10, 16, 65399} && !mdns",
         ("Types souvent utilisés par les tunnels : NULL, TXT, PRIVATE", "Types tunnels often use: NULL, TXT, PRIVATE")),
        ("dns.flags.response == 1 && udp.length > 512 && !mdns",
         ("Réponses volumineuses", "Large answers"))],
       ("Statistics > DNS, puis cherchez de nombreux sous-domaines différents et illisibles d’un même domaine.",
        "Statistics > DNS, then look for many different, unreadable subdomains of one domain."),
       ("CDN, antivirus, SPF et DKIM (TXT). Un tunnel à noms courts, ou en DNS chiffré, échappe à ces filtres.",
        "CDNs, antivirus lookups, SPF and DKIM (TXT). A tunnel with short names, or over encrypted DNS, escapes these filters.")),
    _s("icmp_tunneling", "T1095", ("Tunnel ICMP", "ICMP tunneling"),
       r"\b(icmp|ping)\b.*(tun+el|exfil)|(tun+el|exfil)\w*.*\b(icmp|ping)\b|T1095|ping of death",
       [("icmp.type in {0, 8} && data.len > 64",
         ("Pings avec plus de données que la normale", "Pings carrying more data than usual"))],
       ("Lisez les données du paquet : un ping normal répète un motif fixe. Comparez aussi la demande et la réponse.",
        "Read the packet data: a normal ping repeats a fixed pattern. Compare the request and the reply too."),
       ("Tests de MTU et outils de supervision qui envoient de grands pings.",
        "MTU tests and monitoring tools that send large pings.")),
    _s("host_discovery", "T1018", ("Découverte de machines (balayage ARP ou ping)", "Host discovery (ARP or ping sweep)"),
       r"\b(arp|ping|icmp)\b.*(scan|sweep|balay)|(scan|sweep|balay)\w*.*\b(arp|ping|icmp)\b|T1018|host discovery|découverte (de|d.)\s*(machines?|h[ôo]tes?)|netdiscover",
       [("arp.opcode == 1 && eth.dst == ff:ff:ff:ff:ff:ff", ("Demandes ARP en diffusion", "Broadcast ARP requests")),
        ("icmp.type == 8", ("Demandes de ping", "Ping requests"))],
       ("Statistics > Endpoints : une seule source qui interroge des adresses qui se suivent en peu de temps.",
        "Statistics > Endpoints: one source asking for consecutive addresses in a short time."),
       ("Routeur, imprimante ou outil d’inventaire du réseau.", "A router, a printer or a network inventory tool.")),
    _s("syn_flood", "T1499.001", ("Inondation SYN et déni de service", "SYN flood and denial of service"),
       r"flood|inondation|\bd?dos\b|déni de service|denial of service|T149[89]|amplification",
       [(SYN, ("Demandes de connexion TCP", "TCP connection requests")),
        ("tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.analysis.retransmission",
         ("Réponses SYN-ACK répétées, sans confirmation du client", "Repeated SYN-ACKs the client never confirms")),
        ("udp.srcport in {53, 123, 389, 1900, 11211} && udp.length > 512",
         ("Grandes réponses UDP, signe possible d’amplification", "Large UDP answers, a possible sign of amplification"))],
       ("Statistics > I/O Graphs : un pic soudain vers une seule cible, avec très peu de connexions terminées.",
        "Statistics > I/O Graphs: a sudden peak towards one target, with very few completed connections."),
       ("Pic de visiteurs, test de charge, serveur en panne.", "A visitor peak, a load test, a server that is down.")),
    _s("port_scan", "T1046", ("Scan de ports", "Port scan"),
       r"\bscan|n?map\b|T1046|balayage|syn stealth|xmas",
       [(SYN, ("Tentatives de connexion TCP (scan SYN ou connect)", "TCP connection attempts (SYN or connect scan)")),
        ("tcp.flags in {0x000, 0x001, 0x029}", ("Scans NULL, FIN et XMAS", "NULL, FIN and XMAS scans")),
        ("tcp.flags.reset == 1 && tcp.flags.ack == 1", ("Refus renvoyés par les ports fermés", "Refusals from closed ports")),
        ("icmp.type == 3 && icmp.code == 3", ("Ports UDP fermés (scan UDP)", "Closed UDP ports (UDP scan)"))],
       ("Statistics > Conversations > TCP : une source, beaucoup de ports de destination, très peu de paquets chacun.",
        "Statistics > Conversations > TCP: one source, many destination ports, very few packets each."),
       ("Scanner de vulnérabilités autorisé, supervision, application qui réessaie.",
        "An authorised vulnerability scanner, monitoring, an application that retries.")),
    _s("rogue_dhcp", "T1557.003", ("Faux serveur DHCP ou épuisement DHCP", "Rogue DHCP server or DHCP starvation"),
       r"\bdhcp\b|T1557\.003",
       [("dhcp.option.dhcp in {2, 5}", ("Offres et confirmations DHCP : quel serveur répond ?",
                                        "DHCP offers and acknowledgements: which server answers?")),
        ("dhcp.option.dhcp == 1", ("Demandes DHCP : beaucoup de MAC différentes indiquent un épuisement",
                                   "DHCP discovers: many different MACs suggest starvation"))],
       ("Comparez « Server Identifier », « Router » et « DNS » dans l’offre avec votre serveur officiel.",
        "Compare Server Identifier, Router and DNS in the offer with your official server."),
       ("Deux serveurs DHCP légitimes, ou de nombreux postes allumés en même temps.",
        "Two legitimate DHCP servers, or many PCs switched on at once.")),
    _s("llmnr_poisoning", "T1557.001", ("Empoisonnement LLMNR ou NBT-NS (Responder)", "LLMNR or NBT-NS poisoning (Responder)"),
       r"llmnr|nbt-?ns|nbns|netbios|\bresponder\b|T1557\.001|ntlm",
       [("llmnr && dns.flags.response == 1", ("Réponses LLMNR", "LLMNR answers")),
        ("nbns.flags.response == 1", ("Réponses NetBIOS", "NetBIOS answers")),
        ("ntlmssp.messagetype == 3", ("Authentifications NTLM envoyées ensuite", "NTLM authentications sent afterwards"))],
       ("Une même machine qui répond pour plusieurs noms, puis reçoit une authentification NTLM, est très suspecte.",
        "One machine that answers for several names and then receives an NTLM authentication is very suspicious."),
       ("Un poste Windows qui répond pour son propre nom.", "A Windows PC answering for its own name.")),
    _s("kerberoasting", "T1558.003", ("Kerberoasting", "Kerberoasting"),
       r"kerbero|T1558",
       [("kerberos.msg_type == 13 && kerberos.etype == 23",
         ("Tickets de service chiffrés en RC4", "Service tickets encrypted with RC4"))],
       ("Un seul compte qui demande des tickets pour de nombreux services en peu de temps.",
        "One account asking for tickets to many services in a short time."),
       ("Anciens services qui n’acceptent que RC4.", "Older services that only support RC4.")),
    _s("smb_lateral", "T1021.002", ("Déplacement latéral SMB (PsExec, EternalBlue)", "SMB lateral movement (PsExec, EternalBlue)"),
       r"\bsmb|psexec|lat[ée]ral|eternal ?blue|ms17|T1021|T1210|wannacry",
       [(r'smb2.tree matches "(?i)(admin|[a-z])[$]$"', ("Accès aux partages d’administration", "Access to administrative shares")),
        (r'smb2.filename matches "(?i)[.](exe|dll|bat|ps1)$"', ("Fichiers exécutables ouverts ou copiés",
                                                                "Executable files opened or copied")),
        ("smb.trans2.cmd == 0x000e", ("Commande SMBv1 inhabituelle, associée à EternalBlue",
                                      "An unusual SMBv1 command associated with EternalBlue"))],
       ("Suivez l’écriture d’un fichier vers ADMIN$, puis la création d’un service (filtre svcctl).",
        "Follow a file written to ADMIN$, then a service being created (filter svcctl)."),
       ("Administrateurs, déploiement de logiciels. SMB3 chiffré masque ces champs.",
        "Administrators and software deployment. Encrypted SMB3 hides these fields.")),
    _s("wifi_deauth", "T1498", ("Désauthentification Wi-Fi", "Wi-Fi deauthentication"),
       r"d[ée]-?auth|wi-?fi|evil twin|aireplay",
       [("wlan.fc.type_subtype in {0x000a, 0x000c}", ("Trames de déconnexion Wi-Fi", "Wi-Fi disconnection frames"))],
       ("Une rafale de trames vers un client ou vers la diffusion. La capture doit être faite en mode moniteur.",
        "A burst of frames to one client or to broadcast. The capture must be made in monitor mode."),
       ("Quelques trames isolées quand un appareil change de point d’accès.",
        "A few isolated frames when a device changes access point.")),
    _s("web_attack", "T1190", ("Attaque web (SQLi, XSS, traversée, Log4Shell)", "Web attack (SQLi, XSS, traversal, Log4Shell)"),
       r"sql ?i|injection|\bxss\b|travers|log4|T1190|(attaques?|attacks?) web|web (attack|shell)|sqlmap|nikto",
       [(r'http.request.uri matches "(?i)(union.{1,20}select|[.][.](/|%2f)|(<|%3c)script|/etc/passwd|jndi:|(%27|\x27)([+]|%20)*or)"',
         ("Motifs d’attaque dans l’adresse", "Attack patterns in the address")),
        (r'http.user_agent matches "(?i)(sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|hydra|jndi:)"',
         ("Outils d’attaque qui s’annoncent", "Attack tools that announce themselves"))],
       ("Clic droit > Follow > HTTP Stream : la réponse montre si l’attaque a donné quelque chose.",
        "Right-click > Follow > HTTP Stream: the answer shows whether the attack returned anything."),
       ("Scanner autorisé. En HTTPS, rien n’est visible sans les clés ; le corps des POST n’est pas couvert.",
        "An authorised scanner. Over HTTPS nothing is visible without the keys; POST bodies are not covered.")),
    _s("cleartext", "T1040", ("Identifiants en clair", "Clear-text credentials"),
       r"en clair|clear.?text|plain.?text|sniff|T1040|(identifiants|credentials|telnet)",
       [('ftp.request.command in {"USER", "PASS"}', ("Identifiants FTP", "FTP credentials")),
        ("http.authbasic", ("Authentification HTTP Basic", "HTTP Basic authentication")),
        ('http.request.method == "POST" && http contains "pass"', ("Formulaires web avec mot de passe", "Web forms with a password")),
        ("telnet.data", ("Sessions Telnet", "Telnet sessions"))],
       ("Tools > Credentials. Ne collez jamais ces valeurs dans le chat ; changez les mots de passe exposés.",
        "Tools > Credentials. Never paste these values into the chat; change exposed passwords."),
       ("Anciens équipements. C’est une faiblesse même sans attaquant.", "Old devices. It is a weakness even with no attacker.")),
    _s("brute_force", "T1110", ("Force brute (SSH, FTP, RDP, SMB, web)", "Brute force (SSH, FTP, RDP, SMB, web)"),
       r"brute|T1110|hydra|spray|password guess",
       [(SYN + " && tcp.dstport in {21, 22, 23, 445, 3389}",
         ("Nouvelles connexions vers les services de connexion", "New connections to login services")),
        ("ftp.response.code == 530 || http.response.code == 401",
         ("Refus FTP et web", "FTP and web refusals")),
        ("smb2.nt_status == 0xc000006d || kerberos.error_code == 24",
         ("Refus Windows (SMB, Kerberos)", "Windows refusals (SMB, Kerberos)"))],
       ("Statistics > Conversations : beaucoup de connexions courtes de même taille. Une plus longue peut être le succès.",
        "Statistics > Conversations: many short connections of equal size. A longer one may be the success."),
       ("Script avec un ancien mot de passe. SSH et RDP sont chiffrés : l’échec lui-même n’est pas visible.",
        "A script with an old password. SSH and RDP are encrypted: the failure itself is not visible.")),
    _s("exfiltration", "T1048", ("Exfiltration de données", "Data exfiltration"),
       r"exfil|vol de donn|fuite|data (theft|leak)|T1048|T1041",
       [('ftp.request.command == "STOR"', ("Fichiers envoyés en FTP", "Files sent by FTP")),
        ('http.request.method in {"POST", "PUT"} && http.content_length > 1000000',
         ("Gros envois en HTTP", "Large HTTP uploads"))],
       ("Statistics > Conversations, triez par octets envoyés vers l’extérieur. Cela marche aussi pour HTTPS.",
        "Statistics > Conversations, sort by bytes sent outside. This also works for HTTPS."),
       ("Sauvegarde en ligne, visioconférence, envoi de photos.", "Online backup, video calls, photo uploads.")),
    _s("beaconing", "T1071.001", ("Balise C2 (malware)", "C2 beaconing (malware)"),
       r"beacon|\bc2\b|\bc&c\b|command.and.control|balise|botnet|malware|cobalt|T1071|cheval de troie|trojan",
       [("tls.handshake.type == 1", ("Débuts de connexion TLS : lisez le nom du serveur", "TLS connection starts: read the server name")),
        ("http.request && !http.user_agent", ("Requêtes web sans navigateur annoncé", "Web requests with no browser announced")),
        (r'http.host matches "^[0-9.]+(:[0-9]+)?$"', ("Requêtes web vers une IP au lieu d’un nom", "Web requests to an IP instead of a name"))],
       ("Filtrez une destination, puis View > Time Display Format > Since Previous Displayed Packet : un intervalle régulier est suspect.",
        "Filter one destination, then View > Time Display Format > Since Previous Displayed Packet: a regular interval is suspicious."),
       ("Mises à jour, messagerie, supervision : beaucoup de logiciels légitimes sont réguliers.",
        "Updates, messaging, monitoring: many legitimate programs are regular.")),
]


def choose(text: str) -> Scenario | None:
    return next((s for s in SCENARIOS if s.match.search(text)), None)
