# core/shell.py
"""
WOMA Embedded Shell — exécute les PoC directement dans le terminal WOMA.

Objectif : rendre l'opérateur totalement autonome — copier-coller les
commandes de vérification manuelle du rapport (ou lancer un diagnostic
réseau/cybersécurité classique) sans dépendre d'un shell externe.

Deux familles de commandes, avec deux modèles de sécurité différents et
CLAIREMENT distingués :

  1. Émulées en Python PUR (curl, grep, head, tail, wc, base64, sort, uniq,
     cat, nslookup, dig, whois) — AUCUNE exécution de binaire système,
     donc AUCUNE surface d'injection de commande vers l'OS hôte. nslookup/
     dig/whois réutilisent les mêmes résolveurs DNS-over-HTTPS et WHOIS que
     core/domain_recon.py — pas de nouvelle dépendance, pas de résultat
     inventé (une résolution DNS qui échoue reste honnêtement vide).

  2. VRAIS binaires OS (ping, traceroute/tracert) — seules commandes de ce
     fichier à quitter l'émulation pure Python, car ICMP ne peut pas être
     reproduit en Python pur sans privilèges root/administrateur. Protégées
     par : liste d'arguments stricte (jamais shell=True/interpolation de
     chaîne — immunise contre l'injection shell classique), cible validée
     par un motif hostname/IP strict AVANT tout appel subprocess (défense
     en profondeur), indicateurs FIGÉS non modifiables par l'opérateur
     (nombre de paquets/sauts borné — jamais de flags arbitraires qui
     permettraient un flood ping ou un usage détourné en DoS).

     ⚠️ ICMP ne peut PAS être routé à travers le proxy SOCKS de WOMA (Tor
     ne relaie que TCP/UDP applicatif, jamais ICMP) — contrairement à tout
     le reste de l'outil, ping/traceroute exposent l'IP RÉELLE de
     l'opérateur à la cible. Un avertissement est inclus dans CHAQUE sortie,
     jamais silencieux.
"""

import re
import shlex
import base64 as _b64
import time
import asyncio
import ipaddress
import platform
from urllib.parse import quote, urlparse

try:
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None

_IS_WINDOWS = platform.system() == 'Windows'


class ShellError(Exception):
    """Erreur d'exécution du shell embarqué (message destiné à l'utilisateur)."""


# Jars de cookies persistants entre appels (clé = nom de fichier passé à -c / -b)
_COOKIE_JARS = {}

# Flags curl qui consomment l'argument suivant
_CURL_VALUE_FLAGS = {
    '-X', '--request', '-d', '--data', '--data-raw', '--data-binary',
    '--data-urlencode', '-H', '--header', '-A', '--user-agent', '-e',
    '--referer', '-b', '--cookie', '-c', '--cookie-jar', '-o', '--output',
    '-w', '--write-out', '-u', '--user', '-m', '--max-time', '--connect-timeout',
    '-F', '--form', '--url', '-x', '--proxy',
}

_DEFAULT_UA = 'curl/8.5.0 (WOMA embedded)'


# --------------------------------------------------------------------------- #
#  Émulateur curl
# --------------------------------------------------------------------------- #
class _Curl:
    def __init__(self, argv):
        self.argv = argv
        self.url = None
        self.method = None
        self.headers = {}
        self.data_parts = []
        self.form_parts = []           # (name, value, is_file)
        self.head_only = False
        self.include_headers = False
        self.follow = False
        self.as_get = False            # -G
        self.insecure = False
        self.output_file = None
        self.write_out = None
        self.basic_auth = None         # (user, pass)
        self.cookie_send = {}          # cookies inline à envoyer
        self.cookie_load_file = None   # -b <fichier>
        self.cookie_save_file = None   # -c <fichier>
        self.timeout = 20.0
        self.user_agent = _DEFAULT_UA
        self._parse()

    def _parse(self):
        i = 0
        argv = self.argv
        while i < len(argv):
            tok = argv[i]
            takes = tok in _CURL_VALUE_FLAGS
            val = argv[i + 1] if (takes and i + 1 < len(argv)) else None

            if tok in ('-I', '--head'):
                self.head_only = True
            elif tok in ('-i', '--include'):
                self.include_headers = True
            elif tok in ('-s', '--silent', '-sS', '-Ss', '--show-error', '-#', '--progress-bar'):
                pass  # bruit de progression : ignoré
            elif tok in ('-L', '--location'):
                self.follow = True
            elif tok in ('-G', '--get'):
                self.as_get = True
            elif tok in ('-k', '--insecure'):
                self.insecure = True
            elif tok in ('-X', '--request'):
                self.method = (val or 'GET').upper()
            elif tok in ('-d', '--data', '--data-raw', '--data-binary'):
                self.data_parts.append(val or '')
            elif tok == '--data-urlencode':
                self.data_parts.append(self._urlencode_data(val or ''))
            elif tok in ('-H', '--header'):
                if val and ':' in val:
                    k, v = val.split(':', 1)
                    self.headers[k.strip()] = v.strip()
            elif tok in ('-A', '--user-agent'):
                self.user_agent = val or _DEFAULT_UA
            elif tok in ('-e', '--referer'):
                self.headers['Referer'] = val or ''
            elif tok in ('-b', '--cookie'):
                if val and '=' in val and '\n' not in val and '/' not in val.split('=')[0]:
                    for pair in val.split(';'):
                        if '=' in pair:
                            ck, cv = pair.split('=', 1)
                            self.cookie_send[ck.strip()] = cv.strip()
                else:
                    self.cookie_load_file = val
            elif tok in ('-c', '--cookie-jar'):
                self.cookie_save_file = val
            elif tok in ('-o', '--output'):
                self.output_file = val
            elif tok in ('-w', '--write-out'):
                self.write_out = val
            elif tok in ('-u', '--user'):
                if val:
                    u, _, p = val.partition(':')
                    self.basic_auth = (u, p)
            elif tok in ('-m', '--max-time', '--connect-timeout'):
                try:
                    self.timeout = float(val)
                except (TypeError, ValueError):
                    pass
            elif tok in ('-F', '--form'):
                if val and '=' in val:
                    name, _, fval = val.partition('=')
                    is_file = fval.startswith('@')
                    self.form_parts.append((name, fval[1:] if is_file else fval, is_file))
            elif tok in ('-x', '--proxy'):
                self.headers.setdefault('_proxy', val or '')  # noté mais non appliqué
            elif tok == '--url':
                self.url = val
            elif tok.startswith('-') and tok != '-':
                # Flags combinés courts type -sI, -sL, -kI …
                if re.fullmatch(r'-[a-zA-Z]{2,}', tok):
                    for ch in tok[1:]:
                        f = '-' + ch
                        if f in ('-I',):
                            self.head_only = True
                        elif f in ('-i',):
                            self.include_headers = True
                        elif f in ('-L',):
                            self.follow = True
                        elif f in ('-G',):
                            self.as_get = True
                        elif f in ('-k',):
                            self.insecure = True
                        # -s et autres : ignorés
                # sinon flag inconnu : ignoré silencieusement
            else:
                if self.url is None:
                    self.url = tok
            i += 2 if takes else 1

        if not self.url:
            raise ShellError("curl : aucune URL fournie.")
        if '://' not in self.url:
            self.url = 'http://' + self.url

        # Détermination de la méthode
        if self.head_only:
            self.method = 'HEAD'
        elif self.method is None:
            self.method = 'POST' if (self.data_parts or self.form_parts) and not self.as_get else 'GET'

    @staticmethod
    def _urlencode_data(item):
        if '=' in item:
            name, _, value = item.partition('=')
            return f"{name}={quote(value, safe='')}"
        return quote(item, safe='')

    async def run(self):
        if aiohttp is None:
            raise ShellError("aiohttp n'est pas installé (pip install aiohttp).")

        body = '&'.join([p for p in self.data_parts if p]) if self.data_parts else None
        url = self.url
        if self.as_get and body:
            sep = '&' if '?' in url else '?'
            url = f"{url}{sep}{body}"
            body = None

        req_headers = {'User-Agent': self.user_agent}
        for k, v in self.headers.items():
            if not k.startswith('_'):
                req_headers[k] = v
        if body is not None and not any(k.lower() == 'content-type' for k in req_headers):
            req_headers['Content-Type'] = 'application/x-www-form-urlencoded'

        auth = aiohttp.BasicAuth(*self.basic_auth) if self.basic_auth else None

        # Formulaire multipart (-F)
        form_data = None
        if self.form_parts:
            form_data = aiohttp.FormData()
            for name, value, is_file in self.form_parts:
                if is_file:
                    import os
                    if os.path.isfile(value):
                        with open(value, 'rb') as fh:
                            form_data.add_field(name, fh.read(),
                                                filename=os.path.basename(value))
                    else:
                        form_data.add_field(name, value, filename=value)
                else:
                    form_data.add_field(name, value)

        # Cookies
        jar = aiohttp.CookieJar(unsafe=True)
        if self.cookie_load_file and self.cookie_load_file in _COOKIE_JARS:
            try:
                jar.update_cookies(_COOKIE_JARS[self.cookie_load_file])
            except Exception:
                pass

        connector = aiohttp.TCPConnector(ssl=False) if self.insecure else None
        timeout = aiohttp.ClientTimeout(total=self.timeout)

        t0 = time.perf_counter()
        try:
            async with aiohttp.ClientSession(cookie_jar=jar, timeout=timeout,
                                             connector=connector) as sess:
                async with sess.request(
                    self.method, url,
                    data=(form_data if form_data is not None else body),
                    headers=req_headers, auth=auth,
                    allow_redirects=self.follow,
                ) as resp:
                    raw = await resp.read()
                    elapsed = time.perf_counter() - t0
                    status = resp.status
                    reason = resp.reason or ''
                    http_ver = f"HTTP/{resp.version.major}.{resp.version.minor}" if resp.version else "HTTP/1.1"
                    resp_headers = list(resp.headers.items())
                    ctype = resp.headers.get('Content-Type', '')
                    final_url = str(resp.url)

                    # Persister les cookies (-c)
                    if self.cookie_save_file:
                        _COOKIE_JARS[self.cookie_save_file] = {c.key: c.value for c in jar}
        except aiohttp.ClientSSLError as e:
            raise ShellError(f"curl : erreur TLS ({e}). Réessayez avec -k pour ignorer la vérification du certificat.")
        except aiohttp.ClientConnectorError as e:
            raise ShellError(f"curl : connexion impossible à {url} ({e}).")
        except Exception as e:
            raise ShellError(f"curl : {type(e).__name__} — {e}")

        # Corps décodé
        try:
            body_text = raw.decode('utf-8', errors='replace')
        except Exception:
            body_text = repr(raw)

        out_lines = []
        if self.head_only or self.include_headers:
            out_lines.append(f"{http_ver} {status} {reason}".rstrip())
            for k, v in resp_headers:
                out_lines.append(f"{k}: {v}")
            if self.include_headers and not self.head_only:
                out_lines.append("")

        if not self.head_only:
            if self.output_file in (None,) or self.output_file not in ('/dev/null', 'NUL', 'nul'):
                if self.output_file is None:
                    out_lines.extend(body_text.split('\n'))
                # -o <fichier> (autre que /dev/null) : corps écarté de la sortie terminal
            # -o /dev/null : corps supprimé

        text = '\n'.join(out_lines)

        # -w / --write-out
        if self.write_out:
            wo = (self.write_out
                  .replace('%{http_code}', str(status))
                  .replace('%{time_total}', f"{elapsed:.3f}")
                  .replace('%{size_download}', str(len(raw)))
                  .replace('%{content_type}', ctype)
                  .replace('%{url_effective}', final_url)
                  .replace('\\n', '\n').replace('\\t', '\t'))
            text = (text + ('\n' if text and not text.endswith('\n') else '') + wo) if text else wo

        return text


# --------------------------------------------------------------------------- #
#  Étages de pipe (filtres texte)
# --------------------------------------------------------------------------- #
def _split_short_flags(tokens):
    """Sépare -iE en -i -E ; sépare -n5 → -n 5. Retourne (flags_set, chars, rest)."""
    flags = set()
    rest = []
    for t in tokens:
        if t.startswith('-') and len(t) > 1 and not t[1:].isdigit() and t != '--':
            for ch in t[1:]:
                flags.add(ch)
        else:
            rest.append(t)
    return flags, rest


def _grep(text, args):
    flags, rest = _split_short_flags(args)
    if not rest:
        raise ShellError("grep : motif manquant.")
    pattern = rest[0]
    reflags = re.IGNORECASE if 'i' in flags else 0
    try:
        rx = re.compile(pattern, reflags)
    except re.error as e:
        raise ShellError(f"grep : motif invalide ({e}).")
    invert = 'v' in flags
    only = 'o' in flags
    count = 'c' in flags
    numbered = 'n' in flags

    out = []
    n_match = 0
    for idx, line in enumerate(text.split('\n'), 1):
        found = rx.findall(line)
        hit = bool(rx.search(line))
        if invert:
            if not hit:
                out.append(f"{idx}:{line}" if numbered else line)
                n_match += 1
            continue
        if hit:
            n_match += 1
            if only:
                for m in found:
                    m = m if isinstance(m, str) else (m[0] if m else '')
                    out.append(m)
            else:
                out.append(f"{idx}:{line}" if numbered else line)
    if count:
        return str(n_match)
    return '\n'.join(out)


def _head(text, args):
    _, rest = _split_short_flags(args)
    n = 10
    for a in args:
        if a.isdigit():
            n = int(a)
        elif a.startswith('-') and a[1:].isdigit():
            n = int(a[1:])
    lines = text.split('\n')
    return '\n'.join(lines[:n])


def _tail(text, args):
    n = 10
    for a in args:
        if a.isdigit():
            n = int(a)
        elif a.startswith('-') and a[1:].isdigit():
            n = int(a[1:])
    lines = text.split('\n')
    return '\n'.join(lines[-n:])


def _wc(text, args):
    flags, _ = _split_short_flags(args)
    lines = text.split('\n')
    if 'l' in flags:
        return str(len(lines))
    if 'c' in flags:
        return str(len(text))
    if 'w' in flags:
        return str(len(text.split()))
    return f"{len(lines)} {len(text.split())} {len(text)}"


def _base64(text, args):
    flags, _ = _split_short_flags(args)
    payload = text.strip().replace('\n', '')
    try:
        if 'd' in flags:
            missing = len(payload) % 4
            if missing:
                payload += '=' * (4 - missing)
            return _b64.b64decode(payload).decode('utf-8', errors='replace')
        return _b64.b64encode(text.encode('utf-8')).decode('ascii')
    except Exception as e:
        raise ShellError(f"base64 : {e}")


def _sort(text, args):
    flags, _ = _split_short_flags(args)
    lines = [l for l in text.split('\n')]
    lines.sort(reverse=('r' in flags))
    return '\n'.join(lines)


def _uniq(text, args):
    flags, _ = _split_short_flags(args)
    counting = 'c' in flags
    out = []
    prev = object()
    cnt = 0
    for line in text.split('\n'):
        if line == prev:
            cnt += 1
        else:
            if prev is not (object()) and cnt:
                out.append(f"{cnt:>7} {prev}" if counting else prev)
            prev = line
            cnt = 1
    if cnt:
        out.append(f"{cnt:>7} {prev}" if counting else prev)
    return '\n'.join(out)


def _cat(text, args):
    return text


_FILTERS = {
    'grep': _grep, 'head': _head, 'tail': _tail, 'wc': _wc,
    'base64': _base64, 'sort': _sort, 'uniq': _uniq, 'cat': _cat,
}

# Binaires externes non émulés → on pointe vers l'équivalent WOMA
_EXTERNAL_HINTS = {
    'sqlmap': "Utilisez le moteur intégré : kra exploit-sqli \"<url>?id=1\" --dump",
    'nmap': "Utilisez : kra exploit-port <host> <port>  (détection service/version)",
    'hydra': "Le brute-force n'est pas embarqué ; lancez hydra depuis un vrai shell.",
    'nikto': "Utilisez un scan WOMA : kra run <url>  ou  kra scan <url>",
    'searchsploit': "Recherche de CVE : consultez la version fuitée dans les en-têtes (curl -I).",
    'wget': "Utilisez curl (émulé) : curl -s <url>",
}


# --------------------------------------------------------------------------- #
#  Diagnostics réseau — nslookup / dig / whois : émulés en Python PUR
#  (réutilisent core/domain_recon.py, aucun binaire OS invoqué)
# --------------------------------------------------------------------------- #
async def _run_nslookup(args):
    if not args:
        raise ShellError("nslookup : nom d'hôte manquant.")
    host = args[0].strip()
    from core.domain_recon import _doh_query
    async with aiohttp.ClientSession() as session:
        a = await _doh_query(session, host, 'A')
        aaaa = await _doh_query(session, host, 'AAAA')
    lines = ["Serveur : dns.google (DNS-over-HTTPS, chiffré)", "", f"Nom :\t{host}"]
    for ip in a:
        lines.append(f"Adresse :\t{ip}")
    for ip in aaaa:
        lines.append(f"Adresse IPv6 :\t{ip}")
    if not a and not aaaa:
        lines.append("** Aucun enregistrement A/AAAA trouvé (domaine inexistant ou sans résolution IPv4/IPv6)")
    return '\n'.join(lines)


async def _run_dig(args):
    if not args:
        raise ShellError("dig : nom d'hôte manquant.")
    host = args[0].strip()
    rtype = (args[1].upper() if len(args) > 1 else 'A')
    from core.domain_recon import _doh_query
    async with aiohttp.ClientSession() as session:
        answers = await _doh_query(session, host, rtype)
    lines = [
        f"; <<>> WOMA dig (via DNS-over-HTTPS) <<>> {host} {rtype}",
        ";; QUESTION SECTION:",
        f";{host}.\t\t\tIN\t{rtype}",
        "",
        ";; ANSWER SECTION:",
    ]
    if answers:
        lines += [f"{host}.\t\tIN\t{rtype}\t{val}" for val in answers]
    else:
        lines.append(";; Aucune réponse (pas d'enregistrement de ce type)")
    return '\n'.join(lines)


async def _run_whois(args):
    if not args:
        raise ShellError("whois : domaine manquant.")
    domain = args[0].strip().replace('https://', '').replace('http://', '').split('/')[0]
    from core.domain_recon import DomainInfoGatherer
    data = await asyncio.to_thread(DomainInfoGatherer()._whois_raw, domain)
    if not data:
        return f"Aucune donnée WHOIS trouvée pour {domain} (TLD non supporté, ou serveur WHOIS injoignable)."
    lines = [f"Domaine : {domain}"]
    for key, val in data.items():
        if not val:
            continue
        lines.append(f"{key} : {', '.join(val) if isinstance(val, list) else val}")
    return '\n'.join(lines)


# --------------------------------------------------------------------------- #
#  openssl s_client / x509 — ÉMULÉS en Python pur (module ssl + cryptography,
#  déjà des dépendances de WOMA — aucun binaire openssl requis). Couvre l'usage
#  le plus courant en audit : récupérer le certificat TLS d'un hôte et en lire
#  les dates/émetteur/sujet — exactement l'équivalent de :
#    openssl s_client -connect host:443 -servername host \
#      | openssl x509 -noout -dates -issuer
# --------------------------------------------------------------------------- #

async def _run_openssl(args):
    """Producteur : seul `s_client` est émulé (récupération du certificat).
    Les autres sous-commandes openssl (genrsa, req, enc...) ne le sont pas —
    WOMA n'est pas un outil de cryptographie générale, seulement d'audit."""
    if not args or args[0] != 's_client':
        raise ShellError(
            "openssl : seule la sous-commande « s_client » est émulée (récupération "
            "du certificat TLS d'un hôte).\n"
            "Usage : openssl s_client -connect <hôte>:<port> -servername <hôte>"
        )
    rest = args[1:]
    connect = None
    servername = None
    i = 0
    while i < len(rest):
        if rest[i] == '-connect' and i + 1 < len(rest):
            connect = rest[i + 1]; i += 2
        elif rest[i] == '-servername' and i + 1 < len(rest):
            servername = rest[i + 1]; i += 2
        else:
            i += 1
    if not connect:
        raise ShellError("openssl s_client : -connect <hôte>:<port> requis.")

    if ':' in connect:
        host, port_s = connect.rsplit(':', 1)
        try:
            port = int(port_s)
        except ValueError:
            raise ShellError(f"openssl s_client : port invalide dans -connect « {connect} ».")
    else:
        host, port = connect, 443
    host = _validate_host_target(host)
    # -servername alimente directement l'API Python ssl.wrap_socket (jamais un
    # subprocess/shell — pas d'injection OS possible ici), mais une valeur de
    # SNI est par définition toujours un nom d'hôte : la valider structurellement
    # au même titre que -connect évite d'envoyer une chaîne absurde au serveur
    # distant et reste cohérent avec le reste du fichier (aucune valeur externe
    # n'atteint une API réseau sans validation, même quand l'API visée n'est
    # pas elle-même vulnérable à l'injection).
    servername = _validate_host_target(servername) if servername else host

    def _fetch_cert():
        import socket as _socket
        import ssl as _ssl
        ctx = _ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE   # audit du certificat lui-même, pas validation de chaîne
        with _socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=servername) as ssock:
                der = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                version = ssock.version()
        return _ssl.DER_cert_to_PEM_cert(der), cipher, version

    try:
        pem, cipher, version = await asyncio.to_thread(_fetch_cert)
    except Exception as e:
        raise ShellError(f"openssl s_client : connexion TLS à {host}:{port} impossible ({e}).")

    header = (
        f"CONNECTED (émulation Python pure — module ssl, aucun binaire openssl requis)\n"
        f"Protocole : {version}   Cipher : {cipher[0] if cipher else '?'}\n"
    )
    return header + pem


def _filter_openssl(text, args):
    """Filtre : seul `x509 -noout ...` est émulé — parse le bloc PEM produit
    par l'étage précédent (openssl s_client) via la bibliothèque cryptography."""
    if not args or args[0] != 'x509':
        raise ShellError(
            "openssl (filtre) : seule la sous-commande « x509 » est émulée.\n"
            "Usage : ... | openssl x509 -noout -dates -issuer -subject -fingerprint -serial"
        )
    flags = set(args[1:])
    m = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', text, re.DOTALL)
    if not m:
        raise ShellError(
            "openssl x509 : aucun certificat PEM trouvé en entrée — "
            "pipez d'abord « openssl s_client -connect hôte:443 -servername hôte »."
        )
    try:
        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives import hashes as _hashes
        cert = _x509.load_pem_x509_certificate(m.group(0).encode())
    except Exception as e:
        raise ShellError(f"openssl x509 : certificat illisible ({e}).")

    def _fmt(dt):
        return dt.strftime('%b %d %H:%M:%S %Y GMT')

    not_before = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before
    not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after

    lines = []
    if '-subject' in flags:
        lines.append(f"subject={cert.subject.rfc4514_string()}")
    if '-issuer' in flags:
        lines.append(f"issuer={cert.issuer.rfc4514_string()}")
    if '-dates' in flags or '-startdate' in flags:
        lines.append(f"notBefore={_fmt(not_before)}")
    if '-dates' in flags or '-enddate' in flags:
        lines.append(f"notAfter={_fmt(not_after)}")
    if '-serial' in flags:
        lines.append(f"serial={cert.serial_number:X}")
    if '-fingerprint' in flags:
        fp = cert.fingerprint(_hashes.SHA1()).hex(':').upper()
        lines.append(f"SHA1 Fingerprint={fp}")
    if not lines:
        # Aucun flag reconnu : résumé par défaut (équivalent -subject -issuer -dates)
        lines = [
            f"subject={cert.subject.rfc4514_string()}",
            f"issuer={cert.issuer.rfc4514_string()}",
            f"notBefore={_fmt(not_before)}",
            f"notAfter={_fmt(not_after)}",
        ]
    return '\n'.join(lines)


_FILTERS['openssl'] = _filter_openssl


# --------------------------------------------------------------------------- #
#  Analyse TLS NATIVE — aucun binaire externe orchestré.
#  Moteur : la bibliothèque Python sslyze (déjà dépendance du projet) pour les
#  vulnérabilités et le certificat, + handshakes directs du module `ssl` pour
#  les versions de protocole. WOMA réalise lui-même l'audit TLS : versions,
#  Heartbleed / ROBOT / CCS Injection / CRIME / renégociation, et certificat
#  avec validation de chaîne contre les magasins de confiance.
# --------------------------------------------------------------------------- #

# Versions testées par handshake direct. L'OpenSSL moderne du module ssl ne
# peut pas offrir SSLv2/SSLv3 côté client : ils ne sont donc pas listés ici
# (une réactivation serveur de ces protocoles est de toute façon aujourd'hui
# détectée par l'échec de négociation de toutes les versions récentes).
_TLS_PROTO_VERSIONS = [
    ("TLS 1.0", "TLSv1",   True),
    ("TLS 1.1", "TLSv1_1", True),
    ("TLS 1.2", "TLSv1_2", False),
    ("TLS 1.3", "TLSv1_3", False),
]


def _tls_proto_supported(host, port, version_name):
    """Force un handshake sur UNE seule version TLS. Retourne True si le serveur
    l'accepte, False s'il la refuse, None si l'OpenSSL local ne la gère pas."""
    import ssl as _ssl
    import socket as _socket
    version = getattr(_ssl.TLSVersion, version_name, None)
    if version is None:
        return None
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE   # on audite la négociation, pas la chaîne
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return None
    try:
        with _socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (_ssl.SSLError, OSError):
        return False


def _native_cert_info(host, port):
    """Récupère le certificat serveur et teste sa chaîne de confiance via le
    module ssl uniquement (repli quand sslyze est filtré par un WAF/anti-scanner).
    Retourne (cert_cryptography, est_de_confiance) ou lève une exception réseau."""
    import ssl as _ssl
    import socket as _socket
    from cryptography import x509 as _x509
    # 1) Récupération du certificat présenté (sans validation de chaîne)
    ctx = _ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    with _socket.create_connection((host, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    cert = _x509.load_der_x509_certificate(der)
    # 2) Test de confiance : une seconde poignée de main avec validation complète
    #    (magasin de certificats du système). Succès = chaîne de confiance valide.
    trusted = False
    try:
        vctx = _ssl.create_default_context()
        with _socket.create_connection((host, port), timeout=8) as sock:
            with vctx.wrap_socket(sock, server_hostname=host):
                trusted = True
    except Exception:
        trusted = False
    return cert, trusted


def _cert_lines(cert, trust_label):
    """Formate la section « Certificat » à partir d'un objet cryptography."""
    not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after
    return [
        f"  Sujet     : {cert.subject.rfc4514_string()}",
        f"  Émetteur  : {cert.issuer.rfc4514_string()}",
        f"  Expire le : {not_after.strftime('%Y-%m-%d %H:%M UTC')}",
        f"  Confiance : {trust_label}",
    ]


def _native_tls_scan(host, port):
    """Audit TLS complet en Python pur (sslyze + module ssl). Fonction bloquante,
    appelée via asyncio.to_thread par _run_testssl pour ne pas bloquer la boucle."""
    import warnings
    with warnings.catch_warnings():
        # Masque les DeprecationWarning (TLSv1 côté ssl, sérial de certificat
        # côté cryptography) : ce sont des avertissements de bibliothèque, pas
        # des résultats d'audit — ils n'ont rien à faire dans la sortie.
        warnings.simplefilter("ignore")
        from sslyze import (
            Scanner, ServerScanRequest, ServerNetworkLocation, ScanCommand,
            ServerScanStatusEnum, ScanCommandAttemptStatusEnum, RobotScanResultEnum,
        )

        lines = [
            "Analyse TLS native (sslyze + module ssl — aucun binaire externe)",
            f"Cible : {host}:{port}",
            "",
            "-- Protocoles --",
        ]
        for label, version_name, obsolete in _TLS_PROTO_VERSIONS:
            sup = _tls_proto_supported(host, port, version_name)
            if sup is None:
                txt = "non testable (OpenSSL local)"
            elif sup:
                txt = "SUPPORTÉ" + ("   [obsolète]" if obsolete else "")
            else:
                txt = "non supporté"
            lines.append(f"  {label:9}: {txt}")

        request = ServerScanRequest(
            server_location=ServerNetworkLocation(hostname=host, port=port),
            scan_commands={
                ScanCommand.HEARTBLEED, ScanCommand.ROBOT,
                ScanCommand.OPENSSL_CCS_INJECTION, ScanCommand.TLS_COMPRESSION,
                ScanCommand.TLS_FALLBACK_SCSV, ScanCommand.SESSION_RENEGOTIATION,
                ScanCommand.CERTIFICATE_INFO,
            },
        )
        scanner = Scanner()
        scanner.queue_scans([request])
        result = next(iter(scanner.get_results()))
        if result.scan_status != ServerScanStatusEnum.COMPLETED:
            # Les sondes profondes de sslyze n'ont pas pu s'exécuter. Cause la
            # plus fréquente : la cible est derrière un WAF/CDN (Cloudflare…) qui
            # laisse passer une connexion « navigateur » mais coupe l'empreinte
            # TLS d'un scanner. On dégrade proprement : protocoles déjà obtenus
            # par handshake direct, + certificat récupéré nativement.
            lines.append("")
            lines.append("-- Vulnérabilités --")
            lines.append("  Sondes approfondies non exécutées : la cible a refusé la")
            lines.append("  connexion du moteur d'analyse (WAF/CDN anti-scanner probable).")
            lines.append("")
            lines.append("-- Certificat --")
            try:
                cert, trusted = _native_cert_info(host, port)
                label = ("chaîne valide (magasin système)" if trusted
                         else "chaîne NON validée par le magasin système")
                lines.extend(_cert_lines(cert, label))
            except Exception as exc:
                lines.append(f"  (certificat non récupéré : {exc})")
            return "\n".join(lines)

        r = result.scan_result
        DONE = ScanCommandAttemptStatusEnum.COMPLETED
        lines.append("")
        lines.append("-- Vulnérabilités --")

        def _row(attempt, label, fn):
            if attempt.status != DONE or attempt.result is None:
                lines.append(f"  {label:34}: non testé")
            else:
                lines.append(f"  {label:34}: {fn(attempt.result)}")

        def _robot(res):
            e = res.robot_result
            if e in (RobotScanResultEnum.VULNERABLE_STRONG_ORACLE,
                     RobotScanResultEnum.VULNERABLE_WEAK_ORACLE):
                return "VULNÉRABLE"
            if e == RobotScanResultEnum.UNKNOWN_INCONSISTENT_RESULTS:
                return "indéterminé"
            return "non vulnérable"

        _row(r.heartbleed, "Heartbleed (CVE-2014-0160)",
             lambda x: "VULNÉRABLE" if x.is_vulnerable_to_heartbleed else "non vulnérable")
        _row(r.robot, "ROBOT (Bleichenbacher)", _robot)
        _row(r.openssl_ccs_injection, "CCS Injection (CVE-2014-0224)",
             lambda x: "VULNÉRABLE" if x.is_vulnerable_to_ccs_injection else "non vulnérable")
        _row(r.tls_compression, "Compression TLS (CRIME)",
             lambda x: "VULNÉRABLE (CRIME)" if x.supports_compression else "non vulnérable")
        _row(r.session_renegotiation, "Renégociation client (DoS)",
             lambda x: "VULNÉRABLE (DoS)" if x.is_vulnerable_to_client_renegotiation_dos
             else "non vulnérable")
        _row(r.session_renegotiation, "Renégociation sécurisée",
             lambda x: "supportée" if x.supports_secure_renegotiation else "NON supportée")
        _row(r.tls_fallback_scsv, "Fallback SCSV (anti-downgrade)",
             lambda x: "supporté" if x.supports_fallback_scsv else "NON supporté")

        lines.append("")
        lines.append("-- Certificat --")
        att = r.certificate_info
        if att.status == DONE and att.result and att.result.certificate_deployments:
            dep = att.result.certificate_deployments[0]
            leaf = dep.received_certificate_chain[0]
            stores = [p.trust_store.name for p in dep.path_validation_results
                      if p.verified_certificate_chain]
            label = (f"chaîne valide ({', '.join(stores[:3])})" if stores
                     else "chaîne NON validée par les magasins de confiance")
            lines.extend(_cert_lines(leaf, label))
        else:
            lines.append("  (certificat non récupéré)")
        return "\n".join(lines)


async def _run_testssl(args):
    if not args:
        raise ShellError("testssl.sh : cible manquante. Usage : testssl.sh <hôte>[:port]")

    from core.ssh_client import normalize_host_port
    host, port = normalize_host_port(args[0])
    if not host:
        raise ShellError(f"testssl.sh : cible invalide « {args[0]} ».")
    host = _validate_host_target(host)
    port = port or 443

    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_native_tls_scan, host, port),
            timeout=180,
        )
    except asyncio.TimeoutError:
        raise ShellError(
            "testssl.sh : délai dépassé (180s) — la cible répond trop lentement "
            "pour une analyse TLS complète ; réessayez ou vérifiez la connectivité."
        )
    except ShellError:
        raise
    except Exception as e:
        raise ShellError(f"testssl.sh : échec de l'analyse TLS ({e}).")


# --------------------------------------------------------------------------- #
#  Diagnostics réseau — ping / traceroute : VRAIS binaires OS
#  (seules commandes de ce fichier à quitter l'émulation pure Python)
# --------------------------------------------------------------------------- #

# RFC 1123 (nom d'hôte) — rejette tout ce qui contient un métacaractère shell
# AVANT même de construire la liste d'arguments (défense en profondeur ;
# subprocess avec shell=False + liste d'arguments empêche déjà l'injection
# shell classique, mais on ne prend aucun risque avec ce qui part vers l'OS).
_HOSTNAME_RE = re.compile(
    r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
)

_ICMP_WARNING = (
    "⚠️  ICMP ne passe PAS par le proxy Tor de WOMA (SOCKS ne relaie que TCP/UDP) "
    "— contrairement au reste de l'outil, votre IP RÉELLE est visible par la cible "
    "pour cette commande.\n"
)


def _validate_host_target(raw: str) -> str:
    target = (raw or '').strip()
    if not target:
        raise ShellError("Cible manquante.")
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    if len(target) <= 253 and _HOSTNAME_RE.match(target):
        return target
    raise ShellError(f"Cible invalide : « {target} ». Seuls un nom d'hôte ou une adresse IP littérale sont acceptés.")


def _decode_console_output(raw: bytes) -> str:
    """ping.exe/tracert.exe écrivent dans la page de code OEM de la console
    Windows (souvent cp850/cp437, pas UTF-8) — décoder en UTF-8 direct
    produit du charabia sur les caractères accentués. Sous Linux/Mac, la
    sortie est déjà UTF-8."""
    if _IS_WINDOWS:
        try:
            import ctypes
            cp = ctypes.windll.kernel32.GetOEMCP()
            return raw.decode(f'cp{cp}', errors='replace')
        except Exception:
            pass
    return raw.decode('utf-8', errors='replace')


async def _run_subprocess(argv, timeout: float) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
    except FileNotFoundError:
        raise ShellError(f"« {argv[0]} » n'est pas installé/disponible sur ce système.")
    except Exception as e:
        raise ShellError(f"« {argv[0]} » : impossible de démarrer ({e}).")

    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise ShellError(f"« {argv[0]} » : délai dépassé ({timeout:.0f}s) — cible probablement injoignable/filtrée.")
    return _decode_console_output(out)


async def _run_ping(args):
    if not args:
        raise ShellError("ping : cible manquante. Usage : ping <hôte|IP>")
    host = _validate_host_target(args[0])
    # Indicateurs FIGÉS — jamais les flags de l'opérateur : 4 paquets max,
    # timeout court par paquet. Empêche tout détournement en flood ping/DoS.
    if _IS_WINDOWS:
        argv = ['ping', '-n', '4', '-w', '3000', host]
    else:
        argv = ['ping', '-c', '4', '-W', '3', host]
    out = await _run_subprocess(argv, timeout=20)
    return _ICMP_WARNING + out


async def _run_traceroute(args):
    if not args:
        raise ShellError("traceroute : cible manquante. Usage : traceroute <hôte|IP>")
    host = _validate_host_target(args[0])
    if _IS_WINDOWS:
        argv = ['tracert', '-d', '-h', '30', '-w', '2000', host]
    else:
        argv = ['traceroute', '-n', '-m', '30', '-w', '2', host]
    out = await _run_subprocess(argv, timeout=60)
    return _ICMP_WARNING + out


# Commandes qui produisent du texte (premier étage du pipe) et qui
# nécessitent d'être `await`-ées — dispatché depuis run_command_line().
_ASYNC_PRODUCERS = {
    'nslookup': _run_nslookup,
    'dig': _run_dig,
    'whois': _run_whois,
    'ping': _run_ping,
    'traceroute': _run_traceroute,
    'tracert': _run_traceroute,  # alias Windows — fonctionne aussi sous Linux/Mac (redirigé vers traceroute)
    'openssl': _run_openssl,       # s_client émulé pur Python (module ssl)
    'testssl.sh': _run_testssl,    # analyse TLS native (sslyze + module ssl), aucun binaire externe
}


# --------------------------------------------------------------------------- #
#  Point d'entrée : exécute une ligne complète (avec pipes)
# --------------------------------------------------------------------------- #
def _strip_redirections(tokens):
    """Retire les redirections shell (< > >> 2> 2>&1 /dev/null) inoffensives."""
    out = []
    skip_next = False
    for t in tokens:
        if skip_next:
            skip_next = False
            continue
        if t in ('<', '>', '>>', '1>', '2>'):
            skip_next = True
            continue
        if re.fullmatch(r'\d*>>?&?\d*', t) or t == '2>&1':
            continue
        out.append(t)
    return out


def is_shell_command(line):
    """Détecte si une ligne doit être traitée par le shell embarqué."""
    s = line.strip()
    if s.startswith('kra '):
        s = s[4:].strip()
    first = s.split(None, 1)[0] if s else ''
    return (first in ('curl', 'echo') or first in _FILTERS or first in _EXTERNAL_HINTS
            or first in _ASYNC_PRODUCERS)


async def run_command_line(line):
    """
    Exécute une ligne de commande (curl + pipes) et renvoie le texte de sortie.
    Lève ShellError (message utilisateur) en cas de problème.
    """
    s = line.strip()
    if s.startswith('kra '):
        s = s[4:].strip()

    try:
        tokens = shlex.split(s, posix=True)
    except ValueError as e:
        raise ShellError(f"Syntaxe invalide : {e} (guillemets non fermés ?)")

    if not tokens:
        raise ShellError("Commande vide.")

    # Découpe en étages sur les '|' non quotés
    stages = []
    current = []
    for t in tokens:
        if t == '|':
            stages.append(current)
            current = []
        else:
            current.append(t)
    stages.append(current)
    stages = [_strip_redirections(st) for st in stages if st]

    if not stages or not stages[0]:
        raise ShellError("Commande vide.")

    # Producteur (1er étage)
    head_cmd = stages[0][0]
    head_args = stages[0][1:]

    if head_cmd == 'curl':
        text = await _Curl(head_args).run()
    elif head_cmd == 'echo':
        text = ' '.join(head_args)
    elif head_cmd in _ASYNC_PRODUCERS:
        text = await _ASYNC_PRODUCERS[head_cmd](head_args)
    elif head_cmd in _EXTERNAL_HINTS:
        raise ShellError(f"« {head_cmd} » n'est pas embarqué dans WOMA.\n→ {_EXTERNAL_HINTS[head_cmd]}")
    else:
        raise ShellError(
            f"« {head_cmd} » n'est pas reconnu.\n"
            f"Commandes supportées : curl, echo, {', '.join(sorted(_ASYNC_PRODUCERS))}, {', '.join(sorted(_FILTERS))}."
        )

    # Filtres (étages suivants)
    for st in stages[1:]:
        cmd = st[0]
        args = st[1:]
        if cmd in _EXTERNAL_HINTS:
            raise ShellError(f"« {cmd} » n'est pas embarqué.\n→ {_EXTERNAL_HINTS[cmd]}")
        fn = _FILTERS.get(cmd)
        if not fn:
            raise ShellError(
                f"« {cmd} » n'est pas un filtre supporté.\n"
                f"Filtres disponibles : {', '.join(sorted(_FILTERS))}."
            )
        text = fn(text, args)

    return text
