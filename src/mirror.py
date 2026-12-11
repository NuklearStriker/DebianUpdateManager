# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

APT-Mirror : miroir Debian local (conteneur « apt-mirror » : apt-mirror2 + Nginx).

DUM et le conteneur n'échangent que des fichiers, dans le dossier data/mirror (monté sur /ctl côté miroir) :
  mirror.list           écrit par DUM (réglages généraux + dépôts), lu par apt-mirror
  settings.json         écrit par DUM : planification, rétention des journaux (lu par l'agent)
  repos.list            la partie « dépôts » saisie par l'utilisateur (modifiable) ; versions précédentes dans repos.history/
  commands/*.request    demandes à l'agent : synchroniser maintenant, annuler
  state.json, history.json, logs/    écrits par l'agent, lus par DUM
Ce module ne dépend ni de Flask ni de la base : les routes sont dans app.py.
"""
import json
import os
import re
import time
from datetime import datetime

from i18n import N_, tr

CTL_DIR = os.path.join(os.path.dirname(os.path.abspath(os.environ.get("DATABASE_PATH", "/app/data/app.db"))), "mirror")
AGENT_BASE = "/data"                        # chemin des paquets DANS le conteneur apt-mirror (doit correspondre à son Dockerfile)
METRICS_PORT = 8000                         # port Prometheus d'apt-mirror2 (interne au conteneur), lu par l'agent
HISTORY_KEEP = 15
STALE_SECONDS = 120                         # état plus ancien : l'agent est considéré comme injoignable

F_LIST = os.path.join(CTL_DIR, "mirror.list")
F_REPOS = os.path.join(CTL_DIR, "repos.list")
F_SETTINGS = os.path.join(CTL_DIR, "settings.json")
F_STATE = os.path.join(CTL_DIR, "state.json")
F_HISTORY = os.path.join(CTL_DIR, "history.json")
D_REPOS_HISTORY = os.path.join(CTL_DIR, "repos.history")
D_LOGS = os.path.join(CTL_DIR, "logs")
D_CMD = os.path.join(CTL_DIR, "commands")

DEFAULT_REPOS = """\
# Debian 13 « Trixie », amd64 uniquement : distribution, mises à jour et sécurité.
deb [arch=amd64] http://deb.debian.org/debian trixie main contrib non-free non-free-firmware
deb [arch=amd64] http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware
deb [arch=amd64] http://deb.debian.org/debian-security trixie-security main contrib non-free non-free-firmware

# Supprime du miroir les paquets que ces dépôts ne proposent plus (sans cela, le disque ne cesse de grossir).
clean http://deb.debian.org/debian
clean http://deb.debian.org/debian-security
"""

GPG_MODES = [("force", N_("Obligatoire : refuser un dépôt dont la signature manque ou est fausse")),
             ("on", N_("Vérifier si une signature existe")),
             ("off", N_("Désactivée (déconseillé)"))]

# Réglages modifiables (page « Configuration »). type : bool | int | choice | text | time
SETTINGS = [
    {"key": "schedule_enabled", "type": "bool", "default": True, "group": "schedule", "label": N_("Synchronisation planifiée"),
     "help": N_("Lance une synchronisation chaque jour à l'heure choisie. Sans cela, seul le bouton « Synchroniser maintenant » déclenche une mise à jour du miroir.")},
    {"key": "schedule_time", "type": "time", "default": "03:30", "group": "schedule", "label": N_("Heure de synchronisation"),
     "help": N_("Heure locale du conteneur (variable TZ du docker-compose). Une synchronisation manquée parce que le conteneur était arrêté est rattrapée au redémarrage.")},
    {"key": "nthreads", "type": "int", "default": 5, "min": 1, "max": 32, "group": "download", "label": N_("Téléchargements en parallèle"),
     "help": N_("Trop de connexions simultanées peuvent provoquer des erreurs HTTP/2 (« Max outbound streams ») : baissez cette valeur ou désactivez HTTP/2.")},
    {"key": "limit_rate", "type": "int", "default": 100, "min": 1, "max": 10000, "unit": N_("Mo/s"), "group": "download",
     "label": N_("Débit maximal"), "help": N_("Limite globale du débit de téléchargement (valeur par défaut d'apt-mirror2 : 100 Mo/s).")},
    {"key": "http2_disable", "type": "bool", "default": False, "group": "download", "label": N_("Désactiver HTTP/2"),
     "help": N_("À essayer si les journaux montrent « Max outbound streams » ou des erreurs de connexion sur un miroir amont HTTP/2.")},
    {"key": "proxy", "type": "text", "default": "", "maxlen": 200, "pattern": r"https?://[A-Za-z0-9._~:/?&=%@+-]+", "group": "download",
     "label": N_("Proxy HTTP(S) sortant"), "help": N_("Facultatif : adresse du proxy d'entreprise (http://proxy.exemple.local:3128). Laisser vide si le conteneur accède directement à Internet.")},
    {"key": "gpg_verify", "type": "choice", "default": "force", "choices": GPG_MODES, "group": "safety", "label": N_("Vérification des signatures"),
     "help": N_("Contrôle la signature GPG des fichiers Release avec les clés du paquet debian-archive-keyring de l'image. À conserver activée : c'est ce qui garantit que le miroir ne copie pas un dépôt falsifié.")},
    {"key": "autoclean", "type": "bool", "default": True, "group": "safety", "label": N_("Nettoyage automatique"),
     "help": N_("Supprime les paquets devenus inutiles après une synchronisation réussie, pour les dépôts qui ont une ligne « clean » (voir l'onglet mirror.list).")},
    {"key": "wipe_percent", "type": "int", "default": 40, "min": 1, "max": 100, "unit": "%", "group": "safety", "label": N_("Protection contre l'effacement massif"),
     "help": N_("Le nettoyage est annulé s'il devait supprimer plus de ce pourcentage du miroir (amont vide ou défaillant, erreur de configuration).")},
    {"key": "log_retention", "type": "int", "default": 30, "min": 5, "max": 365, "group": "logs", "label": N_("Journaux de synchronisation conservés"),
     "help": N_("Nombre de fichiers journaux gardés (un par synchronisation).")},
    {"key": "public_url", "type": "text", "default": "", "maxlen": 200, "pattern": r"https?://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?", "group": "publish",
     "label": N_("Adresse publiée du miroir"),
     "help": N_("Adresse que les serveurs utilisent pour joindre le miroir, par exemple http://apt-mirror.exemple.local:8080. Sert à générer les sources.list des clients.")},
]
SETTING_GROUPS = [("schedule", N_("Planification"), "fa-clock"), ("download", N_("Téléchargement"), "fa-cloud-arrow-down"),
                  ("safety", N_("Sécurité du miroir"), "fa-shield-halved"), ("publish", N_("Publication"), "fa-globe"),
                  ("logs", N_("Journaux"), "fa-file-lines")]
_BY_KEY = {d["key"]: d for d in SETTINGS}


# --------------------------------------------------------------------------- fichiers
def ensure_dirs():
    for d in (CTL_DIR, D_LOGS, D_CMD, D_REPOS_HISTORY):
        os.makedirs(d, exist_ok=True)


def _atomic_write(path, text):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8", newline="\n") as fp:
        fp.write(text)
    os.replace(tmp, path)


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return default


# --------------------------------------------------------------------------- réglages
def defaults():
    return {d["key"]: d["default"] for d in SETTINGS}


def load_settings():
    out = defaults()
    saved = _read_json(F_SETTINGS, {})
    for key, value in saved.items():
        d = _BY_KEY.get(key)
        if d is None:
            continue
        if d["type"] == "bool" and isinstance(value, bool):
            out[key] = value
        elif d["type"] == "int" and isinstance(value, int) and not isinstance(value, bool):
            out[key] = max(d["min"], min(d["max"], value))
        elif d["type"] in ("text", "time", "choice") and isinstance(value, str):
            out[key] = value
    return out


def validate_settings(form):
    """form : mapping (request.form). Retourne (valeurs, erreurs) ; les cases non cochées valent False."""
    values, errors = {}, []
    for d in SETTINGS:
        key, raw = d["key"], form.get(d["key"])
        label = tr(d["label"])
        if d["type"] == "bool":
            values[key] = bool(raw)
        elif d["type"] == "int":
            try:
                n = int((raw or "").strip())
                if not d["min"] <= n <= d["max"]:
                    raise ValueError
                values[key] = n
            except ValueError:
                errors.append(tr("« {label} » : entier entre {min} et {max} attendu.", label=label, min=d["min"], max=d["max"]))
        elif d["type"] == "choice":
            if raw in dict(d["choices"]):
                values[key] = raw
            else:
                errors.append(tr("« {label} » : choix invalide.", label=label))
        elif d["type"] == "time":
            if raw and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", raw.strip()):
                values[key] = raw.strip()
            else:
                errors.append(tr("« {label} » : heure attendue au format HH:MM.", label=label))
        else:
            raw = (raw or "").strip()
            if raw and (len(raw) > d["maxlen"] or not re.fullmatch(d["pattern"], raw)):
                errors.append(tr("« {label} » : adresse invalide.", label=label))
            else:
                values[key] = raw.rstrip("/") if key == "public_url" else raw
    return values, errors


def save_settings(values):
    ensure_dirs()
    _atomic_write(F_SETTINGS, json.dumps(values, ensure_ascii=False, indent=1))
    _write_main_list(values)


# --------------------------------------------------------------------------- dépôts : lecture et validation
_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]*)?")
_SUITE_RE = re.compile(r"[A-Za-z0-9._+-]+/?")
_COMP_RE = re.compile(r"[A-Za-z0-9._+/-]+")
_KEYRING_RE = re.compile(r"/(usr/share/keyrings|etc/apt/trusted\.gpg\.d|etc/apt/keyrings)/[A-Za-z0-9._+-]+")
_FILTERS = ("include_source_name", "exclude_source_name", "include_binary_packages", "exclude_binary_packages",
            "include_sections", "exclude_sections", "include_tags", "exclude_tags")
_URL_DIRECTIVES = ("clean", "skip-clean", "http2-disable")


def parse_repos(text):
    """Analyse la partie « dépôts » (syntaxe mirror.list d'apt-mirror).
    Retourne (dépôts, erreurs, avertissements) : erreurs et avertissements sont des (numéro de ligne, message traduit)."""
    repos, errors, warnings = [], [], []
    clean_urls, deb_urls = set(), []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if "\x00" in line or any(ord(c) < 32 and c != "\t" for c in line):
            errors.append((n, tr("caractère de contrôle interdit.")))
            continue
        cmd, _, rest = line.partition(" ")
        rest = rest.strip()
        if re.fullmatch(r"deb(-src|-[a-z0-9]+)?", cmd):
            repo = _parse_deb_line(cmd, rest, n, errors)
            if repo:
                repos.append(repo)
                deb_urls.append(repo["url"])
        elif cmd in _URL_DIRECTIVES:
            if not _URL_RE.fullmatch(rest):
                errors.append((n, tr("« {cmd} » attend une adresse http(s) valide.", cmd=cmd)))
            elif cmd == "clean":
                clean_urls.add(rest.rstrip("/"))
        elif cmd == "gpg_verify":
            parts = rest.split()
            if len(parts) != 2 or not _URL_RE.fullmatch(parts[0]) or parts[1] not in ("on", "off", "force"):
                errors.append((n, tr("syntaxe : gpg_verify <adresse> on|off|force.")))
        elif cmd in _FILTERS:
            parts = rest.split()
            if len(parts) < 2 or not _URL_RE.fullmatch(parts[0]) or not all(re.fullmatch(r"[^\s;|&$`<>]+", p) for p in parts[1:]):
                errors.append((n, tr("syntaxe : {cmd} <adresse> <motif> [motif...].", cmd=cmd)))
        elif cmd in ("set", "mirror_path") or cmd.endswith("_script") or cmd.startswith("run_"):
            errors.append((n, tr("directive « {cmd} » non autorisée ici : les réglages généraux se règlent dans l'onglet Configuration.", cmd=cmd)))
        else:
            errors.append((n, tr("directive inconnue : « {cmd} ».", cmd=cmd)))
    if not repos and not errors:
        errors.append((0, tr("aucun dépôt : ajoutez au moins une ligne « deb ».")))
    seen = {}
    for r in repos:
        seen.setdefault(r["url"], set()).add(r["flat"])
    for url, kinds in seen.items():
        if len(kinds) > 1:
            errors.append((0, tr("le dépôt {url} mélange des suites « plates » (terminées par /) et normales : non géré par apt-mirror.", url=url)))
    for url in dict.fromkeys(deb_urls):
        if url not in clean_urls:
            warnings.append((0, tr("pas de ligne « clean {url} » : les anciens paquets de ce dépôt ne seront jamais supprimés du miroir.", url=url)))
    for url in clean_urls - set(deb_urls):
        warnings.append((0, tr("« clean {url} » ne correspond à aucun dépôt « deb ».", url=url)))
    return repos, errors, warnings


def _parse_deb_line(cmd, rest, n, errors):
    arches, source = [], cmd == "deb-src"
    if "-" in cmd and cmd != "deb-src":
        arches.append(cmd.split("-", 1)[1])
    if rest.startswith("["):
        opts, sep, rest = rest[1:].partition("]")
        if not sep:
            errors.append((n, tr("crochet « ] » manquant dans les options.")))
            return None
        rest = rest.strip()
        for opt in opts.split():
            key, eq, value = opt.partition("=")
            if not eq:
                errors.append((n, tr("option « {opt} » : forme clé=valeur attendue.", opt=opt)))
                return None
            if key == "arch":
                for a in value.split(","):
                    if a == "src":
                        source = True
                    elif re.fullmatch(r"[a-z0-9-]+", a):
                        arches.append(a)
                    else:
                        errors.append((n, tr("architecture invalide : « {a} ».", a=a)))
                        return None
            elif key == "by-hash":
                if value not in ("yes", "no", "force"):
                    errors.append((n, tr("by-hash : yes, no ou force.")))
                    return None
            elif key == "signed-by":
                if not all(_KEYRING_RE.fullmatch(p) for p in value.split(",")):
                    errors.append((n, tr("signed-by : seuls les trousseaux de /usr/share/keyrings, /etc/apt/trusted.gpg.d et /etc/apt/keyrings sont acceptés.")))
                    return None
            else:
                errors.append((n, tr("option inconnue : « {key} ».", key=key)))
                return None
    parts = rest.split()
    if len(parts) < 2:
        errors.append((n, tr("syntaxe : deb [options] <adresse> <suite> [composants...].")))
        return None
    url, suites, comps = parts[0], parts[1], parts[2:]
    if url.startswith("ftp:"):
        errors.append((n, tr("FTP n'est pas pris en charge : utilisez http ou https.")))
        return None
    if not _URL_RE.fullmatch(url) or "@" in url:
        errors.append((n, tr("adresse invalide (http ou https, sans identifiants) : {url}", url=url)))
        return None
    suite_list = suites.split(",")
    if not all(_SUITE_RE.fullmatch(s) for s in suite_list):
        errors.append((n, tr("nom de suite invalide : {s}", s=suites)))
        return None
    flat = suite_list[0].endswith("/")
    if not all(s.endswith("/") == flat for s in suite_list):
        errors.append((n, tr("suites « plates » (terminées par /) et normales mélangées sur une même ligne.")))
        return None
    if flat and comps:
        errors.append((n, tr("un dépôt « plat » (suite terminée par /) n'a pas de composants.")))
        return None
    if not flat and not comps:
        errors.append((n, tr("composants manquants (main, contrib...).")))
        return None
    if not all(_COMP_RE.fullmatch(c) for c in comps):
        errors.append((n, tr("nom de composant invalide.")))
        return None
    return {"type": "deb-src" if source and not arches else "deb", "source": source, "url": url.rstrip("/"), "suites": suite_list,
            "components": comps, "arches": arches or (["amd64"] if not source else []), "flat": flat, "line": n}


def mirror_subpath(url):
    """Chemin du dépôt DANS le miroir (comme le range apt-mirror) : hôte[:port]/chemin, par exemple deb.debian.org/debian."""
    return re.sub(r"^https?://", "", url).rstrip("/")


# --------------------------------------------------------------------------- mirror.list complet
def render_main_list(values, repos_text):
    v = dict(defaults())
    v.update(values)
    repos, _, _ = parse_repos(repos_text)
    ratio = "%.2f" % (v["wipe_percent"] / 100.0)
    lines = [
        "# Fichier généré par DUM : ne le modifiez pas ici.",
        "# Réglages généraux : DUM > APT-Mirror > Configuration. Dépôts : DUM > APT-Mirror > mirror.list.",
        "set base_path %s" % AGENT_BASE,
        "set mirror_path $base_path/mirror",
        "set skel_path $base_path/skel",
        "set var_path $base_path/var",
        "set defaultarch amd64",
        "set nthreads %d" % v["nthreads"],
        "set limit_rate %dm" % v["limit_rate"],
        "set gpg_verify %s" % v["gpg_verify"],
        "set _autoclean %d" % (1 if v["autoclean"] else 0),
        "set wipe_size_ratio %s" % ratio,
        "set wipe_count_ratio %s" % ratio,
        "set prometheus_enable on",
        "set prometheus_host 127.0.0.1",
        "set prometheus_port %d" % METRICS_PORT,
    ]
    if v["proxy"]:
        lines += ["set use_proxy on", "set http_proxy %s" % v["proxy"], "set https_proxy %s" % v["proxy"]]
    lines.append("")
    lines.append(repos_text.rstrip("\n").replace("\r\n", "\n").replace("\r", "\n"))
    if v["http2_disable"]:
        lines.append("")
        lines.append("# HTTP/2 désactivé (réglage Configuration)")
        for url in dict.fromkeys(r["url"] for r in repos):
            lines.append("http2-disable %s" % url)
    return "\n".join(lines) + "\n"


def _write_main_list(values):
    ensure_dirs()
    _atomic_write(F_LIST, render_main_list(values, load_repos()))


def load_repos():
    try:
        with open(F_REPOS, encoding="utf-8") as fp:
            return fp.read()
    except OSError:
        return DEFAULT_REPOS


def ensure_initialized():
    """Crée les fichiers par défaut au premier affichage (dépôts Trixie, réglages d'usine)."""
    ensure_dirs()
    if not os.path.exists(F_REPOS):
        _atomic_write(F_REPOS, DEFAULT_REPOS)
    if not os.path.exists(F_SETTINGS):
        _atomic_write(F_SETTINGS, json.dumps(defaults(), ensure_ascii=False, indent=1))
    if not os.path.exists(F_LIST):
        _write_main_list(load_settings())


def save_repos(text, user=""):
    """Enregistre la partie dépôts (déjà validée) : garde l'ancienne version et régénère mirror.list."""
    ensure_dirs()
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    old = load_repos() if os.path.exists(F_REPOS) else None
    if old is not None and old != text:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        _atomic_write(os.path.join(D_REPOS_HISTORY, "%s.list" % stamp), "# enregistré avant la modification de %s\n%s" % (user or "?", old))
        for f in sorted(os.listdir(D_REPOS_HISTORY))[:-HISTORY_KEEP]:
            try:
                os.remove(os.path.join(D_REPOS_HISTORY, f))
            except OSError:
                pass
    _atomic_write(F_REPOS, text)
    _write_main_list(load_settings())


def list_versions():
    """Versions précédentes de la partie dépôts, la plus récente d'abord : (identifiant, date lisible, lignes utiles)."""
    out = []
    try:
        names = sorted(os.listdir(D_REPOS_HISTORY), reverse=True)
    except OSError:
        return out
    for f in names:
        m = re.fullmatch(r"(\d{8}-\d{6})\.list", f)
        if not m:
            continue
        try:
            with open(os.path.join(D_REPOS_HISTORY, f), encoding="utf-8") as fp:
                body = fp.read()
        except OSError:
            continue
        useful = sum(1 for ln in body.splitlines() if ln.strip() and ln.strip()[0] not in "#;")
        out.append((m.group(1), datetime.strptime(m.group(1), "%Y%m%d-%H%M%S"), useful))
    return out


def read_version(ident):
    if not re.fullmatch(r"\d{8}-\d{6}", ident or ""):
        return None
    try:
        with open(os.path.join(D_REPOS_HISTORY, ident + ".list"), encoding="utf-8") as fp:
            body = fp.read()
    except OSError:
        return None
    return body.split("\n", 1)[1] if body.startswith("# enregistré avant") else body


# --------------------------------------------------------------------------- sources.list des clients
def client_sources(public_url, repos):
    """Contenus à déposer sur les clients pour utiliser le miroir : (format deb822, format une ligne par dépôt)."""
    base = (public_url or "http://MIROIR:8080").rstrip("/")
    groups = {}
    for r in repos:
        key = (r["url"], tuple(r["components"]), r["flat"])
        g = groups.setdefault(key, {"types": [], "suites": []})
        t = "deb-src" if r["type"] == "deb-src" else "deb"
        if t not in g["types"]:
            g["types"].append(t)
        for s in r["suites"]:
            if s not in g["suites"]:
                g["suites"].append(s)
    d822, classic = [], []
    for (url, comps, flat), g in groups.items():
        uri = "%s/%s" % (base, mirror_subpath(url))
        block = ["Types: %s" % " ".join(g["types"]), "URIs: %s" % uri, "Suites: %s" % " ".join(g["suites"])]
        if comps:
            block.append("Components: %s" % " ".join(comps))
        block.append("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg")
        d822.append("\n".join(block))
        for t in g["types"]:
            for s in g["suites"]:
                classic.append("%s [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] %s %s%s" % (t, uri, s, (" " + " ".join(comps)) if comps else ""))
    return "\n\n".join(d822) + ("\n" if d822 else ""), "\n".join(classic) + ("\n" if classic else "")


# --------------------------------------------------------------------------- état de l'agent
def read_state():
    """État publié par l'agent, complété : 'alive' (agent joignable), 'age' (secondes depuis la dernière mise à jour)."""
    st = _read_json(F_STATE, None)
    if not isinstance(st, dict):
        return {"alive": False, "age": None, "known": False}
    age = time.time() - float(st.get("agent_ts", 0) or 0)
    st["alive"] = age < STALE_SECONDS
    st["age"] = int(age)
    st["known"] = True
    return st


def read_history(limit=20):
    h = _read_json(F_HISTORY, [])
    return h[:limit] if isinstance(h, list) else []


def log_names():
    try:
        return sorted((f for f in os.listdir(D_LOGS) if re.fullmatch(r"sync-\d{8}-\d{6}\.log", f)), reverse=True)
    except OSError:
        return []


def read_log(name, tail_lines=300):
    """Dernières lignes d'un journal (nom contrôlé : jamais de chemin fourni par l'utilisateur). Retourne (texte, tronqué)."""
    if not re.fullmatch(r"sync-\d{8}-\d{6}\.log", name or ""):
        return None, False
    path = os.path.join(D_LOGS, name)
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fp:
            fp.seek(max(0, size - 512 * 1024))
            data = fp.read().decode("utf-8", "replace")
    except OSError:
        return None, False
    lines = data.splitlines()
    truncated = size > 512 * 1024 or len(lines) > tail_lines
    return "\n".join(lines[-tail_lines:]), truncated


def _command(name, by):
    ensure_dirs()
    _atomic_write(os.path.join(D_CMD, name), json.dumps({"by": by, "ts": time.time()}))


def request_sync(by=""):
    _command("sync.request", by)


def request_cancel(by=""):
    _command("cancel.request", by)


def human_size(n):
    n = float(n or 0)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if abs(n) < 1024 or unit == "To":
            return ("%d %s" % (n, unit)) if unit == "o" else ("%.1f %s" % (n, unit))
        n /= 1024.0
