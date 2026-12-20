# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Aperçu (simulation) d'une installation ou d'une suppression de paquet sur un système.

simulate() se connecte avec la clé de dum_agent et lance `apt-get -s <action> <paquet>` : RIEN n'est modifié.
Il sert uniquement à montrer ce qui se passerait (paquets installés en plus, paquets retirés par dépendance).
L'opération réelle est exécutée plus tard par le worker, qui refait sa propre simulation de protection.
"""
import re
import shlex
import socket

import paramiko

from ssh_onboard import OnboardError, _run, connect
from ssh_update import PACKAGE_ACTIONS, PACKAGE_RE
from i18n import tr

PROTECTED = ("sudo", "openssh-server", "ssh", "apt", "dpkg")

_SCRIPT = r"""
export LC_ALL=C
PKG=__PKG__
printf 'STATE\t%s\n' "$(dpkg-query -W -f='${db:Status-Abbrev}\t${Version}' "$PKG" 2>/dev/null || true)"
CODE=0
OUT=$(apt-get -s __ACTION__ "$PKG" </dev/null 2>&1) || CODE=$?
printf 'CODE\t%s\n' "$CODE"
printf '%s\n' "$OUT" | sed 's/^/SIM\t/'
"""

_LINE_RE = re.compile(r"^(Inst|Remv|Purg) (\S+)(?: \[([^\]]+)\])?(?: \((\S+))?")


def parse(out):
    """Retourne {"installed", "version", "installs", "removes", "code", "error"}."""
    res = {"installed": False, "config_only": False, "version": "", "installs": [], "removes": [], "code": 0, "error": None}
    for line in out.splitlines():
        if line.startswith("STATE\t"):
            parts = (line.split("\t") + ["", ""])[1:3]
            abbr = parts[0].strip()
            res["installed"] = len(abbr) >= 2 and abbr[1] == "i" and abbr[0] in "ihr"
            res["config_only"] = len(abbr) >= 2 and abbr[1] == "c"
            res["version"] = parts[1].strip() if res["installed"] else ""
        elif line.startswith("CODE\t"):
            try:
                res["code"] = int(line.split("\t")[1])
            except ValueError:
                res["code"] = 1
        elif line.startswith("SIM\t"):
            text = line[4:]
            m = _LINE_RE.match(text)
            if m:
                kind, name, old, new = m.groups()
                if kind == "Inst":
                    res["installs"].append({"name": name, "old": old, "new": new})
                else:
                    res["removes"].append(name)
            elif text.startswith("E:") and not res["error"]:
                res["error"] = text[2:].strip()
    return res


def simulate(hostname, port, ssh_user, private_key, fingerprint, action, package):
    """Retourne {"status": "ok"|"offline"|"error", "error", + champs de parse()}. Ne lève pas d'exception."""
    if action not in PACKAGE_ACTIONS or not PACKAGE_RE.match(package or ""):
        return {"status": "error", "error": tr("Opération ou nom de paquet invalide.")}
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"status": "offline" if exc.kind == "offline" else "error", "error": str(exc)}
    except Exception as exc:
        return {"status": "offline", "error": tr("Connexion impossible : {exc}", exc=exc)}
    try:
        script = _SCRIPT.replace("__PKG__", shlex.quote(package)).replace("__ACTION__", PACKAGE_ACTIONS[action])
        _, out, _ = _run(client, script, timeout=60)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"status": "offline", "error": tr("Simulation impossible : {exc}", exc=exc)}
    finally:
        client.close()
    res = parse(out)
    if "\nCODE\t" not in "\n" + out:
        return {"status": "error", "error": tr("Réponse inattendue du serveur pendant la simulation.")}
    res["status"] = "ok"
    blocked = [n for n in res["removes"] if n.split(":")[0] in PROTECTED]
    res["blocked"] = blocked
    if res["code"] != 0 and not res["error"]:
        res["error"] = tr("apt-get a refusé l'opération (code {code}).", code=res["code"])
    return res


_AUTO_SCRIPT = r"""
export LC_ALL=C
CODE=0
OUT=$(apt-get -s autoremove </dev/null 2>&1) || CODE=$?
printf 'CODE\t%s\n' "$CODE"
printf '%s\n' "$OUT" | sed 's/^/SIM\t/'
"""


def simulate_autoremove(hostname, port, ssh_user, private_key, fingerprint):
    """Aperçu de `apt-get autoremove` : {"status", "error", "removes": [noms], "blocked": [noms protégés], ...}."""
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"status": "offline" if exc.kind == "offline" else "error", "error": str(exc)}
    except Exception as exc:
        return {"status": "offline", "error": tr("Connexion impossible : {exc}", exc=exc)}
    try:
        _, out, _ = _run(client, _AUTO_SCRIPT, timeout=60)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"status": "offline", "error": tr("Simulation impossible : {exc}", exc=exc)}
    finally:
        client.close()
    if "\nCODE\t" not in "\n" + out:
        return {"status": "error", "error": tr("Réponse inattendue du serveur pendant la simulation.")}
    res = parse(out)
    res["status"] = "ok"
    res["blocked"] = [n for n in res["removes"] if n.split(":")[0] in PROTECTED]
    if res["code"] != 0 and not res["error"]:
        res["error"] = tr("apt-get a refusé l'opération (code {code}).", code=res["code"])
    return res


_DIST_SCRIPT = r"""
export LC_ALL=C
CODE=0
OUT=$(apt-get -s dist-upgrade </dev/null 2>&1) || CODE=$?
printf 'CODE\t%s\n' "$CODE"
printf '%s\n' "$OUT" | sed 's/^/SIM\t/'
"""

_SUMMARY_RE = re.compile(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded")


def parse_dist_upgrade(out):
    """Retourne {"upgrades": [{name, old, new}], "installs": [{name, new}], "removes": [noms], "kept_back": [noms],
    "summary": {upgraded, installed, removed, held} | None, "code", "error"}."""
    base = parse(out)
    res = {"upgrades": [i for i in base["installs"] if i["old"]],
           "installs": [i for i in base["installs"] if not i["old"]],
           "removes": base["removes"], "kept_back": [], "summary": None, "code": base["code"], "error": base["error"]}
    in_kept = False
    for line in out.splitlines():
        if not line.startswith("SIM\t"):
            continue
        text = line[4:]
        if text.startswith("The following packages have been kept back"):
            in_kept = True
            continue
        if in_kept:
            if text.startswith("  "):
                res["kept_back"] += text.split()
                continue
            in_kept = False
        m = _SUMMARY_RE.match(text)
        if m:
            res["summary"] = dict(zip(("upgraded", "installed", "removed", "held"), (int(x) for x in m.groups())))
    return res


def simulate_dist_upgrade(hostname, port, ssh_user, private_key, fingerprint):
    """Aperçu de `apt-get dist-upgrade` (simulation, rien n'est modifié) : {"status", "error", "upgrades", "installs",
    "removes", "kept_back", "blocked", ...}."""
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"status": "offline" if exc.kind == "offline" else "error", "error": str(exc)}
    except Exception as exc:
        return {"status": "offline", "error": tr("Connexion impossible : {exc}", exc=exc)}
    try:
        _, out, _ = _run(client, _DIST_SCRIPT, timeout=90)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"status": "offline", "error": tr("Simulation impossible : {exc}", exc=exc)}
    finally:
        client.close()
    if "\nCODE\t" not in "\n" + out:
        return {"status": "error", "error": tr("Réponse inattendue du serveur pendant la simulation.")}
    res = parse_dist_upgrade(out)
    res["status"] = "ok"
    res["blocked"] = [n for n in res["removes"] if n.split(":")[0] in PROTECTED]
    if res["code"] != 0 and not res["error"]:
        res["error"] = tr("apt-get a refusé l'opération (code {code}).", code=res["code"])
    return res
