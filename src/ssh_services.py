# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Services systemd d'un système, via la clé de dum_agent.

  list_services()   lecture seule (aucun sudo) : état de chaque service + droit de gestion accordé ou non
  service_status()  lecture seule : sortie de « systemctl status » d'un service
  run_action()      start / stop / restart / reload (sudo systemctl, uniquement avec le droit accordé par la page « Autoriser »)

Les noms de services sont validés (UNIT_RE) avant d'être envoyés : jamais de chemin, d'option ni d'espace. Les règles sudoers
posées sur le serveur n'acceptent elles aussi que « start|stop|restart <nom>.service » (voir ssh_onboard._SUDOERS_BLOCK).
"""
import re
import shlex
import socket

import paramiko

from ssh_onboard import OnboardError, _clean_err, _run, connect
from i18n import tr

ACTIONS = ("start", "stop", "restart", "reload")
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]*\.service$")

# Services que DUM refuse d'arrêter ou de redémarrer : perdre l'un d'eux coupe l'accès SSH, le réseau ou systemd lui-même.
# (« ssh » / « sshd » : le redémarrage reste permis, un arrêt couperait l'accès à distance.)
PROTECTED = {"ssh.service", "sshd.service", "dbus.service", "dbus-broker.service", "networking.service",
             "NetworkManager.service", "systemd-networkd.service", "systemd-logind.service", "systemd-journald.service",
             "systemd-udevd.service"}
RESTART_OK = {"ssh.service", "sshd.service"}

_LIST_SCRIPT = r"""
export LC_ALL=C
SC=$(command -v systemctl || true)
[ -n "$SC" ] || { echo "systemctl introuvable : ce serveur n'utilise pas systemd." >&2; exit 4; }
if sudo -n -l 2>/dev/null | grep -Eq 'systemctl.*restart'; then G=1; else G=0; fi
if sudo -n -l 2>/dev/null | grep -Eq 'systemctl.*reload'; then R=1; else R=0; fi
printf 'GRANT\t%s\n' "$G"
printf 'GRANT_RELOAD\t%s\n' "$R"
echo "@@UNITS"
"$SC" list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null || true
echo "@@FILES"
"$SC" list-unit-files --type=service --no-legend --no-pager --plain 2>/dev/null || true
echo "@@END"
"""

_STATUS_SCRIPT = r"""
export LC_ALL=C SYSTEMD_COLORS=0
SC=$(command -v systemctl || true)
[ -n "$SC" ] || { echo "systemctl introuvable." >&2; exit 4; }
"$SC" status --no-pager --full -n 25 __UNIT__ 2>&1 || true
"""

# La sortie de sudo/systemctl est capturée pour pouvoir distinguer « droit manquant » d'un échec du service lui-même.
_ACTION_SCRIPT = r"""
export LC_ALL=C
SC=$(command -v systemctl || true)
[ -n "$SC" ] || { echo "systemctl introuvable." >&2; exit 4; }
if out=$(sudo -n "$SC" __ACTION__ __UNIT__ 2>&1); then rc=0; else rc=$?; fi
printf 'RC\t%s\n' "$rc"
printf 'ACTIVE\t%s\n' "$("$SC" is-active __UNIT__ 2>/dev/null || true)"
echo "@@OUT"
printf '%s\n' "$out"
"""


def valid_unit(unit):
    return bool(unit) and len(unit) <= 255 and bool(UNIT_RE.match(unit)) and not unit.endswith("@.service")


def check_allowed(action, unit):
    """Retourne None si l'action est permise, sinon le message de refus (déjà traduit)."""
    if action not in ACTIONS:
        return tr("Action inconnue.")
    if not valid_unit(unit):
        return tr("Nom de service invalide.")
    if action == "reload":                       # recharger la configuration ne coupe rien : permis même pour les services protégés
        return None
    if unit in PROTECTED and not (action == "restart" and unit in RESTART_OK):
        return tr("Le service {unit} est protégé : DUM ne l'arrête ni ne le redémarre (il couperait l'accès au serveur).", unit=unit)
    return None


def parse_list(out):
    """Transforme la sortie du script en {"granted": bool, "services": [dict]} (services triés : en échec d'abord)."""
    granted, reload_granted, units, files, section = False, False, [], {}, None
    for line in out.splitlines():
        if line.startswith("GRANT\t"):
            granted = line.split("\t", 1)[1].strip() == "1"
        elif line.startswith("GRANT_RELOAD\t"):
            reload_granted = line.split("\t", 1)[1].strip() == "1"
        elif line.startswith("@@"):
            section = line[2:].strip()
        elif section == "UNITS" and line.strip():
            parts = line.split(None, 4)
            while parts and not re.match(r"[A-Za-z0-9]", parts[0]):      # puce « ● » éventuelle
                parts.pop(0)
            if len(parts) >= 4:
                units.append({"unit": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3],
                              "description": parts[4].strip() if len(parts) > 4 else ""})
        elif section == "FILES" and line.strip():
            parts = line.split()
            if len(parts) >= 2:
                files[parts[0]] = parts[1]
    seen = set()
    services = []
    for u in units:
        if not valid_unit(u["unit"]) or u["load"] == "not-found":
            continue
        seen.add(u["unit"])
        u["enabled"] = files.get(u["unit"], "")
        services.append(u)
    for name, state in files.items():                                    # fichiers d'unité jamais chargés : inactifs
        if name not in seen and valid_unit(name):
            services.append({"unit": name, "load": "loaded", "active": "inactive", "sub": "dead", "description": "",
                             "enabled": state})
    for s in services:
        s["failed"] = s["active"] == "failed"
        s["running"] = s["active"] in ("active", "reloading", "activating")
        s["protected"] = s["unit"] in PROTECTED
        s["can_restart"] = s["unit"] not in PROTECTED or s["unit"] in RESTART_OK
        s["masked"] = s["load"] == "masked" or s["enabled"] == "masked"
        s["can_reload"] = s["running"] and not s["masked"]
    services.sort(key=lambda s: (not s["failed"], not s["running"], s["unit"]))
    return {"granted": granted, "reload_granted": granted and reload_granted, "services": services}


def _connect(hostname, port, ssh_user, private_key, fingerprint):
    """Retourne (client, None) ou (None, message d'erreur)."""
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
        return client, None
    except OnboardError as exc:
        return None, str(exc)
    except Exception as exc:
        return None, tr("Connexion impossible : {exc}", exc=exc)


def list_services(hostname, port, ssh_user, private_key, fingerprint):
    """Retourne {"ok", "error", "granted", "services"}. Ne lève pas d'exception."""
    base = {"ok": False, "error": None, "granted": False, "reload_granted": False, "services": []}
    client, error = _connect(hostname, port, ssh_user, private_key, fingerprint)
    if client is None:
        return {**base, "error": error}
    try:
        code, out, err = _run(client, _LIST_SCRIPT, timeout=45)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {**base, "error": tr("Lecture impossible : {exc}", exc=exc)}
    finally:
        client.close()
    if code != 0:
        return {**base, "error": _clean_err(err) or tr("Lecture impossible : {detail}", detail=tr("erreur inconnue"))}
    return {**base, "ok": True, **parse_list(out)}


def service_status(hostname, port, ssh_user, private_key, fingerprint, unit):
    """Retourne {"ok", "error", "output"} : sortie de « systemctl status » (lecture seule, sans sudo)."""
    if not valid_unit(unit):
        return {"ok": False, "error": tr("Nom de service invalide."), "output": ""}
    client, error = _connect(hostname, port, ssh_user, private_key, fingerprint)
    if client is None:
        return {"ok": False, "error": error, "output": ""}
    try:
        code, out, err = _run(client, _STATUS_SCRIPT.replace("__UNIT__", shlex.quote(unit)), timeout=30)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"ok": False, "error": tr("Lecture impossible : {exc}", exc=exc), "output": ""}
    finally:
        client.close()
    if code != 0:
        return {"ok": False, "error": _clean_err(err) or tr("Lecture impossible : {detail}", detail=tr("erreur inconnue")), "output": out}
    return {"ok": True, "error": None, "output": out.strip()}


def run_action(hostname, port, ssh_user, private_key, fingerprint, action, unit):
    """start / stop / restart. Retourne {"ok", "error", "output", "active"}. Ne lève pas d'exception."""
    refused = check_allowed(action, unit)
    if refused:
        return {"ok": False, "error": refused, "output": "", "active": ""}
    client, error = _connect(hostname, port, ssh_user, private_key, fingerprint)
    if client is None:
        return {"ok": False, "error": error, "output": "", "active": ""}
    script = _ACTION_SCRIPT.replace("__ACTION__", action).replace("__UNIT__", shlex.quote(unit))
    try:
        code, out, err = _run(client, script, timeout=150)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"ok": False, "error": tr("Connexion perdue : {exc}", exc=exc), "output": "", "active": ""}
    finally:
        client.close()
    if code != 0:
        return {"ok": False, "error": _clean_err(err) or tr("Échec de la commande."), "output": "", "active": ""}
    rc, active, text, in_out = None, "", [], False
    for line in out.splitlines():
        if in_out:
            text.append(line)
        elif line.startswith("RC\t"):
            rc = int(line.split("\t", 1)[1] or 1)
        elif line.startswith("ACTIVE\t"):
            active = line.split("\t", 1)[1].strip()
        elif line.startswith("@@OUT"):
            in_out = True
    output = "\n".join(text).strip()
    if rc == 0:
        return {"ok": True, "error": None, "output": output, "active": active}
    if "password is required" in output or "not allowed" in output or "may not run sudo" in output:
        return {"ok": False, "active": active, "output": output,
                "error": tr("Droit manquant : utiliser « Autoriser la gestion des services » (mot de passe admin requis).")}
    return {"ok": False, "active": active, "output": output, "error": output or tr("Échec de la commande.")}
