# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Redémarrage d'un système via la clé de dum_agent (droit sudo : « systemctl reboot » uniquement).

  probe()       lecture seule (sans rien modifier) : joignable ? droit de redémarrer ? sessions ouvertes ?
  run_reboot()  lance le redémarrage, attend que le serveur s'éteigne puis revienne (boot_id différent) ;
                appelé par le worker, jamais par une requête web (un redémarrage dure plusieurs minutes).
"""
import shlex
import socket
import time

import paramiko

from ssh_onboard import OnboardError, _clean_err, _run, connect
from i18n import tr

DOWN_WAIT = 180            # secondes d'attente maximale avant de constater que le serveur s'est éteint
UP_WAIT = 15 * 60          # durée maximale d'attente du retour du serveur (depuis l'ordre de redémarrage)
POLL = 5                   # secondes entre deux tentatives de connexion

_PROBE_SCRIPT = r"""
export LC_ALL=C
SC=$(command -v systemctl || true)
if [ -n "$SC" ] && sudo -n -l "$SC" reboot >/dev/null 2>&1; then G=1; else G=0; fi
printf 'GRANT\t%s\n' "$G"
printf 'BOOT\t%s\n' "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
printf 'UPTIME\t%s\n' "$(cut -d' ' -f1 /proc/uptime 2>/dev/null || true)"
printf 'USERS\t%s\n' "$(who 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')"
if [ -f /var/run/reboot-required ]; then R=1; else R=0; fi
printf 'REBOOT\t%s\n' "$R"
true
"""

# Lance l'ordre en arrière-plan, après 2 s : la commande SSH se termine proprement avant l'arrêt du serveur.
_REBOOT_SCRIPT = r"""
SC=$(command -v systemctl || true)
[ -n "$SC" ] || { echo "systemctl introuvable sur ce serveur." >&2; exit 4; }
nohup sh -c "sleep 2; exec sudo -n $SC reboot" >/dev/null 2>&1 </dev/null &
true
"""


def parse_probe(out):
    info = {"granted": False, "boot_id": "", "uptime": None, "users": [], "reboot_required": False}
    for line in out.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        key, val = parts[0], parts[1].strip()
        if key == "GRANT":
            info["granted"] = val == "1"
        elif key == "BOOT":
            info["boot_id"] = val
        elif key == "UPTIME":
            try:
                info["uptime"] = int(float(val))
            except ValueError:
                pass
        elif key == "USERS":
            info["users"] = val.split()
        elif key == "REBOOT":
            info["reboot_required"] = val == "1"
    return info


def probe(hostname, port, ssh_user, private_key, fingerprint):
    """Retourne {"status": "ok"|"offline"|"error", "error", granted, boot_id, uptime, users, reboot_required}."""
    base = {"status": "error", "error": None, "granted": False, "boot_id": "", "uptime": None, "users": [],
            "reboot_required": False}
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {**base, "status": "offline" if exc.kind == "offline" else "error", "error": str(exc)}
    except Exception as exc:
        return {**base, "status": "offline", "error": tr("Connexion impossible : {exc}", exc=exc)}
    try:
        code, out, err = _run(client, _PROBE_SCRIPT, timeout=30)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {**base, "error": tr("Lecture impossible : {exc}", exc=exc)}
    finally:
        client.close()
    if code != 0:
        return {**base, "error": tr("Lecture impossible : {detail}", detail=_clean_err(err) or tr('erreur inconnue'))}
    return {**base, "status": "ok", **parse_probe(out)}


def _boot_id(client):
    code, out, _ = _run(client, "cat /proc/sys/kernel/random/boot_id", timeout=20)
    return out.strip() if code == 0 else ""


def run_reboot(hostname, port, ssh_user, private_key, fingerprint, on_output=None, on_boot_id=None,
               down_wait=DOWN_WAIT, up_wait=UP_WAIT, poll=POLL):
    """Retourne {"ok", "exit_code", "output", "error"}. Ne lève pas d'exception.

    exit_code : 0 = redémarré ; 1 = le serveur répond mais n'a pas redémarré ; None = injoignable.
    on_boot_id(boot_id) : appelé AVANT l'envoi de l'ordre, pour que le worker conserve l'identifiant de démarrage :
    si le worker est lui-même arrêté par ce redémarrage (serveur hébergeant DUM), il reprend l'attente au relancement
    (resume_reboot) au lieu de déclarer un échec.
    """
    log = []

    def say(text):
        log.append(text)
        if on_output:
            on_output("\n".join(log))

    def finish(ok, code, error=None):
        out = "\n".join(log)
        if on_output:
            on_output(out)
        return {"ok": ok, "exit_code": code, "output": out, "error": error}

    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        say(f"[DUM] {exc}")
        return finish(False, None, str(exc))
    except Exception as exc:
        say(tr("[DUM] Connexion impossible : {exc}", exc=exc))
        return finish(False, None, tr("Connexion impossible : {exc}", exc=exc))

    try:
        info_code, info_out, _ = _run(client, _PROBE_SCRIPT, timeout=30)
        info = parse_probe(info_out) if info_code == 0 else {}
        before = info.get("boot_id") or _boot_id(client)
        if not before:
            say(tr("[DUM] Impossible de lire l'identifiant de démarrage (boot_id) : le retour du serveur ne pourrait pas être vérifié."))
            return finish(False, 1, tr("Redémarrage non lancé : identifiant de démarrage illisible."))
        if not info.get("granted"):
            say(tr("[DUM] REFUS : dum_agent n'a pas le droit « sudo systemctl reboot » sur ce serveur."))
            return finish(False, 1, tr("Droit de redémarrage manquant : utiliser « Autoriser le redémarrage » (mot de passe admin requis)."))
        if info.get("users"):
            say(tr("[DUM] Sessions ouvertes : {users}", users=', '.join(info['users'])))
        if on_boot_id:
            on_boot_id(before)
        say(tr("[DUM] Ordre de redémarrage envoyé (systemctl reboot)…"))
        code, _, err = _run(client, _REBOOT_SCRIPT, timeout=30)
        if code != 0:
            say(tr("[DUM] {detail}", detail=_clean_err(err) or tr("échec de l'ordre de redémarrage")))
            return finish(False, 1, tr("L'ordre de redémarrage n'a pas pu être lancé."))
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        say(tr("[DUM] Connexion perdue avant l'ordre de redémarrage : {exc}", exc=exc))
        return finish(False, None, tr("Connexion perdue : {exc}", exc=exc))
    finally:
        client.close()

    return _wait_for_reboot(hostname, port, ssh_user, private_key, fingerprint, before, say, finish,
                            down_wait, up_wait, poll)


def _wait_for_reboot(hostname, port, ssh_user, private_key, fingerprint, before, say, finish, down_wait, up_wait, poll):
    """Attend l'arrêt puis le retour du serveur (boot_id différent de `before`)."""
    start = time.monotonic()
    went_down = False
    last_err = None
    while time.monotonic() - start < up_wait:
        time.sleep(poll)
        elapsed = int(time.monotonic() - start)
        try:
            c2, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
        except OnboardError as exc:
            if exc.kind != "offline":              # empreinte changée, authentification refusée… : inutile d'attendre
                say(f"[DUM] {exc}")
                return finish(False, None, str(exc))
            last_err = str(exc)
            if not went_down:
                went_down = True
                say(tr("[DUM] Serveur arrêté (après {elapsed} s), attente de son retour…", elapsed=elapsed))
            continue
        except Exception as exc:
            last_err = str(exc)
            if not went_down:
                went_down = True
                say(tr("[DUM] Serveur arrêté (après {elapsed} s), attente de son retour…", elapsed=elapsed))
            continue
        try:
            now_id = _boot_id(c2)
        except Exception as exc:
            last_err = str(exc)
            continue
        finally:
            c2.close()
        if now_id and now_id != before:
            say(tr("[DUM] Serveur de nouveau joignable après {elapsed} s : redémarrage confirmé (nouveau démarrage détecté).", elapsed=elapsed))
            return finish(True, 0)
        if not went_down and elapsed >= down_wait:
            say(tr("[DUM] Le serveur répond toujours depuis {down_wait} s sans avoir redémarré.", down_wait=down_wait))
            return finish(False, 1, tr("Le serveur n'a pas redémarré (toujours le même démarrage après l'ordre)."))
    waited = tr("{minutes} min", minutes=up_wait // 60) if up_wait >= 60 else tr("{seconds} s", seconds=up_wait)
    if went_down:
        say(tr("[DUM] Le serveur n'est pas revenu après {waited}.", waited=waited))
        return finish(False, None, tr("Le serveur ne répond plus {waited} après le redémarrage.", waited=waited))
    say(tr("[DUM] Le serveur n'a pas redémarré dans le délai imparti."))
    return finish(False, 1, tr("Le serveur n'a pas redémarré dans le délai imparti."))


def resume_reboot(hostname, port, ssh_user, private_key, fingerprint, before, previous_output="", on_output=None,
                  down_wait=DOWN_WAIT, up_wait=UP_WAIT, poll=POLL):
    """Reprend l'attente d'un redémarrage dont le worker a été interrompu (il tournait sur le serveur redémarré).

    `before` : boot_id relevé avant l'ordre. Même résultat que run_reboot().
    """
    log = [previous_output] if previous_output else []

    def say(text):
        log.append(text)
        if on_output:
            on_output("\n".join(log))

    def finish(ok, code, error=None):
        out = "\n".join(log)
        if on_output:
            on_output(out)
        return {"ok": ok, "exit_code": code, "output": out, "error": error}

    say(tr("[DUM] Le worker a été relancé pendant le redémarrage (il s'exécute peut-être sur ce serveur) : reprise de la vérification."))
    return _wait_for_reboot(hostname, port, ssh_user, private_key, fingerprint, before, say, finish,
                            down_wait, up_wait, poll)
