# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Exécution d'une mise à jour (apt) sur un système, via la clé de dum_agent.

run_update() ne touche PAS à la base : il se connecte, lance apt-get, renvoie la sortie au fur et à mesure
(callback on_output) et retourne un dict. Il est appelé par le worker, jamais par une requête web
(une mise à jour peut durer plusieurs minutes).

Trois façons de l'utiliser (paramètre kind) :
  - "system"  : apt-get upgrade --with-new-pkgs : tous les paquets installés passent à leur dernière version ; apt peut
                installer les NOUVEAUX paquets que ces mises à jour exigent (nouveau noyau via linux-image-amd64…), comme
                « apt upgrade », mais ne retire JAMAIS aucun paquet (pas de changement de version de la distribution) ;
  - "dist-upgrade" : apt-get dist-upgrade : comme « upgrade », mais apt peut aussi installer de nouvelles dépendances et
                retirer des paquets devenus incompatibles (même garde-fou : jamais sudo, ssh, apt, dpkg) ;
  - "install" / "remove" / "purge" : apt-get install | remove | purge <paquet> (avec garde-fou : jamais sudo, ssh, apt, dpkg) ;
  - "autoremove" : apt-get autoremove (supprime les paquets installés automatiquement et devenus inutiles ; même garde-fou) ;
  - "package" : apt-get install --only-upgrade <paquet>  -> met à jour UN paquet déjà installé,
                n'installe jamais un paquet absent (et n'en désinstalle pas d'autre sauf dépendance imposée par apt).

Seul `sudo apt-get` est utilisé : c'est exactement le droit déjà accordé à dum_agent à l'enregistrement.
"""
import codecs
import re
import shlex
import socket
import time

import paramiko

from ssh_onboard import OnboardError, connect
from i18n import tr

UPDATE_TIMEOUT = 2 * 3600        # durée maximale d'une mise à jour
IDLE_TIMEOUT = 30 * 60           # sans aucune sortie pendant ce délai : on abandonne
MAX_OUTPUT = 200_000             # on garde la fin du journal au-delà
FLUSH_EVERY = 1.5                # secondes entre deux appels à on_output

# Noms de paquets Debian : minuscules, chiffres, + - . et éventuellement « :arch ». Ne commence jamais par « - ».
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]*(:[a-z0-9\-]+)?$")

MAX_PACKAGES = 200                # paquets par mise à jour ciblée

_APT_OPTS = "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"

_SCRIPT = r"""
exec 2>&1
export LC_ALL=C
APT_GET=$(command -v apt-get || true)
if [ -z "$APT_GET" ]; then echo "[DUM] apt-get introuvable sur ce système"; exit 127; fi

echo "[DUM] apt-get update"
sudo -n "$APT_GET" -o APT::Update::Error-Mode=any update -qq </dev/null \
    || echo "[DUM] apt-get update a échoué : on continue avec les listes de paquets actuelles"

__GUARD__
echo "[DUM] __LABEL__"
sudo -n "$APT_GET" __OPTS__ __ACTION__ </dev/null
CODE=$?
echo "[DUM] terminé, code de sortie $CODE"
exit $CODE
"""


# Opérations sur un paquet précis, ajoutées plus tard : installer, supprimer, supprimer avec la configuration.
PACKAGE_ACTIONS = {"install": "install", "remove": "remove", "purge": "purge"}

# Garde-fou exécuté sur le serveur AVANT l'opération : on simule, et on refuse si elle retirerait un paquet dont
# dépendent DUM ou l'accès au serveur (sudo, ssh, apt, dpkg). Indépendant de l'aperçu affiché dans le site.
_GUARD = r"""
SIM=$("$APT_GET" -s __ACTION__ </dev/null 2>&1) || true
if printf '%s\n' "$SIM" | grep -Eq '^(Remv|Purg) (sudo|openssh-server|ssh|apt|dpkg)( |$)'; then
    echo "[DUM] REFUS : cette opération retirerait un paquet indispensable à DUM ou au serveur (sudo, ssh, apt, dpkg) :"
    printf '%s\n' "$SIM" | grep -E '^(Remv|Purg) '
    exit 90
fi
"""


def build_script(kind, package=None):
    """Script exécuté sur le serveur. Seul `package` est injecté, après validation stricte + shlex.quote."""
    guard = ""
    if kind in PACKAGE_ACTIONS:
        if not package or not PACKAGE_RE.match(package):
            raise ValueError(tr("Nom de paquet invalide"))
        label = f"apt-get {PACKAGE_ACTIONS[kind]} {package}"
        action = f"{PACKAGE_ACTIONS[kind]} " + shlex.quote(package)
        guard = _GUARD.replace("__ACTION__", action)
    elif kind == "autoremove":
        label, action = "apt-get autoremove", "autoremove"
        guard = _GUARD.replace("__ACTION__", action)
    elif kind == "system":
        label, action = "apt-get upgrade --with-new-pkgs", "upgrade --with-new-pkgs"
    elif kind == "dist-upgrade":
        label, action = "apt-get dist-upgrade", "dist-upgrade"
        guard = _GUARD.replace("__ACTION__", action)
    elif kind == "package":
        names = (package or "").split()          # un ou plusieurs paquets, séparés par des espaces
        if not names or len(names) > MAX_PACKAGES or any(not PACKAGE_RE.match(n) for n in names):
            raise ValueError(tr("Nom de paquet invalide"))
        label = "apt-get install --only-upgrade " + " ".join(names)
        action = "install --only-upgrade " + " ".join(shlex.quote(n) for n in names)
    else:
        raise ValueError(tr("Type de mise à jour inconnu"))
    return (_SCRIPT.replace("__GUARD__", guard).replace("__LABEL__", label.replace('"', ""))
            .replace("__OPTS__", _APT_OPTS).replace("__ACTION__", action))


def run_update(hostname, port, ssh_user, private_key, fingerprint, kind, package=None, on_output=None):
    """Retourne {"ok": bool, "exit_code": int|None, "output": str, "error": str|None}. Ne lève pas d'exception."""
    try:
        script = build_script(kind, package)
    except ValueError as exc:
        return {"ok": False, "exit_code": None, "output": "", "error": str(exc)}

    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"ok": False, "exit_code": None, "output": "", "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "exit_code": None, "output": "", "error": tr("Connexion impossible : {exc}", exc=exc)}

    buf = ""
    last_flush = 0.0
    last_data = start = time.monotonic()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    error = None
    code = None
    try:
        # sh -c : même principe que le reste de DUM ; le script lui-même est passé entre guillemets protégés
        _, stdout, _ = client.exec_command("sh -c " + shlex.quote(script), get_pty=False)
        chan = stdout.channel
        while True:
            got = False
            while chan.recv_ready():
                buf += decoder.decode(chan.recv(8192))
                got = True
            now = time.monotonic()
            if got:
                last_data = now
                if len(buf) > MAX_OUTPUT:
                    buf = tr("[… début du journal tronqué …]") + "\n" + buf[-MAX_OUTPUT:]
                if on_output and now - last_flush >= FLUSH_EVERY:
                    on_output(buf)
                    last_flush = now
            if chan.exit_status_ready() and not chan.recv_ready():
                break
            if now - start > UPDATE_TIMEOUT:
                error = tr("Durée maximale dépassée : la mise à jour a été abandonnée côté DUM (elle peut continuer sur le serveur).")
                break
            if now - last_data > IDLE_TIMEOUT:
                error = tr("Aucune sortie depuis 30 minutes : suivi abandonné côté DUM (apt peut encore tourner sur le serveur).")
                break
            if not got:
                time.sleep(0.2)
        if error is None:
            code = chan.recv_exit_status()
    except (socket.timeout, TimeoutError):
        error = tr("Délai dépassé pendant la mise à jour.")
    except (paramiko.SSHException, OSError) as exc:
        error = tr("Connexion perdue pendant la mise à jour : {exc}", exc=exc)
    finally:
        client.close()

    buf += decoder.decode(b"", final=True)
    if on_output:
        on_output(buf)
    if error is None and code != 0:
        error = tr("apt-get a échoué (code {code}). Voir le journal.", code=code)
    return {"ok": error is None, "exit_code": code, "output": buf, "error": error}
