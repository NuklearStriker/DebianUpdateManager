# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Enregistrement d'un système Linux (Debian/Ubuntu) dans DUM.

Avec un compte administrateur (root, ou un utilisateur sudo) + son mot de passe, on :
  1. se connecte en SSH au serveur distant ;
  2. crée l'utilisateur "dum_agent" (sans mot de passe utilisable) ;
  3. génère une paire de clés ed25519 et pousse la clé publique dans ~dum_agent/.ssh/authorized_keys ;
  4. donne à dum_agent le droit d'utiliser apt / apt-get via sudo (sans mot de passe) ;
  5. vérifie en se reconnectant avec la nouvelle clé, puis relève les infos de la machine.

Le mot de passe administrateur n'est utilisé qu'en mémoire : il n'est jamais enregistré.
Toutes les opérations sont idempotentes (on peut relancer sans risque).
"""
import base64
import hashlib
import io
import re
import shlex
import socket

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from i18n import tr

AGENT_USER = "dum_agent"
CONNECT_TIMEOUT = 10


class OnboardError(Exception):
    """Erreur SSH ; le message est affichable tel quel à l'utilisateur.

    `kind` : "offline" (serveur injoignable : délai, réseau, protocole) ou "error" (autre : identifiants,
    empreinte, sudo...). Utilisé par la vérification périodique pour choisir l'état à afficher.
    """

    def __init__(self, message, kind="error"):
        super().__init__(message)
        self.kind = kind


# ---------------------------------------------------------------------------
# Clés
# ---------------------------------------------------------------------------
def generate_keypair():
    """Retourne (clé privée au format OpenSSH PEM, clé publique au format authorized_keys)."""
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode()
    public = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()
    return private, f"{public} {AGENT_USER}@DUM"


def _fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class _PinPolicy(paramiko.MissingHostKeyPolicy):
    """Mémorise l'empreinte du serveur ; si `expected` est fourni, refuse toute autre empreinte.

    Appelée AVANT l'authentification : un serveur usurpé ne reçoit jamais le mot de passe
    lors des connexions suivantes.
    """

    def __init__(self, expected=None):
        self.expected = expected
        self.fingerprint = None

    def missing_host_key(self, client, hostname, key):
        fp = _fingerprint(key)
        if self.expected and fp != self.expected:
            raise OnboardError(
                tr("L'empreinte SSH de {hostname} a changé (attendue {expected}, reçue {fp}). Connexion refusée : le serveur a peut-être été réinstallé ou usurpé.", hostname=hostname, expected=self.expected, fp=fp)
            )
        self.fingerprint = fp


def connect(hostname, port, username, *, password=None, private_key=None, expected_fingerprint=None):
    """Ouvre une connexion SSH. Retourne (client, empreinte_du_serveur)."""
    policy = _PinPolicy(expected_fingerprint)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(policy)
    pkey = paramiko.Ed25519Key.from_private_key(io.StringIO(private_key)) if private_key else None
    try:
        client.connect(
            hostname, port=port, username=username, password=password, pkey=pkey,
            timeout=CONNECT_TIMEOUT, banner_timeout=CONNECT_TIMEOUT, auth_timeout=CONNECT_TIMEOUT,
            look_for_keys=False, allow_agent=False,
        )
    except OnboardError:
        client.close()
        raise
    except paramiko.AuthenticationException:
        client.close()
        raise OnboardError(tr("Authentification refusée pour « {username} » sur {hostname}:{port}.", username=username, hostname=hostname, port=port))
    except (socket.timeout, TimeoutError):
        client.close()
        raise OnboardError(tr("Délai dépassé en se connectant à {hostname}:{port}.", hostname=hostname, port=port), kind="offline")
    except (paramiko.SSHException, OSError) as exc:
        client.close()
        raise OnboardError(tr("Connexion SSH impossible vers {hostname}:{port} : {exc}", hostname=hostname, port=port, exc=exc), kind="offline")
    return client, policy.fingerprint


# ---------------------------------------------------------------------------
# Exécution de commandes
# ---------------------------------------------------------------------------
def _run(client, script, *, sudo_password=None, use_sudo=False, timeout=120):
    """Exécute un script shell ; avec use_sudo, passe par `sudo -S` (mot de passe sur stdin)."""
    cmd = "sh -c " + shlex.quote("set -e\n" + script)
    if use_sudo:
        cmd = "sudo -S -p '' " + cmd
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    if use_sudo:
        stdin.write(sudo_password + "\n")
        stdin.flush()
    stdin.channel.shutdown_write()
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    return stdout.channel.recv_exit_status(), out, err


# Script exécuté en root sur le serveur distant. __PUBKEY__ est remplacé par la clé publique (déjà
# protégée par shlex.quote). Aucune donnée saisie par l'utilisateur n'y est injectée.
# Restriction de la clé de dum_agent. Les options « no-… » s'appliquent toujours (DUM n'a besoin ni de terminal, ni de
# redirection de ports, ni d'agent SSH, ni d'X11). « from= » limite la clé aux adresses de DUM : il vient du réglage
# « agent_key_from » (vide : aucune restriction ; « auto » : l'IP de DUM vue par le serveur pendant l'opération en cours).
AGENT_FROM = ""
_KEY_OPTIONS = "no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty"
_FROM_RE = re.compile(r"^[A-Za-z0-9.:*?!,/_-]+$")


def key_options(client_ip=None):
    """Options à placer devant la clé publique dans authorized_keys (chaîne validée, sans guillemets ni espaces)."""
    pattern = (AGENT_FROM or "").strip()
    if pattern.lower() == "auto":
        pattern = (client_ip or "").strip()
        if not pattern or not _FROM_RE.match(pattern):
            raise OnboardError(tr("Impossible de déterminer l'adresse IP de DUM vue par le serveur (réglage « auto »). "
                                  "Saisissez l'adresse dans Configuration > Connexions SSH."))
    elif pattern and not _FROM_RE.match(pattern):
        raise OnboardError(tr("Réglage « Restreindre la clé SSH » invalide."))
    return (f'from="{pattern}",' if pattern else "") + _KEY_OPTIONS


def _client_ip(admin):
    """Adresse IP de DUM telle que le serveur la voit (variable SSH_CLIENT de la session, sans sudo)."""
    _, out, _ = _run(admin, 'echo "${SSH_CLIENT%% *}"')
    return out.strip()


_SETUP_SCRIPT = r"""
APT_GET=$(command -v apt-get || true)
[ -n "$APT_GET" ] || { echo "Ce système n'utilise pas apt (ni Debian, ni Ubuntu ?)." >&2; exit 3; }
APT=$(command -v apt || echo "$APT_GET")

# sudo / visudo doivent exister
if ! command -v visudo >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive "$APT_GET" install -y sudo >/dev/null
fi

# Utilisateur dédié, sans mot de passe utilisable ('*' et non '!' : sshd refuse les comptes verrouillés)
id __USER__ >/dev/null 2>&1 || useradd -m -s /bin/bash __USER__
usermod -p '*' __USER__
HOME_DIR=$(getent passwd __USER__ | cut -d: -f6)

# Clé publique (remplace le contenu : ce compte appartient à DUM)
mkdir -p "$HOME_DIR/.ssh"
chmod 700 "$HOME_DIR/.ssh"
printf '%s %s\n' __KEYOPTS__ __PUBKEY__ > "$HOME_DIR/.ssh/authorized_keys"
chmod 600 "$HOME_DIR/.ssh/authorized_keys"
chown -R __USER__: "$HOME_DIR/.ssh"

__SUDOERS__
"""


# Bloc partagé (enregistrement + « Autoriser l'édition des sources »). Génère /etc/sudoers.d/__USER__ :
#   - apt-get / apt                                    (mises à jour) ;
#   - « tee <fichier> » pour CHAQUE fichier de sources apt existant, chemin exact (pas de joker, pas de lien
#     symbolique, noms sans caractère spécial) ;
#   - si sudo >= 1.9.10 : « tee » sur un nom de fichier simple *.list / *.sources dans sources.list.d (regex stricte).
# Aucun script n'est installé sur le serveur : DUM envoie le contenu par SSH au moment de la modification.
# Validé par visudo avant installation.
_SUDOERS_BLOCK = r"""
TEE=$(command -v tee)
TMP=$(mktemp)
{
    echo "# Géré par DUM - ne pas modifier"
    echo "__USER__ ALL=(root) NOPASSWD: $APT_GET, $APT"
    # Redémarrage : uniquement « systemctl reboot » (arguments exacts, rien d'autre de systemctl)
    SYSTEMCTL=$(command -v systemctl || true)
    if [ -n "$SYSTEMCTL" ]; then
        echo "__USER__ ALL=(root) NOPASSWD: $SYSTEMCTL reboot"
    fi
    # Services systemd : start / stop / restart / reload d'un service « nom.service » (jamais d'option ni de chemin : avec
    # « systemctl start /tmp/x.service », n'importe quelle commande s'exécuterait en root). Les noms protégés (ssh, dbus,
    # réseau…) sont aussi refusés par DUM ; sur un sudo ancien (sans expression régulière) on liste les services existants.
    if [ -n "$SYSTEMCTL" ]; then
        SVC_SUDO_VER=$(sudo -V 2>/dev/null | sed -n '1s/.*[Vv]ersion //p')
        if [ "$(printf '%s\n1.9.10\n' "$SVC_SUDO_VER" | sort -V | head -n1)" = "1.9.10" ]; then
            printf '%s %s\n' "__USER__ ALL=(root) NOPASSWD: $SYSTEMCTL" '^(start|stop|restart|reload) [A-Za-z0-9][A-Za-z0-9._@-]*[.]service$'
        else
            { "$SYSTEMCTL" list-unit-files --type=service --no-legend --no-pager --plain 2>/dev/null || true; } | awk '{print $1}' | while read -r u; do
                case "$u" in ""|*@.service|*[!A-Za-z0-9._@-]*|-*) continue ;; esac
                case "$u" in
                    ssh.service|sshd.service) echo "__USER__ ALL=(root) NOPASSWD: $SYSTEMCTL restart $u, $SYSTEMCTL reload $u" ;;
                    dbus.service|dbus-broker.service|networking.service|NetworkManager.service|systemd-networkd.service|systemd-logind.service|systemd-journald.service|systemd-udevd.service) echo "__USER__ ALL=(root) NOPASSWD: $SYSTEMCTL reload $u" ;;
                    *) echo "__USER__ ALL=(root) NOPASSWD: $SYSTEMCTL start $u, $SYSTEMCTL stop $u, $SYSTEMCTL restart $u, $SYSTEMCTL reload $u" ;;
                esac
            done
        fi
    fi
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] || continue
        [ ! -L "$f" ] || continue
        case "$(basename "$f")" in *[!A-Za-z0-9._-]*) continue ;; esac
        echo "__USER__ ALL=(root) NOPASSWD: $TEE $f"
    done
    # Création de NOUVEAUX fichiers sans mot de passe admin : sudo >= 1.9.10 accepte une expression régulière
    # stricte sur l'argument (un seul nom simple, pas de « / », pas d'espace, extension .list ou .sources).
    # Les anciens sudo n'ont que les jokers, qui laisseraient écrire ailleurs : on n'ajoute alors rien.
    SUDO_VER=$(sudo -V 2>/dev/null | sed -n '1s/.*[Vv]ersion //p')
    if [ "$(printf '%s\n1.9.10\n' "$SUDO_VER" | sort -V | head -n1)" = "1.9.10" ]; then
        printf '%s %s\n' "__USER__ ALL=(root) NOPASSWD: $TEE" '^/etc/apt/sources[.]list[.]d/[A-Za-z0-9][A-Za-z0-9._-]*[.](list|sources)$'
    fi
    # Fichiers créés par tee : toujours en 644, quel que soit l'umask de la session SSH
    echo "Defaults:__USER__ umask=022, umask_override"
} > "$TMP"
visudo -cf "$TMP" >/dev/null
install -m 440 -o root -g root "$TMP" /etc/sudoers.d/__USER__
rm -f "$TMP"
"""

_GRANT_SCRIPT = r"""
APT_GET=$(command -v apt-get || true)
[ -n "$APT_GET" ] || { echo "Ce système n'utilise pas apt." >&2; exit 3; }
APT=$(command -v apt || echo "$APT_GET")
id __USER__ >/dev/null 2>&1 || { echo "L'utilisateur __USER__ n'existe pas sur ce serveur." >&2; exit 5; }
command -v visudo >/dev/null 2>&1 || { echo "sudo/visudo introuvable sur ce serveur." >&2; exit 6; }
HOME_DIR=$(getent passwd __USER__ | cut -d: -f6)
AK="$HOME_DIR/.ssh/authorized_keys"
if [ -f "$AK" ]; then   # remet à jour les options (from=, no-pty…) devant la clé existante, sans la régénérer
    KEY=$(grep -Eo '(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9]+) [A-Za-z0-9+/=]+( .*)?$' "$AK" | head -n1 || true)
    if [ -n "$KEY" ]; then
        printf '%s %s\n' __KEYOPTS__ "$KEY" > "$AK.new"
        chmod 600 "$AK.new"; chown __USER__: "$AK.new"; mv -f "$AK.new" "$AK"
    fi
fi
__SUDOERS__
"""

_INFO_SCRIPT = r"""
. /etc/os-release 2>/dev/null || true
echo "HOSTNAME=$(hostname -s 2>/dev/null || hostname)"
echo "OS_NAME=${NAME:-Linux}"
echo "OS_VERSION=${VERSION:-${VERSION_ID:-}}"
echo "KERNEL=$(uname -r)"
echo "ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)"
sudo -n "$(command -v apt-get)" --version >/dev/null
echo "SUDO_OK=1"
"""


_SETUP_SCRIPT = _SETUP_SCRIPT.replace("__SUDOERS__", _SUDOERS_BLOCK)
_GRANT_SCRIPT = _GRANT_SCRIPT.replace("__SUDOERS__", _SUDOERS_BLOCK)

def _clean_err(err):
    lines = [l for l in err.splitlines() if l.strip() and not l.startswith("[sudo] password")]
    return " ".join(lines)[:300]


def _check_admin_result(code, err, admin_user, failure_label):
    """Transforme un échec d'exécution côté admin en OnboardError lisible."""
    if code == 0:
        return
    low = err.lower()
    if "incorrect password" in low or "sorry, try again" in low:
        raise OnboardError(tr("sudo a refusé le mot de passe de « {admin_user} ».", admin_user=admin_user))
    if "not in the sudoers" in low or "may not run sudo" in low:
        raise OnboardError(tr("« {admin_user} » n'a pas le droit d'utiliser sudo sur ce serveur.", admin_user=admin_user))
    raise OnboardError(tr("{failure_label} : {detail}", failure_label=failure_label, detail=_clean_err(err) or tr('erreur inconnue')))


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------
def onboard(hostname, port, admin_user, admin_password):
    """Prépare le serveur distant et retourne un dict prêt à enregistrer en base.

    Clés : private_key, fingerprint, hostname_remote, os_name, os_version, kernel, architecture.
    Lève OnboardError (message en français) en cas d'échec.
    """
    private_key, public_key = generate_keypair()

    admin, fingerprint = connect(hostname, port, admin_user, password=admin_password)
    try:
        # Sommes-nous root ? Sinon, il faudra sudo avec le mot de passe saisi.
        _, out, _ = _run(admin, "id -u")
        as_root = out.strip() == "0"

        opts = key_options(_client_ip(admin) if _wants_auto_ip() else None)
        script = (_SETUP_SCRIPT
                  .replace("__USER__", AGENT_USER)
                  .replace("__KEYOPTS__", shlex.quote(opts))
                  .replace("__PUBKEY__", shlex.quote(public_key)))
        code, out, err = _run(admin, script, sudo_password=admin_password, use_sudo=not as_root)
        _check_admin_result(code, err, admin_user, tr("Échec de la préparation du serveur"))
    finally:
        admin.close()

    # Vérification : connexion avec la NOUVELLE clé (empreinte du serveur épinglée) + droit sudo apt
    agent, _ = connect(hostname, port, AGENT_USER, private_key=private_key, expected_fingerprint=fingerprint)
    try:
        code, out, err = _run(agent, _INFO_SCRIPT)
    finally:
        agent.close()
    if code != 0 or "SUDO_OK=1" not in out:
        raise OnboardError(
            tr("Le compte {user} a été créé mais le test sudo/apt a échoué : {detail}", user=AGENT_USER, detail=_clean_err(err) or tr('erreur inconnue'))
        )

    info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return {
        "private_key": private_key,
        "fingerprint": fingerprint,
        "hostname_remote": info.get("HOSTNAME", "").strip(),
        "os_name": info.get("OS_NAME", "").strip(),
        "os_version": info.get("OS_VERSION", "").strip(),
        "kernel": info.get("KERNEL", "").strip(),
        "architecture": info.get("ARCH", "").strip(),
    }


# ---------------------------------------------------------------------------
# Désinscription
# ---------------------------------------------------------------------------
_CLEANUP_SCRIPT = r"""
rm -f /etc/sudoers.d/__USER__
if id __USER__ >/dev/null 2>&1; then
    pkill -KILL -u __USER__ 2>/dev/null || true
    userdel -r __USER__ >/dev/null 2>&1 || true
    if id __USER__ >/dev/null 2>&1; then
        echo "L'utilisateur __USER__ existe toujours après userdel (processus actifs ?)." >&2
        exit 4
    fi
fi
"""


def cleanup(hostname, port, admin_user, admin_password, expected_fingerprint):
    """Supprime dum_agent (utilisateur, clé autorisée, droits sudo) sur le serveur distant.

    L'empreinte SSH enregistrée est vérifiée avant d'envoyer le mot de passe administrateur.
    Idempotent : ne fait rien si dum_agent n'existe déjà plus.
    """
    admin, _ = connect(hostname, port, admin_user, password=admin_password,
                       expected_fingerprint=expected_fingerprint)
    try:
        _, out, _ = _run(admin, "id -u")
        as_root = out.strip() == "0"
        script = _CLEANUP_SCRIPT.replace("__USER__", AGENT_USER)
        code, out, err = _run(admin, script, sudo_password=admin_password, use_sudo=not as_root)
        _check_admin_result(code, err, admin_user, tr("Échec du nettoyage du serveur"))
    finally:
        admin.close()


# ---------------------------------------------------------------------------
# Autorisation d'éditer les sources apt sur un serveur déjà enregistré
# ---------------------------------------------------------------------------
def _wants_auto_ip():
    return (AGENT_FROM or "").strip().lower() == "auto"


def _verify_agent(hostname, port, fingerprint, agent_key):
    """Après une mise à jour des droits/options : la clé de dum_agent doit toujours être acceptée par le serveur."""
    if not agent_key:
        return
    try:
        agent, _ = connect(hostname, port, AGENT_USER, private_key=agent_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        raise OnboardError(tr("Droits mis à jour, mais la connexion de {user} échoue maintenant : {detail} Vérifiez le réglage "
                              "« Restreindre la clé SSH » (Configuration > Connexions SSH) puis refaites l'autorisation.",
                              user=AGENT_USER, detail=str(exc)))
    agent.close()


def grant_sources(hostname, port, admin_user, admin_password, expected_fingerprint, agent_key=None):
    """Met à jour les droits sudo de dum_agent (apt + écriture des fichiers de sources apt existants).

    À refaire si un nouveau fichier est ajouté dans /etc/apt/sources.list.d/. Le mot de passe administrateur
    sert uniquement à cette connexion, il n'est jamais stocké. Lève OnboardError en cas d'échec.
    """
    admin, _ = connect(hostname, port, admin_user, password=admin_password,
                       expected_fingerprint=expected_fingerprint)
    try:
        _, out, _ = _run(admin, "id -u")
        as_root = out.strip() == "0"
        opts = key_options(_client_ip(admin) if _wants_auto_ip() else None)
        script = _GRANT_SCRIPT.replace("__USER__", AGENT_USER).replace("__KEYOPTS__", shlex.quote(opts))
        code, out, err = _run(admin, script, sudo_password=admin_password, use_sudo=not as_root)
        _check_admin_result(code, err, admin_user, tr("Échec de la mise à jour des droits"))
    finally:
        admin.close()
    _verify_agent(hostname, port, expected_fingerprint, agent_key)


# ---------------------------------------------------------------------------
# Création d'un nouveau fichier de sources apt
# ---------------------------------------------------------------------------
_CREATE_SCRIPT = r"""
F=__FILE__
[ ! -e "$F" ] || { echo "Ce fichier existe déjà sur le serveur." >&2; exit 7; }
: > "$F"
chmod 644 "$F"
"""


def create_source_file(hostname, port, admin_user, admin_password, expected_fingerprint, path, agent_key=None):
    """Crée un fichier de sources apt VIDE (root, 644) puis met à jour les droits sudo de dum_agent pour qu'il
    puisse y écrire (même règle que grant_sources). `path` doit avoir été validé par l'appelant.
    Le contenu est ensuite écrit par dum_agent (tâche du worker). Mot de passe admin jamais stocké."""
    admin, _ = connect(hostname, port, admin_user, password=admin_password,
                       expected_fingerprint=expected_fingerprint)
    try:
        _, out, _ = _run(admin, "id -u")
        as_root = out.strip() == "0"
        opts = key_options(_client_ip(admin) if _wants_auto_ip() else None)
        script = ((_CREATE_SCRIPT.replace("__FILE__", shlex.quote(path)) + _GRANT_SCRIPT)
                  .replace("__USER__", AGENT_USER).replace("__KEYOPTS__", shlex.quote(opts)))
        code, out, err = _run(admin, script, sudo_password=admin_password, use_sudo=not as_root)
        _check_admin_result(code, err, admin_user, tr("Échec de la création du fichier"))
    finally:
        admin.close()
    _verify_agent(hostname, port, expected_fingerprint, agent_key)
