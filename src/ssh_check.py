# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Vérification de l'état des mises à jour d'un système (Debian/Ubuntu) via la clé de dum_agent.

run_check() ne touche PAS à la base : il prend les paramètres de connexion et retourne un dict.
Utilisable depuis le worker (périodique) comme depuis la page web (bouton « Vérifier maintenant »).

Ce que fait la vérification sur le serveur distant :
  - `sudo apt-get update`              (seule commande qui exige sudo ; autorisée par dum_agent) ;
  - `apt-get -s upgrade --with-new-pkgs` (SIMULATION : rien n'est installé) pour compter les paquets à mettre à jour ; l'option
                                       inclut ceux qui exigent un NOUVEAU paquet (méta-paquet linux-image-amd64 -> nouveau noyau),
                                       que `apt-get upgrade` seul laisse « retenus » sans jamais les signaler (rien n'est jamais retiré),
                                       dont ceux issus d'un dépôt « security » ;
  - `apt-get -s autoremove`            (SIMULATION) pour repérer les paquets devenus inutiles ;
  - présence de /var/run/reboot-required ;
  - relevé de l'OS, du noyau et de l'architecture.
"""
import re
import socket

import paramiko

from ssh_onboard import OnboardError, _clean_err, _run, connect
from i18n import tr

CHECK_TIMEOUT = 600   # secondes sans réponse tolérées (apt-get update peut être long)

# Script exécuté en tant que dum_agent (aucune donnée saisie par l'utilisateur n'y est injectée).
_CHECK_SCRIPT = r"""
export LC_ALL=C
APT_GET=$(command -v apt-get || true)
if [ -z "$APT_GET" ]; then echo "FATAL=apt-get introuvable sur ce système"; exit 0; fi

# Error-Mode=any : sans cette option, apt-get update renvoie 0 même si des dépôts sont injoignables
if OUT=$(sudo -n "$APT_GET" -o APT::Update::Error-Mode=any update -qq 2>&1); then
    echo "UPDATE_OK=1"
else
    echo "UPDATE_OK=0"
    echo "UPDATE_ERR=$(printf '%s' "$OUT" | tr '\n' ' ' | cut -c1-300)"
fi

# --with-new-pkgs : comme « apt upgrade » (et non « apt-get upgrade ») : installe les nouveaux paquets exigés par une mise à jour
# (nouveau noyau, bibliothèque dont le nom change) sans jamais rien supprimer. On ne compte que les paquets DÉJÀ installés
# (« Inst nom [ancienne version] … ») : le nouveau paquet tiré en dépendance n'est pas une mise à jour à part.
SIM=$("$APT_GET" -s upgrade --with-new-pkgs 2>/dev/null | grep -E '^Inst [^ ]+ \[' || true)
if [ -z "$SIM" ]; then
    echo "PENDING=0"
    echo "SECURITY=0"
else
    echo "PENDING=$(printf '%s\n' "$SIM" | wc -l)"
    echo "SECURITY=$(printf '%s\n' "$SIM" | grep -ci security || true)"
fi

# Détail des mises à jour (lignes « Inst nom [ancienne] (nouvelle origine) ») et inventaire des paquets installés
printf '%s\n' "$SIM" | awk 'NF {print "UPG\t" $0}'
# Paquets inutilisés (SIMULATION de « apt autoremove » : rien n'est supprimé)
"$APT_GET" -s autoremove 2>/dev/null | awk '/^Remv / {print "RMV\t" $2}' || true
dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n' 2>/dev/null \
    | awk -F'\t' '$4 ~ /^ii/ {print "PKG\t" $1 "\t" $2 "\t" $3 "\t" $5 "\t" $6}'

if [ -f /var/run/reboot-required ]; then echo "REBOOT=1"; else echo "REBOOT=0"; fi

. /etc/os-release 2>/dev/null || true
echo "OS_NAME=${NAME:-Linux}"
echo "OS_VERSION=${VERSION:-${VERSION_ID:-}}"
echo "KERNEL=$(uname -r)"
echo "ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)"
"""


# « Inst libssl3 [3.0.13-1] (3.0.14-1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) »
_INST_RE = re.compile(r"^Inst (\S+) \[([^\]]+)\] \((\S+) ([^)]*)\)")


def parse_packages(out, native_arch=""):
    """Extrait la liste des paquets installés d'une sortie de _CHECK_SCRIPT.

    Retourne une liste de dicts : name, version, arch, candidate (None = à jour), security (bool).
    Les paquets « à installer » (nouvelles dépendances, sans version installée) ne sont pas listés.
    Le suffixe de l'architecture native est retiré des noms (« libc6:amd64 » -> « libc6 »).
    """
    packages = {}
    for line in out.splitlines():
        if not line.startswith("PKG\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        _, name, version, arch = parts[:4]
        source = parts[4].strip() if len(parts) > 4 and parts[4].strip() else None         # paquet source (pour les CVE)
        source_version = parts[5].strip() if len(parts) > 5 and parts[5].strip() else None
        # dpkg écrit « libc6:amd64 » pour l'architecture native, apt écrit « libc6 » : on garde la forme courte
        # (l'architecture a sa propre colonne). Les architectures étrangères gardent leur suffixe (« libc6:i386 »).
        if native_arch and name.endswith(":" + native_arch):
            name = name[: -(len(native_arch) + 1)]
        packages[name] = {"name": name, "version": version, "arch": arch, "candidate": None, "security": False, "autoremovable": False,
                          "source": source, "source_version": source_version}

    for line in out.splitlines():
        if not line.startswith("UPG\t"):
            continue
        match = _INST_RE.match(line[4:])
        if not match:
            continue
        entry = packages.get(match.group(1))
        if entry is not None:
            entry["candidate"] = match.group(3)
            entry["security"] = "security" in match.group(4).lower()

    for line in out.splitlines():                       # paquets que « apt autoremove » retirerait
        if not line.startswith("RMV\t"):
            continue
        name = line[4:].strip()
        if native_arch and name.endswith(":" + native_arch):
            name = name[: -(len(native_arch) + 1)]
        entry = packages.get(name)
        if entry is not None:
            entry["autoremovable"] = True
    return list(packages.values())


def run_check(hostname, port, ssh_user, private_key, fingerprint):
    """Vérifie un système. Retourne toujours un dict, sans lever d'exception :

      status   "online" | "offline" | "error"
      error    message (None si tout va bien ; peut exister avec "online" = simple avertissement)
      et, si status == "online" : pending, security, reboot, os_name, os_version, kernel, architecture,
      packages (inventaire des paquets installés, voir parse_packages)
    """
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key,
                            expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"status": exc.kind, "error": str(exc)}
    except Exception as exc:   # clé illisible, etc.
        return {"status": "error", "error": tr("Connexion impossible : {exc}", exc=exc)}

    try:
        code, out, err = _run(client, _CHECK_SCRIPT, timeout=CHECK_TIMEOUT)
    except (socket.timeout, TimeoutError):
        return {"status": "error", "error": tr("Délai dépassé pendant la vérification (apt-get update trop long ?).")}
    except (paramiko.SSHException, OSError) as exc:
        return {"status": "offline", "error": tr("Connexion perdue pendant la vérification : {exc}", exc=exc)}
    finally:
        client.close()

    if code != 0:
        return {"status": "error", "error": tr("Échec de la vérification : {detail}", detail=_clean_err(err) or tr('erreur inconnue'))}

    info = dict(line.split("=", 1) for line in out.splitlines()
                if "=" in line and not line.startswith(("PKG\t", "UPG\t", "RMV\t")))
    if "FATAL" in info:
        return {"status": "error", "error": info["FATAL"]}

    result = {
        "status": "online",
        "error": None,
        "pending": int(info.get("PENDING", 0) or 0),
        "security": int(info.get("SECURITY", 0) or 0),
        "reboot": info.get("REBOOT") == "1",
        "os_name": info.get("OS_NAME", "").strip(),
        "os_version": info.get("OS_VERSION", "").strip(),
        "kernel": info.get("KERNEL", "").strip(),
        "architecture": info.get("ARCH", "").strip(),
        "packages": parse_packages(out, info.get("ARCH", "").strip()),
    }

    if info.get("UPDATE_OK") == "0":
        detail = info.get("UPDATE_ERR", "").strip()
        low = detail.lower()
        if "sudo" in low or "password is required" in low:
            # dum_agent n'a plus le droit d'utiliser sudo pour apt : à corriger, donc vraie erreur
            return {"status": "error", "error": tr("sudo/apt refusé pour {ssh_user} : {detail}", ssh_user=ssh_user, detail=detail)}
        # Dépôt injoignable, verrou apt... : le comptage reste utilisable mais peut être périmé
        result["error"] = tr("apt-get update a échoué (comptage possiblement périmé) : {detail}", detail=detail)
    return result
