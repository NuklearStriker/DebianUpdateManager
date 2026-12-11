# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Lecture et modification des fichiers de sources apt d'un système, via la clé de dum_agent.

Aucun script n'est installé sur le serveur : les scripts ci-dessous vivent dans DUM et sont envoyés par SSH.
Côté serveur, dum_agent n'a que le droit sudo « tee <fichier> » pour chaque fichier de sources existant
(voir ssh_onboard._SUDOERS_BLOCK). Il ne peut donc écrire dans aucun autre fichier.

  list_sources()          lit les fichiers (lecture seule, sans sudo) et indique si l'écriture est autorisée ;
  apply_source_change()   écrit un fichier, vérifie par `apt-get update` et revient en arrière si la
                          modification casse les dépôts (utilisée par le worker).
"""
import base64
import hashlib
import re
import shlex
import socket

import paramiko

from ssh_onboard import OnboardError, _clean_err, _run, connect
from i18n import tr

MAX_FILE = 200_000      # octets
# Seuls ces chemins sont acceptés (miroir de ce qu'autorise le sudoers).
SOURCE_PATH_RE = re.compile(r"^/etc/apt/(sources\.list|sources\.list\.d/[A-Za-z0-9._-]+\.(list|sources))$")

# Nom d'un NOUVEAU fichier dans sources.list.d (apt ignore les autres extensions et caractères)
NEW_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(list|sources)$")

_LIST_SCRIPT = r"""
export LC_ALL=C
TEE=$(command -v tee || true)
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    [ ! -L "$f" ] || continue
    case "$(basename "$f")" in *[!A-Za-z0-9._-]*) continue ;; esac
    SIZE=$(wc -c < "$f")
    [ "$SIZE" -le 200000 ] || continue
    if [ -n "$TEE" ] && sudo -n -l "$TEE" "$f" >/dev/null 2>&1; then G=1; else G=0; fi
    printf 'FILE\t%s\t%s\t%s\n' "$f" "$G" "$(base64 -w0 < "$f")"
done
# Capacités : version de sudo, et droit de créer un NOUVEAU fichier (règle regex de sudoers)
SUDOVER=$(sudo -V 2>/dev/null | sed -n '1s/.*[Vv]ersion //p')
if [ -n "$TEE" ] && sudo -n -l "$TEE" /etc/apt/sources.list.d/dum-probe.list >/dev/null 2>&1; then C=1; else C=0; fi
printf 'META\t%s\t%s\n' "$SUDOVER" "$C"
true
"""


def normalize(content):
    """Fins de ligne Unix, une seule ligne vide finale. Lève ValueError si le contenu est refusé."""
    if "\x00" in content:
        raise ValueError(tr("Le fichier contient des caractères invalides."))
    text = content.replace("\r\n", "\n").replace("\r", "\n")
    text = text.rstrip("\n") + "\n" if text.strip() else ""
    if len(text.encode("utf-8")) > MAX_FILE:
        raise ValueError(tr("Fichier trop volumineux (200 Ko maximum)."))
    return text


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _connect(hostname, port, ssh_user, private_key, fingerprint):
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
        return client, None
    except OnboardError as exc:
        return None, str(exc)
    except Exception as exc:
        return None, tr("Connexion impossible : {exc}", exc=exc)


def regex_supported(version):
    """sudo >= 1.9.10 sait limiter un argument par expression régulière."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", version or "")
    return bool(m) and tuple(int(x) for x in m.groups()) >= (1, 9, 10)


def parse_meta(out):
    for line in out.splitlines():
        if line.startswith("META\t"):
            parts = (line.split("\t") + ["", ""])[1:3]
            return {"sudo_version": parts[0], "can_create": parts[1] == "1", "regex_supported": regex_supported(parts[0])}
    return {"sudo_version": "", "can_create": False, "regex_supported": False}


def parse_list(out):
    files = []
    for line in out.splitlines():
        if not line.startswith("FILE\t"):
            continue
        _, path, granted, b64 = (line.split("\t") + [""])[:4]
        if not SOURCE_PATH_RE.match(path):
            continue
        try:
            text = base64.b64decode(b64).decode("utf-8")
        except Exception:
            continue                      # fichier binaire / non UTF-8 : non modifiable ici
        files.append({"path": path, "granted": granted == "1", "content": text, "sha": digest(normalize(text))})
    return files


def list_sources(hostname, port, ssh_user, private_key, fingerprint):
    """Retourne {"ok", "error", "files": [{path, granted, content, sha}]}. Ne lève pas d'exception."""
    client, error = _connect(hostname, port, ssh_user, private_key, fingerprint)
    if error:
        return {"ok": False, "error": error, "files": []}
    try:
        code, out, err = _run(client, _LIST_SCRIPT, timeout=60)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"ok": False, "error": tr("Lecture impossible : {exc}", exc=exc), "files": []}
    finally:
        client.close()
    if code != 0:
        return {"ok": False, "error": tr("Lecture impossible : {detail}", detail=_clean_err(err) or tr('erreur inconnue')), "files": []}
    return {"ok": True, "error": None, "files": parse_list(out), **parse_meta(out)}


# ---------------------------------------------------------------------------
# Modification
# ---------------------------------------------------------------------------
def _read(client, path):
    """Contenu actuel du fichier ; None s'il n'existe pas (il sera alors créé par l'écriture)."""
    code, _, _ = _run(client, f"test -e {shlex.quote(path)}", timeout=30)
    if code != 0:
        return None
    code, out, err = _run(client, f"cat {shlex.quote(path)}", timeout=30)
    if code != 0:
        raise OnboardError(tr("Lecture de {path} impossible : {detail}", path=path, detail=_clean_err(err) or tr('erreur inconnue')))
    return out


def _write(client, path, content):
    """sudo -n tee <path> : seule commande autorisée pour écrire (le chemin est celui du sudoers)."""
    cmd = f"sudo -n tee {shlex.quote(path)} >/dev/null"
    stdin, stdout, stderr = client.exec_command(cmd, timeout=60)
    stdin.write(content)
    stdin.channel.shutdown_write()
    err = stderr.read().decode(errors="replace")
    code = stdout.channel.recv_exit_status()
    if code != 0:
        low = err.lower()
        if "password is required" in low or "not allowed" in low or "sorry" in low:
            raise OnboardError(tr("Droit d'écriture refusé par sudo : utiliser « Autoriser l'édition » avec le mot de passe admin."))
        raise OnboardError(tr("Écriture de {path} impossible : {detail}", path=path, detail=_clean_err(err) or tr('erreur inconnue')))


_UPDATE_SCRIPT = r"""
export LC_ALL=C
exec 2>&1
sudo -n "$(command -v apt-get)" -o APT::Update::Error-Mode=any update </dev/null
"""


def _apt_update(client):
    code, out, _ = _run(client, _UPDATE_SCRIPT, timeout=600)
    return code, out


def apply_source_change(hostname, port, ssh_user, private_key, fingerprint, path, content, on_output=None):
    """Écrit `content` dans `path`, vérifie avec apt-get update et annule si les dépôts se mettent en erreur.

    Retourne {"ok", "error", "output", "previous", "applied", "rolled_back"} ; ne lève pas d'exception.
      applied      : le fichier contient maintenant le nouveau contenu ;
      rolled_back  : le fichier a été remis dans son état d'origine après un échec d'apt-get update.
    Règle de validation : si apt-get update fonctionnait AVANT la modification et échoue APRÈS, on annule.
    Si les dépôts étaient déjà en erreur avant, on ne peut pas juger : la modification est conservée (avertissement).
    """
    log = []

    def say(text):
        log.append(text)
        if on_output:
            on_output("\n".join(log))

    result = {"ok": False, "error": None, "output": "", "previous": None, "applied": False, "rolled_back": False}

    def finish(error=None):
        result["error"] = error
        result["ok"] = error is None
        result["output"] = "\n".join(log)
        if on_output:
            on_output(result["output"])
        return result

    if not SOURCE_PATH_RE.match(path or ""):
        return finish(tr("Chemin de fichier refusé."))
    try:
        content = normalize(content)
    except ValueError as exc:
        return finish(str(exc))

    client, error = _connect(hostname, port, ssh_user, private_key, fingerprint)
    if error:
        return finish(error)
    try:
        current = _read(client, path)
        previous = "" if current is None else normalize(current)
        result["previous"] = previous
        if current is None:
            say(tr("[DUM] {path} n'existe pas : il sera créé.", path=path))
        if previous == content:
            say(tr("[DUM] {path} : contenu identique, rien à faire.", path=path))
            return finish()

        say(tr("[DUM] apt-get update avant modification (état de référence)…"))
        before_code, before_out = _apt_update(client)
        say(before_out.strip() or tr("(aucune sortie)"))
        say(tr("[DUM] apt-get update avant modification : OK") if before_code == 0 else tr("[DUM] apt-get update avant modification : en erreur (code {code})", code=before_code))

        say(tr("[DUM] écriture de {path}…", path=path))
        _write(client, path, content)
        result["applied"] = True

        say(tr("[DUM] apt-get update avec les nouvelles sources…"))
        after_code, after_out = _apt_update(client)
        say(after_out.strip() or tr("(aucune sortie)"))

        if after_code == 0:
            say(tr("[DUM] apt-get update : OK. Nouvelles sources en place."))
            return finish()

        if before_code == 0:
            say(tr("[DUM] apt-get update échoue (code {after_code}) alors qu'il fonctionnait avant : retour à l'état précédent…", after_code=after_code))
            _write(client, path, previous)
            result["applied"], result["rolled_back"] = False, True
            say(tr("[DUM] ancien contenu restauré."))
            return finish(tr("apt-get update a échoué avec les nouvelles sources : modification annulée, l'ancien fichier est restauré."))

        say(tr("[DUM] ATTENTION : apt-get update échoue, mais il échouait déjà avant la modification : impossible de savoir si elle est en cause, elle est conservée."))
        return finish()
    except OnboardError as exc:
        say(f"[DUM] {exc}")
        return finish(str(exc))
    except (socket.timeout, TimeoutError):
        say(tr("[DUM] délai dépassé."))
        return finish(tr("Délai dépassé pendant la modification.")
                      + ((" " + tr("Le fichier a été modifié : vérifier l'état du serveur.")) if result["applied"] else ""))
    except (paramiko.SSHException, OSError) as exc:
        say(tr("[DUM] connexion perdue : {exc}", exc=exc))
        suffix = (" " + tr("Le fichier a peut-être été modifié : vérifier l'état du serveur.")) if result["applied"] else ""
        return finish(tr("Connexion perdue pendant la modification : {exc}.{suffix}", exc=exc, suffix=suffix))
    finally:
        client.close()

