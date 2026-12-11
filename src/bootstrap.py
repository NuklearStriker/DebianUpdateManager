# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Chargement des deux clés de DUM : SECRET_KEY (sessions Flask) et DUM_FERNET_KEY (chiffrement des secrets stockés en base).

Les clés viennent UNIQUEMENT de fichiers, créés sur l'hôte dans /etc/dum (voir README « Protéger les clés ») :
    /etc/dum/dum_secret_key    ->  SECRET_KEY
    /etc/dum/dum_fernet_key    ->  DUM_FERNET_KEY
Dans Docker, docker-compose.yml les monte comme secrets : /run/secrets/dum_secret_key et /run/secrets/dum_fernet_key.
Aucune variable d'environnement, aucune génération automatique, rien n'est écrit dans le volume de données : si une clé
manque ou est illisible, DUM refuse de démarrer.
"""
import os

from cryptography.fernet import Fernet

# Dossiers essayés dans l'ordre : secrets Docker, puis l'emplacement sur l'hôte (lancement sans Docker)
KEY_DIRS = ("/run/secrets", "/etc/dum")
KEY_FILES = {"SECRET_KEY": "dum_secret_key", "DUM_FERNET_KEY": "dum_fernet_key"}


def _die(message):
    raise SystemExit("[DUM] " + message)


def _read(name):
    filename = KEY_FILES[name]
    paths = [os.path.join(d, filename) for d in KEY_DIRS]
    denied = None
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                value = f.read().strip()
        except FileNotFoundError:
            continue
        except PermissionError:
            denied = path
            continue
        except OSError as exc:
            _die(f"{name} : impossible de lire {path} ({exc.strerror or exc}).")
        if not value:
            _die(f"{name} : le fichier {path} est vide.")
        return value
    if denied:
        _die(f"{name} : accès refusé à {denied}. Le fichier doit être lisible par l'utilisateur de DUM "
             f"(uid/gid 10001 dans Docker) : sudo chgrp 10001 {denied} && sudo chmod 640 {denied}")
    _die(f"{name} : fichier introuvable ({' ou '.join(paths)}). Créez-le sur l'hôte dans /etc/dum/{filename} "
         "(voir README, « Les clés »).")


def load_keys():
    """Retourne (secret_key, fernet_key). Arrête le programme avec un message clair si une clé est absente ou invalide."""
    secret_key = _read("SECRET_KEY")
    fernet_key = _read("DUM_FERNET_KEY")
    try:
        Fernet(fernet_key.encode())
    except (ValueError, TypeError):
        _die("DUM_FERNET_KEY invalide : le fichier doit contenir 32 octets aléatoires encodés en base64 URL-safe "
             "(44 caractères), voir README.")
    return secret_key, fernet_key
