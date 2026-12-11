# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Réglages de DUM modifiables depuis le site (menu roue dentée > Configuration).

Chaque réglage a une valeur par défaut ; si une variable d'environnement du même nom existe (ancien fonctionnement
via docker-compose), elle sert de valeur de départ. Une valeur enregistrée depuis le site l'emporte toujours.
Ce module ne dépend pas de la base : la lecture / écriture est dans app.py (modèle Setting).
Ne passent PAS par ici (ils doivent exister avant la base) : SECRET_KEY, DUM_FERNET_KEY, DATABASE_PATH.
"""
import os
import re

import i18n
from i18n import N_, tr

THEME_MODES = [("light", N_("Clair"), "fa-sun"), ("dark", N_("Sombre"), "fa-moon"), ("auto", N_("Automatique"), "fa-circle-half-stroke")]
ACCENTS = [("blue", N_("Bleu"), "#0d6efd"), ("violet", N_("Violet"), "#6f42c1"), ("teal", N_("Turquoise"), "#13897f"),
           ("orange", N_("Orange"), "#d9640b"), ("rose", N_("Rose"), "#c2255c"), ("slate", N_("Ardoise"), "#475569")]

# type : "int" | "float" | "bool" | "choice"
GROUPS = [
    ("security", N_("Sécurité et session"), "fa-shield-halved"),
    ("worker", N_("Vérifications et mises à jour (worker)"), "fa-gears"),
    ("ssh", N_("Connexions SSH"), "fa-terminal"),
    ("cve", N_("Vulnérabilités (CVE)"), "fa-bug"),
    ("history", N_("Historique"), "fa-clock-rotate-left"),
    ("appearance", N_("Apparence et langue"), "fa-palette"),
    ("logging", N_("Journalisation"), "fa-file-lines"),
]
LOG_LEVELS = [("DEBUG", N_("DEBUG : tout, consultations de pages comprises")), ("INFO", N_("INFO : actions et événements")),
              ("WARNING", N_("WARNING : avertissements et erreurs")), ("ERROR", N_("ERROR : erreurs seulement"))]

DEFINITIONS = [
    {"key": "session_timeout_minutes", "env": "SESSION_TIMEOUT_MINUTES", "group": "security", "type": "float",
     "default": 30, "min": 1, "max": 1440, "unit": N_("min"), "label": N_("Déconnexion automatique"),
     "help": N_("Durée d'inactivité avant la fermeture de la session.")},
    {"key": "session_cookie_secure", "env": "SESSION_COOKIE_SECURE", "group": "security", "type": "bool",
     "default": False, "label": N_("Cookie de session « Secure »"),
     "help": N_("À activer uniquement si le site est servi en HTTPS : en HTTP simple, plus personne ne pourrait se connecter.")},
    {"key": "login_max_attempts", "env": "LOGIN_MAX_ATTEMPTS", "group": "security", "type": "int",
     "default": 5, "min": 0, "max": 100, "label": N_("Échecs de connexion avant blocage"),
     "help": N_("Après ce nombre d'échecs pour un même identifiant depuis une même adresse IP (ou 3 fois plus depuis une même IP), la connexion est refusée pendant la durée ci-dessous. 0 = pas de blocage.")},
    {"key": "login_lockout_minutes", "env": "LOGIN_LOCKOUT_MINUTES", "group": "security", "type": "int",
     "default": 15, "min": 1, "max": 1440, "unit": N_("min"), "label": N_("Durée du blocage"),
     "help": N_("Les échecs plus anciens que cette durée ne comptent plus.")},
    {"key": "password_min_length", "env": "PASSWORD_MIN_LENGTH", "group": "security", "type": "int",
     "default": 10, "min": 8, "max": 128, "label": N_("Longueur minimale des mots de passe"),
     "help": N_("S'applique aux changements et aux créations de comptes ; les mots de passe existants ne sont pas touchés.")},
    {"key": "security_csp", "env": "SECURITY_CSP", "group": "security", "type": "bool", "default": True,
     "label": N_("En-tête Content-Security-Policy"),
     "help": N_("Limite les ressources chargées par les pages à celles de DUM. À désactiver seulement si une page cesse de fonctionner derrière un proxy qui modifie les pages.")},
    {"key": "cve_enabled", "env": "CVE_ENABLED", "group": "cve", "type": "bool", "default": True,
     "label": N_("Analyser les CVE des paquets installés"),
     "help": N_("Le worker télécharge la base du Debian Security Tracker et la croise avec l'inventaire des paquets de chaque système.")},
    {"key": "cve_refresh_hours", "env": "CVE_REFRESH_HOURS", "group": "cve", "type": "int", "default": 24, "min": 1, "max": 168,
     "unit": N_("heures"), "label": N_("Actualisation de la base Debian"),
     "help": N_("Intervalle entre deux téléchargements. Le téléchargement est conditionnel : rien n'est transféré si la base n'a pas changé.")},
    {"key": "cve_debian_url", "env": "CVE_DEBIAN_URL", "group": "cve", "type": "text", "default": "https://security-tracker.debian.org/tracker/data/json",
     "maxlen": 300, "pattern": r"https?://[A-Za-z0-9._~:/?&=%@+-]+", "label": N_("Adresse de la base Debian"),
     "help": N_("Source du JSON du Debian Security Tracker (miroir interne possible). Le proxy d'entreprise éventuel se règle par HTTPS_PROXY dans le docker-compose.")},
    {"key": "cve_nvd_enabled", "env": "CVE_NVD_ENABLED", "group": "cve", "type": "bool", "default": True,
     "label": N_("Enrichir avec l'API NVD"),
     "help": N_("Ajoute le score CVSS, la gravité et la description de chaque CVE. La clé API se saisit dans le cadre « Clé API NVD » plus bas.")},
    {"key": "check_interval_minutes", "env": "CHECK_INTERVAL_MINUTES", "group": "worker", "type": "float",
     "default": 360, "min": 5, "max": 10080, "unit": N_("min"), "label": N_("Intervalle de vérification"),
     "help": N_("Délai entre deux vérifications d'un serveur en ligne (360 = 6 h).")},
    {"key": "check_retry_minutes", "env": "CHECK_RETRY_MINUTES", "group": "worker", "type": "float",
     "default": 15, "min": 1, "max": 1440, "unit": N_("min"), "label": N_("Nouvel essai après échec"),
     "help": N_("Délai avant de réessayer un serveur injoignable ou en erreur.")},
    {"key": "check_parallel", "env": "CHECK_PARALLEL", "group": "worker", "type": "int",
     "default": 5, "min": 1, "max": 50, "label": N_("Vérifications en parallèle"),
     "help": N_("Nombre de serveurs contrôlés en même temps.")},
    {"key": "job_parallel", "env": "JOB_PARALLEL", "group": "worker", "type": "int",
     "default": 5, "min": 1, "max": 50, "label": N_("Opérations en parallèle"),
     "help": N_("Nombre de serveurs sur lesquels des mises à jour / installations tournent en même temps.")},
    {"key": "ssh_connect_timeout", "env": "SSH_CONNECT_TIMEOUT", "group": "ssh", "type": "int",
     "default": 10, "min": 3, "max": 120, "unit": N_("s"), "label": N_("Délai de connexion SSH"),
     "help": N_("Au-delà, un serveur est déclaré injoignable.")},
    {"key": "job_retention_days", "env": "JOB_RETENTION_DAYS", "group": "history", "type": "int",
     "default": 90, "min": 0, "max": 3650, "unit": N_("jours"), "label": N_("Conservation de l'historique des opérations"),
     "help": N_("Les opérations terminées plus anciennes sont supprimées par le worker. 0 = conserver sans limite (la base grossit alors indéfiniment).")},
    {"key": "default_theme", "env": "DEFAULT_THEME", "group": "appearance", "type": "choice", "default": "light",
     "choices": [(k, l) for k, l, _i in THEME_MODES], "label": N_("Mode par défaut"),
     "help": N_("Appliqué aux utilisateurs qui n'ont pas choisi le leur (menu utilisateur) et à la page de connexion.")},
    {"key": "default_language", "env": "DEFAULT_LANGUAGE", "group": "appearance", "type": "choice", "default": "fr",
     "choices": i18n.languages, "label": N_("Langue par défaut"),
     "help": N_("Langue des utilisateurs qui n'ont pas choisi la leur et de la page de connexion. La liste vient des fichiers du dossier translations/.")},
    {"key": "default_accent", "env": "DEFAULT_ACCENT", "group": "appearance", "type": "choice", "default": "blue",
     "choices": [(k, l) for k, l, _i in ACCENTS], "label": N_("Couleur par défaut"),
     "help": N_("Couleur d'accent (boutons, liens, onglets) par défaut.")},
    {"key": "agent_key_from", "env": "AGENT_KEY_FROM", "group": "ssh", "type": "text", "default": "", "maxlen": 200,
     "pattern": r"[A-Za-z0-9.:*?!,/_-]*", "placeholder": "auto",
     "label": N_("Restreindre la clé SSH de dum_agent à"),
     "help": N_("Vide : aucune restriction. « auto » (recommandé) : l'adresse IP de DUM telle que le serveur la voit lors de l'enregistrement ou d'une autorisation. Sinon : liste séparée par des virgules (IP, réseau 10.0.0.0/24, motif 192.168.1.*). Avec Docker, c'est l'IP de l'hôte qui est vue. S'applique aux nouveaux serveurs et à chaque « Autoriser » ; si l'IP de DUM change, refaire l'autorisation (mot de passe admin).")},
    {"key": "log_enabled", "env": "LOG_ENABLED", "group": "logging", "type": "bool", "default": True,
     "label": N_("Écrire les journaux dans des fichiers"),
     "help": N_("Fichiers dum.log (site) et worker.log (worker), dans le dossier logs/ du volume de données. Désactivé : plus de fichiers.")},
    {"key": "log_level_site", "env": "LOG_LEVEL_SITE", "group": "logging", "type": "choice", "default": "INFO",
     "choices": LOG_LEVELS, "label": N_("Niveau du journal du site (dum.log)"),
     "help": N_("INFO : connexions, modifications, opérations planifiées. DEBUG ajoute chaque page consultée.")},
    {"key": "log_level_worker", "env": "LOG_LEVEL_WORKER", "group": "logging", "type": "choice", "default": "INFO",
     "choices": LOG_LEVELS, "label": N_("Niveau du journal du worker (worker.log)"),
     "help": N_("INFO : vérifications, début et fin des opérations. DEBUG ajoute le détail de chaque cycle.")},
    {"key": "log_format", "env": "LOG_FORMAT", "group": "logging", "type": "choice", "default": "text",
     "choices": [("text", N_("Texte (lisible)")), ("json", N_("JSON (une ligne par événement)"))],
     "label": N_("Format"), "help": N_("JSON facilite l'import dans un outil d'analyse (ELK, Graylog, Loki…).")},
    {"key": "log_max_mb", "env": "LOG_MAX_MB", "group": "logging", "type": "int", "default": 10, "min": 1, "max": 1000,
     "unit": N_("Mo"), "label": N_("Taille maximale d'un fichier"),
     "help": N_("Au-delà, le fichier passe en dum.log.1, dum.log.2…")},
    {"key": "log_backups", "env": "LOG_BACKUPS", "group": "logging", "type": "int", "default": 5, "min": 1, "max": 100,
     "label": N_("Fichiers conservés"), "help": N_("Nombre d'anciens fichiers gardés par journal ; les plus anciens sont supprimés.")},
    {"key": "log_console", "env": "LOG_CONSOLE", "group": "logging", "type": "bool", "default": True,
     "label": N_("Écrire aussi sur la sortie standard"),
     "help": N_("Visible avec « docker logs dum » et « docker logs dum-worker ».")},
]
BY_KEY = {d["key"]: d for d in DEFINITIONS}


def _cast(definition, raw):
    kind = definition["type"]
    if kind == "choice":
        value = str(raw).strip()
        choices = definition["choices"]() if callable(definition["choices"]) else definition["choices"]
        if value not in [k for k, _c in choices]:
            raise ValueError(tr("choix invalide"))
        return value
    if kind == "text":
        value = str(raw).strip()
        if len(value) > definition.get("maxlen", 200) or not re.fullmatch(definition.get("pattern", r".*"), value):
            raise ValueError(tr("saisie invalide"))
        return value
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "yes", "on", "oui")
    try:
        value = float(str(raw).strip().replace(",", ".")) if kind == "float" else int(str(raw).strip())
    except ValueError:
        raise ValueError(tr("saisie invalide"))
    if value != value:
        raise ValueError(tr("saisie invalide"))
    if kind == "float" and float(value).is_integer():
        value = int(value)
    if value < definition["min"] or value > definition["max"]:
        raise ValueError(tr("doit être compris entre {min} et {max}", min="%g" % definition["min"], max="%g" % definition["max"]))
    return value


def default_for(definition):
    """Valeur de départ : variable d'environnement si présente et valide, sinon valeur par défaut."""
    raw = os.environ.get(definition["env"])
    if raw is not None:
        try:
            return _cast(definition, raw)
        except (ValueError, TypeError):
            pass
    return definition["default"]


def parse(definition, raw):
    """Valide une saisie. Lève ValueError avec un message lisible (dans la langue en cours)."""
    return _cast(definition, raw)


def serialize(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    return ("%g" % value) if isinstance(value, float) else str(value)
