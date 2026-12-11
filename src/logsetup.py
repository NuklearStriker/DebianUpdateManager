# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Journalisation de DUM : un fichier pour le site (dum.log) et un pour le worker (worker.log).

- Dossier : variable LOG_DIR, sinon `logs/` à côté de la base de données (donc dans le volume `data/`).
- Réglages (niveau, rotation, format, console, activation) : page Configuration > Journalisation,
  relus à chaud (le site à chaque requête, le worker à chaque cycle), sans redémarrage.
- Rotation sûre entre plusieurs processus (les 2 workers gunicorn écrivent dans le même dum.log) : verrou de fichier
  autour de la rotation, et réouverture du fichier si un autre processus l'a déjà fait tourner.
- Les messages sont en français (langue source), indépendamment de la langue de l'interface, pour rester recherchables.
- Jamais de mot de passe, clé ni contenu de formulaire dans les journaux : seuls des identifiants et noms de champs.
"""
import json
import logging
import logging.handlers
import os
import sys
import threading
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

ROOT = "dum"                       # tous les loggers de DUM sont des enfants de « dum » (dum.audit, dum.http, dum.worker…)
FLASK_LOGGER = "app"               # nom du logger de Flask (app = Flask(__name__) dans app.py)
FILES = {"site": "dum.log", "worker": "worker.log"}
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")

_state = {"role": None, "key": None, "dir": None}
_lock = threading.Lock()


def log_dir(db_path):
    return os.environ.get("LOG_DIR") or os.path.join(os.path.dirname(os.path.abspath(db_path)), "logs")


class SharedRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler utilisable par plusieurs processus sur le même fichier (Linux)."""

    def _reopen_if_rotated(self):
        if fcntl is None or self.stream is None:
            return
        try:
            same = os.fstat(self.stream.fileno()).st_ino == os.stat(self.baseFilename).st_ino
        except OSError:                                   # fichier supprimé ou déplacé
            same = False
        if not same:
            self.stream.close()
            self.stream = self._open()

    def emit(self, record):
        try:
            self._reopen_if_rotated()
            super().emit(record)
        except Exception:
            self.handleError(record)

    def doRollover(self):
        if fcntl is None:
            return super().doRollover()
        with open(self.baseFilename + ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                try:
                    size = os.stat(self.baseFilename).st_size
                except OSError:
                    size = 0
                if size >= self.maxBytes:
                    super().doRollover()                  # nous sommes les premiers : on fait tourner
                else:                                     # un autre processus vient de le faire : on se contente de rouvrir
                    if self.stream:
                        self.stream.close()
                    self.stream = self._open()
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


class TextFormatter(logging.Formatter):
    def __init__(self):
        super().__init__("%(asctime)s %(levelname)-7s %(name)s : %(message)s", "%Y-%m-%d %H:%M:%S")

    def format(self, record):
        text = super().format(record)
        fields = getattr(record, "fields", None)
        if fields:
            text += " | " + " ".join(f"{k}={_quote(v)}" for k, v in fields.items() if v not in (None, ""))
        return text


class JsonFormatter(logging.Formatter):
    def format(self, record):
        data = {"ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="seconds"),
                "level": record.levelname, "logger": record.name, "message": record.getMessage()}
        data.update({k: v for k, v in (getattr(record, "fields", None) or {}).items() if v not in (None, "")})
        if record.exc_info:
            data["exception"] = self.formatException(record.exc_info)
        return json.dumps(data, ensure_ascii=False, default=str)


def _quote(value):
    text = ", ".join(map(str, value)) if isinstance(value, (list, tuple, set)) else str(value)
    return f'"{text}"' if (" " in text or '"' in text or not text) else text


def apply(conf, role, db_path):
    """(Re)configure les handlers d'après les réglages ; ne fait rien si rien n'a changé. `role` : « site » ou « worker »."""
    key = (role, conf["log_enabled"], conf["log_level_" + role], conf["log_max_mb"], conf["log_backups"],
           conf["log_format"], conf["log_console"])
    with _lock:
        if _state["key"] == key:
            return
        loggers = [logging.getLogger(ROOT), logging.getLogger(FLASK_LOGGER)]   # « app » : erreurs non gérées de Flask
        for logger in loggers:
            for h in list(logger.handlers):
                logger.removeHandler(h)
                h.close()
            logger.propagate = False
            logger.setLevel(getattr(logging, conf["log_level_" + role], logging.INFO))
        logging.getLogger("paramiko").setLevel(logging.WARNING)   # sinon un message par connexion SSH
        formatter = JsonFormatter() if conf["log_format"] == "json" else TextFormatter()
        handlers = []
        if conf["log_enabled"]:
            folder = log_dir(db_path)
            try:
                os.makedirs(folder, exist_ok=True)
                handler = SharedRotatingFileHandler(os.path.join(folder, FILES[role]), maxBytes=int(conf["log_max_mb"] * 1024 * 1024),
                                                    backupCount=int(conf["log_backups"]), encoding="utf-8")
                handlers.append(handler)
            except OSError as exc:
                print(f"[DUM] Journalisation impossible dans {folder} : {exc}", file=sys.stderr, flush=True)
        if conf["log_console"]:
            handlers.append(logging.StreamHandler(sys.stderr))
        for h in handlers:
            h.setFormatter(formatter)
            for logger in loggers:
                logger.addHandler(h)
        if not handlers:
            for logger in loggers:
                logger.addHandler(logging.NullHandler())
        _state["key"], _state["role"] = key, role
        logging.getLogger(ROOT).info("Journalisation configurée : niveau %s, rotation %g Mo x %d, format %s%s",
                                     conf["log_level_" + role], conf["log_max_mb"], conf["log_backups"], conf["log_format"],
                                     "" if conf["log_enabled"] else " (fichier désactivé)")


def audit(event, /, **fields):
    """Journalise une action (qui, quoi, sur quoi) au niveau INFO dans le journal du processus courant."""
    logging.getLogger(ROOT + ".audit").info(event, extra={"fields": fields})
