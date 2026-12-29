# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later
"""

import os
import sys
import re
import logging
import socket
import uuid
import difflib
import security

from ssh_onboard import onboard, cleanup, grant_sources, create_source_file, OnboardError, AGENT_USER
from ssh_check import run_check
from ssh_update import PACKAGE_ACTIONS, PACKAGE_RE
from ssh_sources import NEW_NAME_RE, SOURCE_PATH_RE, list_sources, normalize
from ssh_packages import simulate, simulate_autoremove, simulate_dist_upgrade
import settings as cfg
import logsetup
from logsetup import audit
import i18n
from i18n import tr, N_
from urllib.parse import urlparse
import ssh_onboard
import time as _time
from ssh_reboot import probe as probe_reboot
import ssh_services
from ssh_info import collect as collect_info
from concurrent.futures import ThreadPoolExecutor, as_completed

from datetime import datetime, timedelta, timezone
from cryptography.fernet import Fernet
from contextlib import contextmanager

from flask import Flask, Response, session, render_template, request, redirect, url_for, flash, abort, jsonify, g, has_request_context
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event, inspect, text, and_, case, func, or_
from sqlalchemy.engine import Engine
from sqlalchemy.orm import contains_eager

from flask_login import UserMixin, LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException

basedir = os.path.abspath(os.path.dirname(__file__))

# Permet de surcharger l'emplacement de la base (utile pour un volume Docker).
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(basedir, "app.db"))

# Journalisation : « site » (dum.log) ou « worker » (worker.log, DUM_LOG_ROLE posé par worker.py avant d'importer ce module)
LOG_ROLE = os.environ.get("DUM_LOG_ROLE", "site")
elog = logging.getLogger("dum.error")
alog = logging.getLogger("dum.audit")

# Clés SECRET_KEY et DUM_FERNET_KEY : lues dans /run/secrets (Docker) ou /etc/dum (hôte), jamais générées (voir bootstrap.py).
from bootstrap import load_keys
_SECRET_KEY, _FERNET_KEY = load_keys()
fernet = Fernet(_FERNET_KEY.encode())

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + DB_PATH
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = _SECRET_KEY

# Délai d'inactivité : la session se ferme après N minutes sans aucune requête (30 par défaut).
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=float(os.environ.get("SESSION_TIMEOUT_MINUTES", 30)))
app.config["SESSION_COOKIE_NAME"] = os.environ.get("SESSION_COOKIE_NAME", "DUM_session")   # à changer si une autre application du même nom d'hôte utilise déjà « session »
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"

db = SQLAlchemy(app)

# SQLite partagé entre le site (gunicorn) et le worker : mode WAL (lecture et écriture simultanées)
# et délai d'attente sur verrou, pour éviter les erreurs « database is locked ».
@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA busy_timeout=30000")            # d'abord : toutes les attentes qui suivent en profitent
    try:
        if cursor.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
            cursor.execute("PRAGMA journal_mode=WAL")      # persistant : fait une seule fois pour la base
    except Exception:
        pass                                               # un autre processus s'en occupe ; on réessaiera à la prochaine connexion
    cursor.close()

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'  # Redirige vers la route de connexion si non connecté
login_manager.login_message = None   # géré par unauthorized() ci-dessous : message seulement après une vraie expiration
login_manager.localize_callback = tr

SEEN_COOKIE = "dum_was_logged_in"   # posé à la connexion, retiré à la déconnexion volontaire

@login_manager.unauthorized_handler
def unauthorized():
    """Non connecté : redirige vers /login ; le message d'expiration n'apparaît que si l'utilisateur
    s'était réellement connecté avant (cookie témoin présent) et n'a pas cliqué sur Déconnexion."""
    if request.cookies.get(SEEN_COOKIE):
        flash(tr("Veuillez vous connecter (votre session a peut-être expiré)."))
    resp = redirect(url_for("login"))
    resp.delete_cookie(SEEN_COOKIE)   # le message ne s'affiche qu'une fois
    return resp

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def utcnow():
    return datetime.now(timezone.utc)

def week_dates(start):
    return [start + timedelta(days=i) for i in range(7)]

def ensure_schema():
    inspector = inspect(db.engine)

    if "system" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("system")]
        with db.engine.begin() as conn:
            for col in ("auth_type", "use_sudo", "description", "environment", "enabled"):
                if col in cols:
                    conn.execute(text(f"ALTER TABLE system DROP COLUMN {col}"))

    if "update_job" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("update_job")]
        with db.engine.begin() as conn:
            for col in ("payload", "previous"):
                if col not in cols:
                    conn.execute(text(f"ALTER TABLE update_job ADD COLUMN {col} TEXT"))

    if "user" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("user")]
        with db.engine.begin() as conn:
            for col, ddl in (("theme", "VARCHAR(8)"), ("accent", "VARCHAR(12)"), ("lang", "VARCHAR(16)"),
                             ("must_change_password", "BOOLEAN NOT NULL DEFAULT 0"),
                             ("permissions", "TEXT NOT NULL DEFAULT ''"),
                             ("alert_optin", "BOOLEAN NOT NULL DEFAULT 0")):
                if col not in cols:
                    conn.execute(text(f'ALTER TABLE "user" ADD COLUMN {col} {ddl}'))

    if "package" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("package")]
        if "autoremovable" not in cols:
            with db.engine.begin() as conn:
                conn.execute(text("ALTER TABLE package ADD COLUMN autoremovable BOOLEAN NOT NULL DEFAULT 0"))
        for col, ddl in (("source_name", "VARCHAR(128)"), ("source_version", "VARCHAR(128)")):
            if col not in cols:
                with db.engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE package ADD COLUMN {col} {ddl}"))

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
# Droits d'écriture attribuables à un utilisateur non administrateur (la lecture est ouverte à tout compte connecté).
# Réservé aux administrateurs, quoi qu'il arrive : utilisateurs, configuration, ajout/suppression de systèmes,
# « Vérifier maintenant », droits sudo des systèmes, clé NVD / base CVE, configuration générale d'APT-Mirror.
PERMISSIONS = (
    ("update", N_("Mettre à jour les systèmes"), N_("Lancer des mises à jour apt : un système, une sélection ou un paquet.")),
    ("packages", N_("Installer / supprimer des paquets"), N_("Installer ou supprimer des paquets, retirer les paquets inutiles (autoremove) et lancer une mise à niveau complète (dist-upgrade).")),
    ("sources", N_("Modifier les sources apt"), N_("Éditer le sources.list d'un système, restaurer une version précédente, gérer et déployer les templates de sources.")),
    ("reboot", N_("Redémarrer les systèmes"), N_("Redémarrer un ou plusieurs systèmes depuis DUM.")),
    ("services", N_("Gérer les services"), N_("Démarrer, arrêter, redémarrer ou recharger des services systemd, et lire leur état détaillé.")),
    ("mirror", N_("Gérer le miroir APT"),  N_("Modifier le mirror.list d'APT-Mirror, lancer ou annuler une synchronisation du miroir local.")),
)
PERM_LABELS = {key: label for key, label, _ in PERMISSIONS}


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    lang = db.Column(db.String(16))                     # code de langue (fichier translations/<code>.json) ; None = langue par défaut
    theme = db.Column(db.String(8))                     # light | dark | auto ; None = valeur par défaut de la configuration
    accent = db.Column(db.String(12))                   # blue | violet | … ; None = valeur par défaut
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)   # True : doit choisir un mot de passe à la prochaine connexion
    alert_optin = db.Column(db.Boolean, nullable=False, default=False)   # reçoit les alertes e-mail (page Alertes, voir alerts.py)
    permissions = db.Column(db.Text, nullable=False, default="")   # droits d'écriture accordés, séparés par des virgules (voir PERMISSIONS) ; ignorés pour un administrateur

    def rights(self):
        """Ensemble des droits effectifs : tous pour un administrateur, sinon ceux cochés sur sa fiche."""
        if self.is_admin:
            return {key for key, _, _ in PERMISSIONS}
        return {p for p in (self.permissions or "").split(",") if p in PERM_LABELS}

    def has_right(self, name):
        return name in self.rights()

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class System(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    # --- Identité ---
    name = db.Column(db.String(64), unique=True, nullable=False)      # nom affiché, ex. "web-prod-01"
    hostname = db.Column(db.String(255), nullable=False)              # FQDN ou IP utilisée pour se connecter

    # --- Connexion SSH ---
    port = db.Column(db.Integer, default=22, nullable=False)
    ssh_user = db.Column(db.String(64), nullable=False)
    _secret = db.Column("secret", db.LargeBinary)                     # clé privée ou mot de passe, CHIFFRÉ
    host_key_fingerprint = db.Column(db.String(128))                  # empreinte SSH, épinglée à la 1re connexion

    # --- Infos découvertes sur la machine ---
    os_name = db.Column(db.String(64))            # ex. "Debian GNU/Linux"
    os_version = db.Column(db.String(32))         # ex. "12 (bookworm)"
    kernel = db.Column(db.String(64))
    architecture = db.Column(db.String(16))       # amd64, arm64...

    # --- État des mises à jour ---
    status = db.Column(db.String(16), default="unknown", nullable=False)   # unknown / online / offline / error
    last_error = db.Column(db.String(512))
    last_seen = db.Column(db.DateTime(timezone=True))      # dernière connexion réussie
    last_check = db.Column(db.DateTime(timezone=True))     # dernier relevé des mises à jour
    pending_updates = db.Column(db.Integer, default=0)
    security_updates = db.Column(db.Integer, default=0)
    reboot_required = db.Column(db.Boolean, default=False)

    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    # Le secret n'est jamais lu ni écrit en clair directement
    @property
    def secret(self):
        return fernet.decrypt(self._secret).decode() if self._secret else None

    @secret.setter
    def secret(self, value):
        self._secret = fernet.encrypt(value.encode()) if value else None

    @property
    def package_count(self):
        return Package.query.filter_by(system_id=self.id).count()

    @property
    def active_job(self):
        """Mise à jour en attente ou en cours sur ce système (None sinon)."""
        return (UpdateJob.query.filter(UpdateJob.system_id == self.id, UpdateJob.status.in_(("pending", "running")))
                .order_by(UpdateJob.id).first())

    @classmethod
    def has_pending_updates(cls):
        return db.session.query(cls.query.filter(cls.pending_updates > 0).exists()).scalar()

    def __repr__(self):
        return f"<System {self.name} {self.ssh_user}@{self.hostname}:{self.port}>"

class Package(db.Model):
    """Paquet installé sur un système (inventaire relevé par le worker)."""
    id = db.Column(db.Integer, primary_key=True)
    system_id = db.Column(db.Integer, db.ForeignKey("system.id"), nullable=False, index=True)
    name = db.Column(db.String(128), nullable=False, index=True)
    version = db.Column(db.String(128), nullable=False)
    architecture = db.Column(db.String(32))
    candidate_version = db.Column(db.String(128))               # version disponible ; None = à jour
    is_security = db.Column(db.Boolean, default=False, nullable=False)
    autoremovable = db.Column(db.Boolean, default=False, nullable=False)   # retiré par « apt autoremove »
    source_name = db.Column(db.String(128), index=True)         # paquet source Debian (clé du Security Tracker) ; None = pas encore relevé
    source_version = db.Column(db.String(128))                  # version du paquet source

    system = db.relationship("System", backref=db.backref("packages", cascade="all, delete-orphan"))

    __table_args__ = (db.UniqueConstraint("system_id", "name", name="uq_package_system_name"),)

class SourceTemplate(db.Model):
    """Modèle de fichier de sources apt, déployable sur les systèmes de son choix."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)
    filename = db.Column(db.String(100), nullable=False)        # "sources.list" ou un nom *.list / *.sources de sources.list.d
    description = db.Column(db.String(255))
    content = db.Column(db.Text, nullable=False)
    created_by = db.Column(db.String(64))
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    @property
    def path(self):
        return "/etc/apt/sources.list" if self.filename == "sources.list" else "/etc/apt/sources.list.d/" + self.filename

class Setting(db.Model):
    """Réglage de l'application modifiable depuis le site (voir settings.py). Une ligne par réglage modifié."""
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(255), nullable=False)
    updated_by = db.Column(db.String(64))
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

class UpdateJob(db.Model):
    """Mise à jour demandée depuis le site, exécutée par le worker (une ligne = un système)."""
    id = db.Column(db.Integer, primary_key=True)
    system_id = db.Column(db.Integer, db.ForeignKey("system.id"), nullable=False, index=True)
    kind = db.Column(db.String(16), nullable=False)             # "system" (upgrade) | "dist-upgrade" | "package" | "sources" | …
    package = db.Column(db.String(128))                         # paquet (kind "package") ou chemin du fichier (kind "sources")
    payload = db.Column(db.Text)                                # kind "sources" : nouveau contenu du fichier
    previous = db.Column(db.Text)                               # kind "sources" : contenu avant modification ; kind "reboot" : boot_id d'avant l'ordre (reprise si le worker est arrêté par le redémarrage)
    status = db.Column(db.String(16), default="pending", nullable=False, index=True)   # pending|running|done|failed
    output = db.Column(db.Text, default="", nullable=False)
    exit_code = db.Column(db.Integer)
    error = db.Column(db.String(512))
    requested_by = db.Column(db.String(64))
    batch = db.Column(db.String(36), index=True)                # regroupe les lignes d'une même demande
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    started_at = db.Column(db.DateTime(timezone=True))
    finished_at = db.Column(db.DateTime(timezone=True))

    system = db.relationship("System", backref=db.backref("jobs", cascade="all, delete-orphan"))

    @property
    def label(self):
        if self.kind == "sources":
            return tr("Sources apt : {file}", file=(self.package or '').rsplit('/', 1)[-1])
        if self.kind == "install":
            return tr("Installation de {package}", package=self.package)
        if self.kind == "remove":
            return tr("Suppression de {package}", package=self.package)
        if self.kind == "purge":
            return tr("Suppression de {package} et de sa configuration", package=self.package)
        if self.kind == "reboot":
            return tr("Redémarrage du serveur")
        if self.kind == "autoremove":
            return tr("Nettoyage (apt autoremove)")
        if self.kind == "dist-upgrade":
            return tr("Mise à niveau complète (apt dist-upgrade)")
        if self.kind == "package" and len((self.package or "").split()) > 1:
            names = self.package.split()
            return tr("Mise à jour de {names}", names=(", ".join(names) if len(names) <= 3 else tr("{n} paquets", n=len(names))))
        return tr("Mise à jour de {package}", package=self.package) if self.kind == "package" else tr("Tous les paquets")

    @property
    def active(self):
        return self.status in ("pending", "running")

def sync_packages(system, packages):
    """Aligne l'inventaire en base sur la liste relevée : ajoute, met à jour, supprime. Pas de commit."""
    existing = {p.name: p for p in Package.query.filter_by(system_id=system.id)}
    seen = set()
    for item in packages:
        seen.add(item["name"])
        row = existing.get(item["name"])
        if row is None:
            db.session.add(Package(system_id=system.id, name=item["name"], version=item["version"],
                                   architecture=item["arch"], candidate_version=item["candidate"],
                                   is_security=item["security"], autoremovable=bool(item.get("autoremovable")),
                                   source_name=item.get("source"), source_version=item.get("source_version")))
            continue
        # on ne touche que ce qui a changé
        if row.version != item["version"]:
            row.version = item["version"]
        if row.architecture != item["arch"]:
            row.architecture = item["arch"]
        if row.candidate_version != item["candidate"]:
            row.candidate_version = item["candidate"]
        if row.is_security != item["security"]:
            row.is_security = item["security"]
        if row.autoremovable != bool(item.get("autoremovable")):
            row.autoremovable = bool(item.get("autoremovable"))
        if item.get("source") and (row.source_name != item["source"] or row.source_version != item.get("source_version")):
            row.source_name, row.source_version = item["source"], item.get("source_version")
    for name, row in existing.items():
        if name not in seen:
            db.session.delete(row)

def apply_check_result(system, result):
    """Enregistre le résultat de run_check() dans l'objet System (le commit est fait par l'appelant).

    last_check = dernière TENTATIVE (réussie ou non) ; last_seen = dernière connexion RÉUSSIE.
    En cas d'échec, les derniers chiffres connus sont conservés.
    """
    now = utcnow()
    previous_status = system.status
    system.last_check = now
    system.status = result["status"]
    ok = result["status"] == "online"
    logging.getLogger("dum.check").log(
        logging.INFO if ok else logging.WARNING, "vérification de %s : %s", system.name,
        result["status"] if not ok or previous_status == "online" else f"{result['status']} (était {previous_status})",
        extra={"fields": {"system": system.name, "pending": result.get("pending") if ok else None,
                          "security": result.get("security") if ok else None,
                          "reboot": result.get("reboot") if ok else None, "error": result.get("error")}})
    system.last_error = (result.get("error") or None) and result["error"][:500]
    if result["status"] == "online":
        system.last_seen = now
        system.pending_updates = result["pending"]
        system.security_updates = result["security"]
        system.reboot_required = result["reboot"]
        for field, key in (("os_name", "os_name"), ("os_version", "os_version"),
                           ("kernel", "kernel"), ("architecture", "architecture")):
            if result.get(key):
                setattr(system, field, result[key])
        # Garde-fou : une liste vide viendrait d'un relevé raté, on ne vide pas l'inventaire pour ça
        if result.get("packages"):
            sync_packages(system, result["packages"])

# ---------------------------------------------------------------------------
# Réglages modifiables depuis le site (partagés avec le worker via la base, relus toutes les quelques secondes)
# ---------------------------------------------------------------------------
_SETTINGS_TTL = 5
_settings_cache = {"at": 0.0, "values": None}

def get_settings(force=False):
    """Tous les réglages {clé: valeur typée} : valeur enregistrée, sinon variable d'environnement, sinon défaut."""
    now = _time.monotonic()
    if not force and _settings_cache["values"] is not None and now - _settings_cache["at"] < _SETTINGS_TTL:
        return _settings_cache["values"]
    _settings_cache["busy"] = True
    values = {d["key"]: cfg.default_for(d) for d in cfg.DEFINITIONS}
    try:
        for row in Setting.query.all():
            definition = cfg.BY_KEY.get(row.key)
            if definition is None:
                continue
            try:
                values[row.key] = cfg.parse(definition, row.value)
            except ValueError:
                pass                                    # valeur corrompue : on garde le défaut
    except Exception:
        db.session.rollback()                           # table pas encore créée, base verrouillée… : défauts
    _settings_cache.update(at=now, values=values, busy=False)
    return values

def get_setting(key):
    return get_settings()[key]

def apply_runtime_settings():
    """Reporte les réglages dans la configuration Flask et les modules SSH (appelé à chaque requête, très léger)."""
    values = get_settings()
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=values["session_timeout_minutes"])
    app.config["SESSION_COOKIE_SECURE"] = values["session_cookie_secure"]
    ssh_onboard.CONNECT_TIMEOUT = values["ssh_connect_timeout"]
    ssh_onboard.AGENT_FROM = values["agent_key_from"]
    logsetup.apply(values, LOG_ROLE, DB_PATH)

@app.before_request
def _load_runtime_settings():
    if request.endpoint != "static":
        apply_runtime_settings()

_LOGGED_FIELDS = ("system_id", "package", "action", "scope", "kind", "file", "path", "mode")   # jamais de mot de passe ni de contenu

def _client_ip():
    return request.remote_addr

@app.after_request
def _log_request(resp):
    """Journal des actions : toute requête qui modifie quelque chose (POST…) en INFO, les consultations (GET) en DEBUG."""
    if request.endpoint in (None, "static", "login", "logout", "healthz"):
        return resp
    lg = logging.getLogger("dum.http")
    post = request.method not in ("GET", "HEAD", "OPTIONS")
    level = logging.INFO if post else logging.DEBUG
    if not lg.isEnabledFor(level):
        return resp
    try:
        fields = {"user": current_user.username if current_user.is_authenticated else "-", "ip": _client_ip(),
                  "endpoint": request.endpoint, "status": resp.status_code}
        for key, value in (request.view_args or {}).items():
            fields[key] = value
        if post:
            for key in _LOGGED_FIELDS:
                values = [v for v in request.form.getlist(key) if v]
                if values:
                    fields[key] = values if len(values) > 1 else values[0]
            ids = [i for i in ([fields.get("system_id")] if not isinstance(fields.get("system_id"), list) else fields["system_id"]) if str(i or "").isdigit()]
            if ids:
                names = [n for (n,) in db.session.query(System.name).filter(System.id.in_([int(i) for i in ids])).all()]
                if names:
                    fields["systems"] = names
        lg.log(level, "%s %s", request.method, request.path, extra={"fields": fields})
    except Exception:
        pass                                  # la journalisation ne doit jamais casser une réponse
    return resp

def audit_jobs(jobs, what="opération planifiée"):
    """Une ligne par opération créée (à appeler après le commit, quand les jobs ont leur identifiant)."""
    ids = {j.system_id for j in jobs}
    names = dict(db.session.query(System.id, System.name).filter(System.id.in_(ids)).all()) if ids else {}
    for j in jobs:
        audit(what, job=j.id, kind=j.kind, system=names.get(j.system_id, j.system_id), package=j.package,
              batch=j.batch, by=j.requested_by)

# ---------------------------------------------------------------------------
# Pages d'erreur (templates/errors/error.html)
# ---------------------------------------------------------------------------

ERROR_TEXTS = {
    400: (N_("Requête invalide"), N_("Le serveur n'a pas compris la requête.")),
    403: (N_("Accès refusé"), N_("Vous n'avez pas les droits nécessaires pour accéder à cette page.")),
    404: (N_("Page introuvable"), N_("La page demandée n'existe pas ou a été déplacée.")),
    405: (N_("Action non autorisée"), N_("Cette adresse n'accepte pas cette méthode. Utilisez les boutons de l'application.")),
    413: (N_("Envoi trop volumineux"), N_("Les données envoyées dépassent la taille autorisée.")),
    500: (N_("Erreur interne"), N_("Une erreur est survenue, elle a été journalisée.")),
}
# Requêtes lancées en JavaScript en arrière-plan : une page HTML complète n'aurait pas de sens pour elles
BACKGROUND_ENDPOINTS = {"system_live", "update_job_status", "system_services_list", "system_service_status", "system_service_action"}

def _error_response(code):
    if request.endpoint in BACKGROUND_ENDPOINTS:
        return ("", code)                     # le JavaScript affiche déjà « HTTP <code> » ou réessaie plus tard
    title, message = ERROR_TEXTS.get(code, (N_("Erreur"), ""))
    return render_template("errors/error.html", code=code, title=tr(title), message=tr(message) if message else ""), code

@app.errorhandler(HTTPException)
def handle_http_error(e):
    if e.code in (301, 302, 303, 307, 308):   # redirections levées par abort() : on ne les remplace pas
        return e
    return _error_response(e.code or 500)

@app.errorhandler(500)
def handle_server_error(e):
    # Flask a déjà journalisé l'exception avec sa trace (logger « app », même fichier que dum.log)
    db.session.rollback()                     # libère la session SQLAlchemy après l'erreur
    return _error_response(500)

# ---------------------------------------------------------------------------
# Durcissement (security.py) : CSRF, blocage des connexions, en-têtes HTTP
# ---------------------------------------------------------------------------
security.init(app, db, get_setting=get_setting, tr=tr, audit=audit, client_ip=_client_ip,
              username=lambda: current_user.username if current_user.is_authenticated else "-",
              authenticated=lambda: current_user.is_authenticated,
              unauthorized=unauthorized, background=BACKGROUND_ENDPOINTS)

@app.before_request
def _force_password_change():
    """Compte marqué « doit changer son mot de passe » : tout est redirigé vers la page de changement."""
    if request.endpoint in (None, "static", "login", "logout", "account_password", "set_language"):
        return None
    if current_user.is_authenticated and current_user.must_change_password:
        if request.endpoint in BACKGROUND_ENDPOINTS:
            return ("", 403)
        return redirect(url_for("account_password"))
    return None

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.context_processor
def inject_session_timeout():
    # Durée (en secondes) transmise aux gabarits pour le script de déconnexion automatique
    return {"session_timeout_seconds": int(app.config["PERMANENT_SESSION_LIFETIME"].total_seconds())}

# ---------------------------------------------------------------------------
# Langue : utilisateur connecté > cookie > langue par défaut de la configuration > français
# ---------------------------------------------------------------------------
def _resolve_lang():
    codes = i18n.language_codes()
    if has_request_context():
        if "lang" in g:
            return g.lang
        lang = None
        try:
            if current_user.is_authenticated and current_user.lang in codes:
                lang = current_user.lang
        except Exception:
            pass
        if lang is None and request.cookies.get("lang") in codes:
            lang = request.cookies.get("lang")
        if lang is None:
            lang = _default_lang(codes)
        g.lang = lang
        return lang
    return _default_lang(codes)

def _default_lang(codes):
    try:
        lang = i18n.SOURCE_LANG if _settings_cache.get("busy") else get_settings()["default_language"]
    except Exception:
        lang = i18n.SOURCE_LANG
    return lang if lang in codes else (i18n.SOURCE_LANG if i18n.SOURCE_LANG in codes else (codes[0] if codes else i18n.SOURCE_LANG))

i18n.set_resolver(_resolve_lang)
app.jinja_env.globals["_"] = i18n.jtr

@app.route("/set-language/<code>")
def set_language(code):
    """Change la langue : enregistrée sur le compte si connecté, et dans un cookie (page de connexion comprise)."""
    target = request.args.get("next") or request.referrer or url_for("index")
    if not (target.startswith("/") and not target.startswith("//")):
        target = url_for("index")
    resp = redirect(target)
    if code in i18n.language_codes():
        resp.set_cookie("lang", code, max_age=365 * 24 * 3600, samesite="Lax", httponly=True, secure=app.config["SESSION_COOKIE_SECURE"])
        if current_user.is_authenticated:
            current_user.lang = code
            db.session.commit()
    return resp

@app.context_processor
def inject_lang():
    return {"ui_lang": _resolve_lang(), "ui_langs": i18n.languages()}

@app.context_processor
def inject_theme():
    """Thème de l'utilisateur connecté (sinon valeurs par défaut de la configuration) pour base.html."""
    conf = get_settings()
    mode, accent = conf["default_theme"], conf["default_accent"]
    if current_user.is_authenticated:
        mode = current_user.theme if current_user.theme in dict((k, 1) for k, _, _ in cfg.THEME_MODES) else mode
        accent = current_user.accent if current_user.accent in dict((k, 1) for k, _, _ in cfg.ACCENTS) else accent
    return {"ui_mode": mode, "ui_bs_theme": "dark" if mode == "dark" else "light", "ui_accent": accent,
            "ui_modes": cfg.THEME_MODES, "ui_accents": cfg.ACCENTS}

@app.route("/profile/theme", methods=["POST"])
@login_required
def profile_theme():
    """Enregistre le mode et la couleur choisis par l'utilisateur connecté."""
    mode, accent = request.form.get("mode", ""), request.form.get("accent", "")
    if mode in dict((k, 1) for k, _, _ in cfg.THEME_MODES):
        current_user.theme = mode
    if accent in dict((k, 1) for k, _, _ in cfg.ACCENTS):
        current_user.accent = accent
    db.session.commit()
    return ("", 204)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip = _client_ip()
        wait = security.login_blocked(ip, username)
        if wait:                                   # bloqué : on ne teste même pas le mot de passe
            logging.getLogger("dum.audit").warning("connexion bloquée", extra={"fields": {"user": username, "ip": ip, "minutes": wait}})
            flash(tr("Trop de tentatives échouées. Réessayez dans {n} min.", n=wait))
            return render_template("login.html"), 429
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            security.login_ok(ip, username)
            login_user(user)
            security.rotate_token()
            session.permanent = True
            audit("connexion", user=user.username, ip=_client_ip())
            resp = redirect(url_for("index"))
            resp.set_cookie(SEEN_COOKIE, "1", max_age=30 * 86400, httponly=True, samesite="Lax",
                            secure=app.config["SESSION_COOKIE_SECURE"])
            return resp
            
        security.login_failed(ip, username)
        logging.getLogger("dum.audit").warning("échec de connexion", extra={"fields": {"user": username, "ip": ip}})
        flash(tr("Username ou mot de passe incorrect."))
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    audit("déconnexion", user=current_user.username, ip=_client_ip())
    logout_user()
    resp = redirect(url_for("login"))
    resp.delete_cookie(SEEN_COOKIE)
    return resp

@app.route("/account/password", methods=["GET", "POST"])
@login_required
def account_password():
    """Changement de son propre mot de passe (imposé tant que must_change_password est vrai)."""
    forced = bool(current_user.must_change_password)
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        ip = _client_ip()
        wait = security.login_blocked(ip, current_user.username)
        error = None
        if wait:
            error = tr("Trop de tentatives échouées. Réessayez dans {n} min.", n=wait)
        elif not current_user.check_password(current):
            security.login_failed(ip, current_user.username)
            logging.getLogger("dum.audit").warning("changement de mot de passe refusé", extra={"fields": {"user": current_user.username, "ip": ip, "reason": "mot de passe actuel incorrect"}})
            error = tr("Mot de passe actuel incorrect.")
        elif new != request.form.get("confirm_password", ""):
            error = tr("Les deux nouveaux mots de passe sont différents.")
        else:
            error = security.password_problem(new, current_user.username, current)
        if error:
            flash(error)
        else:
            current_user.set_password(new)
            current_user.must_change_password = False
            db.session.commit()
            security.login_ok(ip, current_user.username)
            audit("mot de passe modifié", user=current_user.username, ip=ip, forced=forced or None)
            flash(tr("Mot de passe modifié."))
            return redirect(url_for("index"))
    return render_template("account_password.html", forced=forced, min_length=get_setting("password_min_length"),
                           breadcrumbs=[(tr("Mon compte"), ''), (tr("Changer mon mot de passe"), url_for("account_password"))])

def _as_utc(dt):
    """SQLite renvoie des dates sans fuseau : on les considère comme UTC."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ago(dt):
    """« il y a 5 min », « il y a 3 h », « il y a 2 j » ; « jamais » si pas de date."""
    dt = _as_utc(dt)
    if dt is None:
        return tr("jamais")
    seconds = max(0, int((utcnow() - dt).total_seconds()))
    if seconds < 90:
        return tr("à l'instant")
    if seconds < 3600:
        return tr("il y a {n} min", n=seconds // 60)
    if seconds < 86400:
        return tr("il y a {n} h", n=seconds // 3600)
    return tr("il y a {n} j", n=seconds // 86400)


def _conic(segments):
    """CSS d'un anneau (conic-gradient) à partir de [(valeur, couleur CSS)]. Anneau gris s'il n'y a rien."""
    total = sum(v for v, _ in segments)
    if not total:
        return "conic-gradient(var(--bs-secondary-bg) 0 100%)"
    parts, start = [], 0.0
    for value, color in segments:
        if value <= 0:
            continue
        end = start + value * 100.0 / total
        parts.append(f"{color} {start:.2f}% {end:.2f}%")
        start = end
    return "conic-gradient(" + ", ".join(parts) + ")"


@app.route("/healthz")
def healthz():
    """Sonde de santé pour Docker : sans authentification, sans donnée, 200 si la base répond."""
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        return Response("db error\n", status=503, mimetype="text/plain")
    return Response("ok\n", mimetype="text/plain")

@app.route("/")
@login_required
def index():
    systems = System.query.order_by(System.name).all()
    online = [s for s in systems if s.status == "online"]
    offline = [s for s in systems if s.status in ("offline", "error")]
    unknown = [s for s in systems if s.status not in ("online", "offline", "error")]
    to_update = [s for s in online if (s.pending_updates or 0) > 0]
    up_to_date = [s for s in online if (s.pending_updates or 0) == 0]
    reboot = [s for s in systems if s.reboot_required]
    security_total = sum((s.security_updates or 0) for s in online)
    pending_total = sum((s.pending_updates or 0) for s in online)

    # --- Paquets : uniquement les systèmes en ligne (les autres ont des données potentiellement périmées)
    online_ids = [s.id for s in online] or [0]
    in_online = Package.system_id.in_(online_ids)
    has_update = Package.candidate_version.isnot(None)
    pkg_installed = db.session.query(func.count(Package.id)).filter(in_online).scalar() or 0
    pkg_distinct = db.session.query(func.count(func.distinct(Package.name))).filter(in_online).scalar() or 0
    pkg_upgradable = (db.session.query(func.count(func.distinct(Package.name))).filter(in_online, has_update).scalar() or 0)
    pkg_security = (db.session.query(func.count(func.distinct(Package.name)))
                    .filter(in_online, has_update, Package.is_security.is_(True)).scalar() or 0)
    drift = (db.session.query(func.count()).select_from(
        db.session.query(Package.name).filter(in_online).group_by(Package.name)
        .having(func.count(func.distinct(Package.version)) > 1).subquery()).scalar() or 0)

    top_rows = (db.session.query(Package.name, func.count(Package.id),
                                 func.max(case((Package.is_security.is_(True), 1), else_=0)))
                .filter(in_online, has_update).group_by(Package.name)
                .order_by(func.max(case((Package.is_security.is_(True), 1), else_=0)).desc(),
                          func.count(Package.id).desc(), Package.name).limit(8).all())
    top_packages = [{"name": n, "systems": c, "security": bool(sec)} for n, c, sec in top_rows]

    # --- Parc : répartition des distributions
    distros = {}
    for s in systems:
        label = (s.os_name or tr("Inconnu")) + (f" {s.os_version}" if s.os_version else "")
        distros[label] = distros.get(label, 0) + 1
    distro_list = sorted(distros.items(), key=lambda kv: (-kv[1], kv[0]))[:6]

    # --- Systèmes à traiter en priorité
    def priority(s):
        return (-(s.security_updates or 0), -(s.pending_updates or 0), s.name)
    attention = [s for s in systems if s.status != "online" or (s.pending_updates or 0) > 0 or s.reboot_required]
    attention.sort(key=lambda s: (0 if s.status in ("offline", "error") else 1,) + priority(s))
    attention = attention[:10]
    max_pending = max([(s.pending_updates or 0) for s in systems] + [1])

    # --- Opérations
    since = utcnow() - timedelta(hours=24)
    jobs_active = UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).count()
    jobs_failed = UpdateJob.query.filter(UpdateJob.status == "failed", UpdateJob.finished_at >= since).count()
    recent_jobs = (UpdateJob.query.join(System).options(contains_eager(UpdateJob.system))
                   .order_by(UpdateJob.id.desc()).limit(8).all())

    # --- Fraîcheur des relevés
    checks = [_as_utc(s.last_check) for s in systems if s.last_check]
    last_check = max(checks) if checks else None
    oldest_check = min(checks) if checks else None

    health = [(len(up_to_date), "var(--bs-success)"), (len(to_update), "var(--bs-warning)"),
              (len(offline), "var(--bs-danger)"), (len(unknown), "var(--bs-secondary)")]
    stats = {
        "total": len(systems), "online": len(online), "up_to_date": len(up_to_date), "to_update": len(to_update),
        "offline": len(offline), "unknown": len(unknown), "reboot": len(reboot),
        "security_total": security_total, "pending_total": pending_total,
        "pkg_installed": pkg_installed, "pkg_distinct": pkg_distinct, "pkg_upgradable": pkg_upgradable,
        "pkg_security": pkg_security, "drift": drift, "jobs_active": jobs_active, "jobs_failed": jobs_failed,
        "health_pct": round(100 * len(up_to_date) / len(systems)) if systems else 0,
    }
    return render_template(
        "index.html", stats=stats, health_gradient=_conic(health), top_packages=top_packages,
        distros=distro_list, attention=attention, max_pending=max_pending, recent_jobs=recent_jobs,
        last_check=_ago(last_check), oldest_check=_ago(oldest_check), ago=_ago,
        breadcrumbs=[(tr("Dashboard"), url_for('index'))])

@app.route("/admin/settings", methods=["GET", "POST"])
@login_required
def admin_settings():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    if request.method == "POST":
        old_values = dict(get_settings(force=True))
        if request.form.get("reset"):
            Setting.query.delete()
            db.session.commit()
            get_settings(force=True)
            audit("réglages réinitialisés", user=current_user.username)
            flash(tr("Réglages remis aux valeurs par défaut."))
            return redirect(url_for("admin_settings"))
        parsed, errors = {}, []
        for d in cfg.DEFINITIONS:
            raw = request.form.get(d["key"])
            if d["type"] == "bool":
                parsed[d["key"]] = bool(raw)
                continue
            try:
                parsed[d["key"]] = cfg.parse(d, raw if raw is not None else "")
            except ValueError as exc:
                errors.append(tr("{label} : {error}.", label=tr(d["label"]), error=exc))
        if errors:
            for e in errors:
                flash(e)
            values = {d["key"]: request.form.get(d["key"], "") for d in cfg.DEFINITIONS}
            values.update({d["key"]: bool(request.form.get(d["key"])) for d in cfg.DEFINITIONS if d["type"] == "bool"})
            return render_template("admin/settings.html", defs=cfg.DEFINITIONS, groups=cfg.GROUPS, values=values,
                                   defaults={d["key"]: cfg.default_for(d) for d in cfg.DEFINITIONS}, errors=True,
                                   breadcrumbs=[(tr("Administration"), ''), (tr("Configuration"), url_for('admin_settings'))]), 400
        for d in cfg.DEFINITIONS:
            row = db.session.get(Setting, d["key"])
            text_value = cfg.serialize(parsed[d["key"]])
            if parsed[d["key"]] == cfg.default_for(d):      # = valeur de départ : pas besoin de la stocker
                if row is not None:
                    db.session.delete(row)
            elif row is None:
                db.session.add(Setting(key=d["key"], value=text_value, updated_by=current_user.username))
            elif row.value != text_value:
                row.value, row.updated_by = text_value, current_user.username
        db.session.commit()
        get_settings(force=True)
        changes = {k: f"{old_values.get(k)} -> {v}" for k, v in parsed.items() if old_values.get(k) != v}
        if changes:
            audit("configuration modifiée", user=current_user.username, **changes)
        flash(tr("Configuration enregistrée. Le worker la prend en compte sous 30 secondes, sans redémarrage."))
        return redirect(url_for("admin_settings"))

    values = get_settings(force=True)
    return render_template("admin/settings.html", defs=cfg.DEFINITIONS, groups=cfg.GROUPS, values=values,
                           defaults={d["key"]: cfg.default_for(d) for d in cfg.DEFINITIONS}, errors=False,
                           breadcrumbs=[(tr("Administration"), ''), (tr("Configuration"), url_for('admin_settings'))])

@app.route("/admin/users")
@login_required
def admin_users():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
        
    users = User.query.order_by(User.id).all()
    return render_template(
        "admin/users.html",
        users=users,
        breadcrumbs=[(tr("Administration"), ''),(tr("Utilisateurs"), url_for('admin_users'))])

@app.route("/admin/users/<int:user_id>", methods=["GET", "POST"])
@login_required
def admin_user_edit(user_id):
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    
    user = db.get_or_404(User, user_id)
    
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        is_admin = bool(request.form.get("is_admin"))
        new_rights = ",".join(key for key, _, _ in PERMISSIONS if request.form.get("perm_" + key))
        new_password = request.form.get("new_password", "").strip()
        
        # --- GARDE-FOU :Empêcher de retirer le dernier administrateur du site
        if user.is_admin and not is_admin:
          admin_count = User.query.filter_by(is_admin=True).count()
          if admin_count <= 1:
            flash(tr("Action impossible : il doit rester au moins un administrateur sur le site."))
            return redirect(url_for("admin_user_edit", user_id=user.id))

        # Sécurité : empêcher l'admin de se retirer lui-même son rôle d'admin
        if user.id == current_user.id and not is_admin:
            flash(tr("Tu ne peux pas te retirer ton propre rôle d'administrateur."))
            return redirect(url_for("admin_user_edit", user_id=user.id))

        # Vérification unicité username/email
        existing_username = User.query.filter(User.username == username, User.id != user.id).first()
        if existing_username:
            flash(tr("Ce nom d'utilisateur est déjà utilisé par un autre compte."))
            return redirect(url_for("admin_user_edit", user_id=user.id))

        existing_email = User.query.filter(User.email == email, User.id != user.id).first()
        if existing_email:
            flash(tr("Cet email est déjà utilisé par un autre compte."))
            return redirect(url_for("admin_user_edit", user_id=user.id))

        if new_password and security.password_problem(new_password, username):
            flash(security.password_problem(new_password, username))
            return redirect(url_for("admin_user_edit", user_id=user.id))

        before = (user.username, user.email, user.is_admin, user.permissions or "")
        user.permissions = new_rights
        user.username = username
        user.email = email
        user.is_admin = is_admin

        if new_password:
            user.set_password(new_password)
            if user.id != current_user.id:
                user.must_change_password = True    # réinitialisation par un admin : l'intéressé choisit le sien

        db.session.commit()
        audit("utilisateur modifié", target=before[0], by=current_user.username,
              username=(f"{before[0]} -> {username}" if before[0] != username else None),
              email=(f"{before[1]} -> {email}" if before[1] != email else None),
              admin=(f"{before[2]} -> {is_admin}" if before[2] != is_admin else None),
              rights=(f"[{before[3]}] -> [{new_rights}]" if before[3] != new_rights else None),
              password_changed=True if new_password else None)
        flash(tr("Utilisateur « {username} » mis à jour.", username=user.username))
        return redirect(url_for("admin_users"))

    return render_template("admin/user_edit.html", user=user, permissions=PERMISSIONS, breadcrumbs=[(tr("Administration"),''),(tr("Utilisateurs"), url_for('admin_users'))])

@app.route("/admin/users/add", methods=["GET", "POST"])
@login_required
def admin_user_add():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    breadcrumbs = [(tr("Administration"), ''), (tr("Utilisateurs"), url_for('admin_users')), (tr("Nouvel utilisateur"), url_for('admin_user_add'))]
    form = {"username": "", "email": "", "is_admin": False, "perms": []}

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        is_admin = bool(request.form.get("is_admin"))
        rights = [key for key, _, _ in PERMISSIONS if request.form.get("perm_" + key)]
        form = {"username": username, "email": email, "is_admin": is_admin, "perms": rights}

        if not username or not email or not password:
            flash(tr("Nom d'utilisateur, email et mot de passe sont obligatoires."))
        elif User.query.filter_by(username=username).first():
            flash(tr("Ce nom d'utilisateur est déjà utilisé par un autre compte."))
        elif User.query.filter_by(email=email).first():
            flash(tr("Cet email est déjà utilisé par un autre compte."))
        elif security.password_problem(password, username):
            flash(security.password_problem(password, username))
        else:
            user = User(username=username, email=email, is_admin=is_admin, must_change_password=True,   # mot de passe provisoire
                        permissions=",".join(rights))
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            audit("utilisateur créé", target=user.username, admin=is_admin, rights=",".join(rights) or None, by=current_user.username)
            flash(tr("Utilisateur « {username} » créé.", username=user.username))
            return redirect(url_for("admin_users"))

    return render_template("admin/user_add.html", form=form, permissions=PERMISSIONS, breadcrumbs=breadcrumbs)

@app.route("/admin/users/<int:user_id>/del", methods=["POST"])   # POST seulement : un simple lien ne peut plus supprimer un compte
@login_required
def admin_user_del(user_id):
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash(tr("Tu ne peux pas supprimer ton propre compte."))
        return redirect(url_for("admin_users"))
    if user.is_admin and User.query.filter_by(is_admin=True).count() <= 1:
        flash(tr("Action impossible : il doit rester au moins un administrateur sur le site."))
        return redirect(url_for("admin_users"))
    db.session.delete(user)
    db.session.commit()
    audit("utilisateur supprimé", target=user.username, by=current_user.username)
    flash(tr("Utilisateur « {username} » supprimé.", username=user.username))
    return redirect(url_for("admin_users"))

@app.route("/systems")
@login_required
def systems():
    rows = System.query.order_by(System.name).all()
    if not rows and current_user.is_admin:
        flash(tr("Aucun système n'existe pour le moment, veuillez en créer un."))
        return redirect(url_for("system_add"))
    return render_template("systems.html", systems=rows, breadcrumbs=[(tr("Systems"), url_for('systems'))])

@app.route("/systems/add", methods=["GET", "POST"])
@login_required
def system_add():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    breadcrumbs = [(tr("Systems"), url_for('systems')), (tr("Ajouter un système"), url_for('system_add'))]
    form = {"hostname": "", "port": 22, "admin_user": "root"}

    if request.method == "POST":
        hostname = request.form.get("hostname", "").strip()
        admin_user = request.form.get("admin_user", "").strip()
        admin_password = request.form.get("admin_password", "")   # jamais stocké, jamais renvoyé à la page
        try:
            port = int(request.form.get("port") or 22)
        except ValueError:
            port = 0
        form = {"hostname": hostname, "port": port or "", "admin_user": admin_user}

        if not hostname or not admin_user or not admin_password:
            flash(tr("Hôte, compte administrateur et mot de passe sont obligatoires."))
        elif not re.fullmatch(r"[A-Za-z0-9._:-]+", hostname):
            flash(tr("Nom d'hôte ou adresse IP invalide."))
        elif not 1 <= port <= 65535:
            flash(tr("Port invalide (1 à 65535)."))
        elif System.query.filter_by(hostname=hostname, port=port).first():
            flash(tr("Ce système est déjà enregistré."))
        else:
            try:
                info = onboard(hostname, port, admin_user, admin_password)
            except OnboardError as exc:
                logging.getLogger("dum.audit").warning("enregistrement du système refusé", extra={"fields": {
                    "host": hostname, "port": port, "by": current_user.username, "reason": str(exc)}})
                flash(str(exc))
            except Exception:
                elog.exception("Erreur inattendue pendant l'enregistrement de %s", hostname)
                flash(tr("Erreur inattendue pendant l'enregistrement (voir les logs du serveur)."))
            else:
                name = info["hostname_remote"] or hostname
                if System.query.filter_by(name=name).first():
                    name = f"{name} ({hostname})"
                system = System(
                    name=name,
                    hostname=hostname,
                    port=port,
                    ssh_user=AGENT_USER,
                    host_key_fingerprint=info["fingerprint"],
                    os_name=info["os_name"],
                    os_version=info["os_version"],
                    kernel=info["kernel"],
                    architecture=info["architecture"],
                    status="online",
                    last_seen=utcnow(),
                )
                system.secret = info["private_key"]
                db.session.add(system)
                db.session.commit()
                audit("système enregistré", system=system.name, host=hostname, port=port, os=f"{info['os_name']} {info['os_version']}", by=current_user.username)
                flash(tr("Système « {name} » enregistré : l'utilisateur {user} est prêt.", name=system.name, user=AGENT_USER))
                return redirect(url_for("systems"))

    return render_template("system_add.html", form=form, breadcrumbs=breadcrumbs)

def _cleanup_one(system, admin_user, admin_password):
    """Nettoie un serveur (suppression de dum_agent). Retourne None si OK, sinon le message d'erreur."""
    try:
        cleanup(system.hostname, system.port, admin_user, admin_password, system.host_key_fingerprint)
        return None
    except OnboardError as exc:
        return str(exc)
    except Exception:
        elog.exception("Erreur inattendue pendant le nettoyage de %s", system.hostname)
        return tr("Erreur inattendue (voir les logs).")

@app.route("/systems/delete", methods=["GET", "POST"])
@login_required
def systems_delete():
    """Supprime un ou plusieurs systèmes de DUM, avec ou sans nettoyage des serveurs."""
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    ids = request.values.getlist("system_id", type=int)
    chosen = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not chosen:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("systems"))
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    form = {"mode": "db", "admin_user": "root"}

    if request.method == "POST":
        mode = "server" if request.form.get("mode") == "server" else "db"
        admin_user = request.form.get("admin_user", "").strip()
        admin_password = request.form.get("admin_password", "")      # jamais stocké
        form = {"mode": mode, "admin_user": admin_user}
        todo = [s for s in chosen if s.id not in busy_ids]
        if not todo:
            flash(tr("Aucun système supprimable : une opération est en cours sur chacun d'eux."))
        elif len(todo) > 1 and request.form.get("confirm") != "1":
            flash(tr("Cocher la case de confirmation pour supprimer plusieurs systèmes."))
        elif mode == "server" and (not admin_user or not admin_password):
            flash(tr("Compte administrateur et mot de passe obligatoires pour nettoyer les serveurs."))
        else:
            errors = {}
            if mode == "server":
                pool = ThreadPoolExecutor(max_workers=8)
                futures = {pool.submit(_cleanup_one, s, admin_user, admin_password): s.id for s in todo}
                try:
                    for fut in as_completed(futures, timeout=25):      # gunicorn coupe une requête après 30 s
                        errors[futures[fut]] = fut.result()
                except Exception:
                    pass
                pool.shutdown(wait=False)
                for s in todo:
                    errors.setdefault(s.id, tr("Délai dépassé : l'état du nettoyage est inconnu, vérifier le serveur."))
            deleted, kept = [], []
            for s in todo:
                if errors.get(s.id):
                    kept.append(f"« {s.name} » : {errors[s.id]}")
                else:
                    deleted.append(s.name)
                    db.session.delete(s)
            db.session.commit()
            for s_name in deleted:
                audit("système supprimé", system=s_name, mode=mode, by=current_user.username)
            for line in kept:
                logging.getLogger("dum.audit").warning("suppression de système refusée", extra={"fields": {"detail": line, "by": current_user.username}})
            if deleted:
                flash(tr("{n} système(s) supprimé(s) de DUM : {names}.", n=len(deleted), names=", ".join(deleted)) + " "
                      + (tr("L'utilisateur {user} a été retiré des serveurs.", user=AGENT_USER) if mode == "server"
                         else tr("L'utilisateur {user} est resté sur les serveurs.", user=AGENT_USER)))
            for line in kept:
                flash(line + " " + tr("Le système n'a PAS été supprimé de DUM."))
            skipped = [s.name for s in chosen if s.id in busy_ids]
            if skipped:
                flash(tr("Ignoré (opération en cours) : {names}", names=", ".join(skipped)))
            return redirect(url_for("systems"))

    breadcrumbs = [(tr("Systems"), url_for("systems")), (tr("Supprimer"), None)]
    return render_template("systems_delete.html", rows=chosen, busy_ids=busy_ids, form=form, agent_user=AGENT_USER,
                           breadcrumbs=breadcrumbs)

@app.route("/systems/delete/<int:system_id>", methods=["GET", "POST"])
@login_required
def system_delete(system_id):
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    breadcrumbs = [(tr("Systems"), url_for('systems')), (f"Supprimer {system.name}", url_for('system_delete', system_id=system.id))]
    form = {"mode": "db", "admin_user": "root"}

    if request.method == "POST":
        mode = request.form.get("mode", "db")
        admin_user = request.form.get("admin_user", "").strip()
        admin_password = request.form.get("admin_password", "")   # jamais stocké
        form = {"mode": mode, "admin_user": admin_user}
        can_delete = True

        if mode == "server":
            if not admin_user or not admin_password:
                flash(tr("Compte administrateur et mot de passe obligatoires pour nettoyer le serveur."))
                can_delete = False
            else:
                try:
                    cleanup(system.hostname, system.port, admin_user, admin_password, system.host_key_fingerprint)
                except OnboardError as exc:
                    flash(tr("{exc} Le système n'a PAS été supprimé de DUM.", exc=exc))
                    can_delete = False
                except Exception:
                    elog.exception("Erreur inattendue pendant le nettoyage de %s", system.hostname)
                    flash(tr("Erreur inattendue pendant le nettoyage (voir les logs). Le système n'a PAS été supprimé de DUM."))
                    can_delete = False

        if can_delete:
            name = system.name
            sys_host, sys_port = system.hostname, system.port
            db.session.delete(system)
            db.session.commit()
            audit("système supprimé", system=name, host=sys_host, port=sys_port, mode=mode, by=current_user.username)
            if mode == "server":
                flash(tr("Système « {name} » supprimé de DUM, et l'utilisateur {user} retiré du serveur.", name=name, user=AGENT_USER))
            else:
                flash(tr("Système « {name} » supprimé de DUM. L'utilisateur {user} est resté sur le serveur.", name=name, user=AGENT_USER))
            return redirect(url_for("systems"))

    return render_template("system_delete.html", system=system, form=form, breadcrumbs=breadcrumbs, agent_user=AGENT_USER)

@app.route("/systems/<int:system_id>/check", methods=["POST"])
@login_required
def system_check(system_id):
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    try:
        key = system.secret
    except Exception:
        key = None
    if key is None:
        result = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
    else:
        result = run_check(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint)

    apply_check_result(system, result)
    db.session.commit()

    if result["status"] == "online":
        flash(tr("« {name} » : {pending_updates} mise(s) à jour, dont {security_updates} de sécurité.", name=system.name, pending_updates=system.pending_updates, security_updates=system.security_updates))
    else:
        flash(tr("« {name} » : {error}", name=system.name, error=result['error']))
    back = request.form.get("next", "")
    if back.startswith("/") and not back.startswith("//"):         # retour sur la page d'origine (ex. détail du système)
        return redirect(back)
    return redirect(url_for("systems"))

@app.route("/systems/check", methods=["POST"])
@login_required
def systems_check():
    """Vérifie maintenant plusieurs systèmes (en parallèle). Les résultats sont enregistrés comme une vérification normale."""
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    ids = request.form.getlist("system_id", type=int)
    chosen = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not chosen:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("systems"))
    results, futures = {}, {}
    pool = ThreadPoolExecutor(max_workers=8)
    for s in chosen:
        try:
            key = s.secret
        except Exception:
            key = None
        if key is None:
            results[s.id] = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            futures[pool.submit(run_check, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint)] = s.id
    try:
        for fut in as_completed(futures, timeout=25):      # gunicorn coupe une requête après 30 s
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Vérification en erreur")
                results[futures[fut]] = {"status": "error", "error": tr("Erreur inattendue (voir les logs).")}
    except Exception:
        pass
    pool.shutdown(wait=False)
    ok, problems = 0, []
    for s in chosen:
        result = results.get(s.id)
        if result is None:
            problems.append(tr("« {name} » : vérification trop longue, réessayer seul ou attendre la vérification automatique.", name=s.name))
            continue
        apply_check_result(s, result)
        if result["status"] == "online":
            ok += 1
        else:
            problems.append(f"« {s.name} » : {result['error']}")
    db.session.commit()
    flash(tr("{ok} système(s) vérifié(s) sur {n}.", ok=ok, n=len(chosen)))
    for line in problems:
        flash(line)
    return redirect(url_for("systems"))

PACKAGES_PER_PAGE = 100

def _packages_view(system=None):
    """Liste paginée des paquets : tous les systèmes (system=None) ou un seul."""
    q = request.args.get("q", "").strip()
    only_upgradable = request.args.get("upgradable") == "1"
    page = request.args.get("page", 1, type=int)
    system_filter = system.id if system else request.args.get("system", type=int)

    query = Package.query.join(System).options(contains_eager(Package.system))
    if system_filter:
        query = query.filter(Package.system_id == system_filter)
    if q:
        query = query.filter(Package.name.contains(q, autoescape=True))
    if only_upgradable:
        query = query.filter(Package.candidate_version.isnot(None))
        query = query.order_by(Package.is_security.desc(), Package.name, System.name)
    else:
        query = query.order_by(Package.name, System.name)
    pagination = query.paginate(page=page, per_page=PACKAGES_PER_PAGE, error_out=False)

    # Chiffres du bandeau : sur le périmètre choisi (un système ou tous), sans la recherche
    base = Package.query.filter_by(system_id=system_filter) if system_filter else Package.query
    totals = {
        "all": base.count(),
        "upgradable": base.filter(Package.candidate_version.isnot(None)).count(),
        "security": base.filter(Package.is_security.is_(True), Package.candidate_version.isnot(None)).count(),
    }
    return dict(pagination=pagination, q=q, only_upgradable=only_upgradable, totals=totals,
                system=system, system_filter=system_filter, systems=System.query.order_by(System.name).all())


@app.route("/packages")
@login_required
def packages():
    return render_template("packages.html", breadcrumbs=[(tr("Packages"), url_for('packages'))], **_packages_view())


@app.route("/systems/<int:system_id>/packages")
@login_required
def system_packages(system_id):
    system = db.get_or_404(System, system_id)
    breadcrumbs = [(tr("Systems"), url_for('systems')), (system.name, url_for('system_packages', system_id=system.id))]
    return render_template("packages.html", breadcrumbs=breadcrumbs, **_packages_view(system))

@app.route("/systems/<int:system_id>/unused")
@login_required
def system_unused(system_id):
    """Paquets que « apt autoremove » supprimerait sur ce système (relevé du dernier contrôle)."""
    system = db.get_or_404(System, system_id)
    q = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)
    query = Package.query.filter_by(system_id=system.id, autoremovable=True)
    total = query.count()
    if q:
        query = query.filter(Package.name.contains(q, autoescape=True))
    pagination = query.order_by(Package.name).paginate(page=page, per_page=PACKAGES_PER_PAGE, error_out=False)
    installed = Package.query.filter_by(system_id=system.id).count()
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, None)]
    return render_template("system_unused.html", system=system, pagination=pagination, q=q, total=total,
                           installed=installed, breadcrumbs=breadcrumbs)

# ---------------------------------------------------------------------------
# Services systemd d'un système (onglet « Services »)
# ---------------------------------------------------------------------------
def _agent_key(system):
    try:
        return system.secret
    except Exception:
        return None

@app.route("/systems/<int:system_id>/services")
@login_required
def system_services(system_id):
    """Page de l'onglet : le tableau est chargé ensuite en JavaScript (/services/list), comme l'onglet Détails."""
    system = db.get_or_404(System, system_id)
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, None)]
    return render_template("system_services.html", system=system, breadcrumbs=breadcrumbs)

@app.route("/systems/<int:system_id>/services/list")
@login_required
def system_services_list(system_id):
    """Fragment HTML : services lus en direct (lecture seule, sans sudo)."""
    system = db.get_or_404(System, system_id)
    key = _agent_key(system)
    if key is None:
        res = {"ok": False, "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), "granted": False, "reload_granted": False, "services": []}
    else:
        res = ssh_services.list_services(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint)
    return render_template("_system_services_list.html", system=system, res=res)

@app.route("/systems/<int:system_id>/services/status")
@login_required
def system_service_status(system_id):
    """« systemctl status » d'un service (administrateurs : la sortie peut contenir des lignes de commande et de journal)."""
    if not current_user.has_right("services"):
        abort(403)
    system = db.get_or_404(System, system_id)
    unit = request.args.get("unit", "")
    key = _agent_key(system)
    if key is None:
        return jsonify(ok=False, error=tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), output="")
    res = ssh_services.service_status(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint, unit)
    audit("service : statut", system=system.name, unit=unit, by=current_user.username)
    return jsonify(ok=res["ok"], error=res["error"], output=res["output"])

@app.route("/systems/<int:system_id>/services/action", methods=["POST"])
@login_required
def system_service_action(system_id):
    """Démarre, arrête ou redémarre un service (sudo systemctl) ; répond en JSON pour la page."""
    if not current_user.has_right("services"):
        abort(403)
    system = db.get_or_404(System, system_id)
    action = request.form.get("action", "")
    unit = request.form.get("unit", "")
    key = _agent_key(system)
    if key is None:
        return jsonify(ok=False, message=tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), output="")
    res = ssh_services.run_action(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint, action, unit)
    fields = {"system": system.name, "unit": unit, "action": action, "by": current_user.username, "state": res["active"]}
    if res["ok"]:
        audit("service : " + action, **fields)
        done = {"start": N_("{unit} démarré (état : {active})."), "stop": N_("{unit} arrêté (état : {active})."),
                "restart": N_("{unit} redémarré (état : {active})."), "reload": N_("{unit} rechargé (état : {active}).")}[action]
        return jsonify(ok=True, message=tr(done, unit=unit, active=res["active"] or "?"), output=res["output"])
    alog.warning("service : échec " + action, extra={"fields": {**fields, "reason": res["error"]}})
    return jsonify(ok=False, message=res["error"], output=res["output"])

def _safe_next(target, system):
    """Adresse de retour : chemin local uniquement (jamais de redirection vers un autre site)."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("system_detail", system_id=system.id)

@app.route("/systems/<int:system_id>/rights", methods=["GET", "POST"])
@login_required
def system_rights(system_id):
    """Met à jour, en une fois, tous les droits de dum_agent sur un serveur (apt, redémarrage, services, sources apt,
    options de la clé SSH). Remplace les anciennes pages « Autoriser le redémarrage / l'édition / les services »."""
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    system = db.get_or_404(System, system_id)
    back = _safe_next(request.values.get("next"), system)
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, back), (tr("Droits"), None)]
    form = {"admin_user": "root"}
    if request.method == "POST":
        admin_user = request.form.get("admin_user", "").strip()
        admin_password = request.form.get("admin_password", "")      # jamais stocké
        form = {"admin_user": admin_user}
        if not admin_user or not admin_password:
            flash(tr("Compte administrateur et mot de passe obligatoires."))
        else:
            try:
                grant_sources(system.hostname, system.port, admin_user, admin_password, system.host_key_fingerprint, agent_key=_agent_key(system))
            except OnboardError as exc:
                alog.warning("mise à jour des droits refusée", extra={"fields": {"system": system.name, "by": current_user.username, "reason": str(exc)}})
                flash(str(exc))
            except Exception:
                elog.exception("Erreur inattendue pendant la mise à jour des droits sur %s", system.hostname)
                flash(tr("Erreur inattendue (voir les logs)."))
            else:
                audit("droits mis à jour", system=system.name, by=current_user.username)
                flash(tr("Droits mis à jour sur « {name} ».", name=system.name))
                return redirect(back)
    return render_template("system_rights.html", system=system, form=form, agent_user=AGENT_USER, back=back,
                           breadcrumbs=breadcrumbs)

@app.route("/systems/<int:system_id>")
@login_required
def system_detail(system_id):
    """Tableau de bord d'un système : données de la base tout de suite, informations en direct chargées ensuite (/live)."""
    system = db.get_or_404(System, system_id)
    has_update = Package.candidate_version.isnot(None)
    base = Package.query.filter_by(system_id=system.id)
    installed = base.count()
    stats = {
        "installed": installed,
        "upgradable": base.filter(has_update).count() if installed else (system.pending_updates or 0),
        "security": base.filter(has_update, Package.is_security.is_(True)).count() if installed else (system.security_updates or 0),
    }
    pending = base.filter(has_update).order_by(Package.is_security.desc(), Package.name).limit(15).all()
    jobs = UpdateJob.query.filter_by(system_id=system.id).order_by(UpdateJob.id.desc()).limit(8).all()
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, None)]
    return render_template("system_detail.html", system=system, stats=stats, pending=pending, jobs=jobs, ago=_ago,
                           breadcrumbs=breadcrumbs)


@app.route("/systems/<int:system_id>/live")
@login_required
def system_live(system_id):
    """Fragment HTML : informations lues en direct sur le serveur (lecture seule, sans sudo)."""
    system = db.get_or_404(System, system_id)
    try:
        key = system.secret
    except Exception:
        key = None
    if key is None:
        res = {"ok": False, "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), "data": {}}
    else:
        res = collect_info(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint)
    data = res["data"]
    try:
        resolved = socket.gethostbyname(system.hostname)
    except OSError:
        resolved = None
    drift = None
    if data.get("server_time"):
        drift = data["server_time"] - int(utcnow().timestamp())
    apt_update = datetime.fromtimestamp(data["apt_update"], timezone.utc) if data.get("apt_update") else None
    return render_template("_system_live.html", system=system, res=res, d=data, resolved=resolved, drift=drift,
                           apt_update=apt_update, ago=_ago)


def _package_groups():
    """Requête agrégée : une ligne par nom de paquet, tous systèmes confondus.

    Colonnes : name, systems (nb de systèmes), versions (nb de versions différentes installées),
    upgradable (nb de systèmes avec une mise à jour disponible), security (dont de sécurité).
    Retourne (requête, expression_versions, expression_upgradable, expression_security).
    """
    has_update = Package.candidate_version.isnot(None)
    versions = func.count(func.distinct(Package.version))
    upgradable = func.sum(case((has_update, 1), else_=0))
    security = func.sum(case((and_(has_update, Package.is_security.is_(True)), 1), else_=0))
    query = db.session.query(
        Package.name.label("name"),
        func.count(Package.id).label("systems"),
        versions.label("versions"),
        upgradable.label("upgradable"),
        security.label("security"),
    ).group_by(Package.name)
    return query, versions, upgradable, security

@app.route("/packages/grouped")
@login_required
def packages_grouped():
    q = request.args.get("q", "").strip()
    only_drift = request.args.get("drift") == "1"
    only_upgradable = request.args.get("upgradable") == "1"
    page = request.args.get("page", 1, type=int)

    # Chiffres du bandeau (sans filtres)
    sub = _package_groups()[0].subquery()
    total, drift, upgradable_names = db.session.query(
        func.count(),
        func.coalesce(func.sum(case((sub.c.versions > 1, 1), else_=0)), 0),
        func.coalesce(func.sum(case((sub.c.upgradable > 0, 1), else_=0)), 0),
    ).select_from(sub).one()

    query, versions, upgradable, security = _package_groups()
    if q:
        query = query.filter(Package.name.contains(q, autoescape=True))
    if only_drift:
        query = query.having(versions > 1)
    if only_upgradable:
        query = query.having(upgradable > 0).order_by(security.desc(), upgradable.desc(), Package.name)
    else:
        query = query.order_by(Package.name)
    pagination = query.paginate(page=page, per_page=PACKAGES_PER_PAGE, error_out=False)

    # Versions présentes pour les paquets de la page : [(version, nb de systèmes)], la plus répandue d'abord
    versions_by_name = {}
    names = [row.name for row in pagination.items]
    if names:
        rows = (db.session.query(Package.name, Package.version, func.count(Package.id))
                .filter(Package.name.in_(names)).group_by(Package.name, Package.version).all())
        for name, version, count in rows:
            versions_by_name.setdefault(name, []).append((version, count))
        for items in versions_by_name.values():
            items.sort(key=lambda t: (-t[1], t[0]))

    stats = {"total": total, "drift": drift, "upgradable": upgradable_names, "systems": System.query.count()}
    return render_template("packages_grouped.html", breadcrumbs=[(tr("Packages"), url_for('packages_grouped'))],
                           pagination=pagination, q=q, only_drift=only_drift, only_upgradable=only_upgradable,
                           versions_by_name=versions_by_name, stats=stats)

@app.route("/package/<path:name>")
@login_required
def package_detail(name):
    rows = (Package.query.join(System).options(contains_eager(Package.system))
            .filter(Package.name == name).order_by(System.name).all())
    if not rows:
        abort(404)
    version_counts = {}
    for row in rows:
        version_counts[row.version] = version_counts.get(row.version, 0) + 1
    versions = sorted(version_counts.items(), key=lambda t: (-t[1], t[0]))
    breadcrumbs = [(tr("Packages"), url_for('packages_grouped')), (name, url_for('package_detail', name=name))]
    return render_template("package_detail.html", name=name, rows=rows, versions=versions,
                           systems_total=System.query.count(), breadcrumbs=breadcrumbs)

def _update_targets():
    """Décode ?scope=...  Retourne (scope, name, targets, erreur). targets = [{"system", "kind", "package", "rows"}]
      scope=system       &system_id=N [&system_id=M…] : tout mettre à jour (apt upgrade) sur un ou plusieurs systèmes
      scope=package      &system_id=N &package=NOM  : un ou plusieurs paquets (package répété) sur un système
      scope=package_all  &package=NOM [&package=…]  : ces paquets, sur tous les systèmes où une mise à jour les attend
      scope=selection    &item=ID|NOM (répété)      : les couples système/paquet cochés
    Un seul job par système : il porte tous les paquets concernés (noms séparés par des espaces).
    """
    scope = request.values.get("scope", "")
    name = request.values.get("package", "").strip()
    system_id = request.values.get("system_id", type=int)

    if scope == "system":
        ids = request.values.getlist("system_id", type=int)
        chosen = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
        if not chosen:
            abort(404)
        targets = []
        for system in chosen:
            rows = (Package.query.filter(Package.system_id == system.id, Package.candidate_version.isnot(None))
                    .order_by(Package.is_security.desc(), Package.name).all())
            if rows or system.pending_updates:
                targets.append({"system": system, "kind": "system", "package": None, "rows": rows})
        if not targets:
            if len(chosen) == 1:
                return scope, name, [], tr("« {name} » n'a aucune mise à jour en attente.", name=chosen[0].name)
            return scope, name, [], tr("Aucun des systèmes sélectionnés n'a de mise à jour en attente.")
        return scope, name, targets, None

    if scope in ("package", "package_all", "selection"):
        base = (Package.query.join(System).options(contains_eager(Package.system))
                .filter(Package.candidate_version.isnot(None)))
        if scope == "selection":
            # item=<id système>|<paquet>, un par ligne cochée
            pairs = []
            for raw in request.values.getlist("item"):
                sid, _, pkg = raw.partition("|")
                if not sid.isdigit() or not PACKAGE_RE.match(pkg):
                    abort(400)
                pairs.append((int(sid), pkg))
            if not pairs:
                abort(400)
            rows = base.filter(or_(*[and_(Package.system_id == sid, Package.name == pkg) for sid, pkg in pairs])).all()
        else:
            names = list(dict.fromkeys(n.strip() for n in request.values.getlist("package") if n.strip()))
            if not names or any(not PACKAGE_RE.match(n) for n in names):
                abort(400)
            name = names[0] if len(names) == 1 else ""
            rows = base.filter(Package.name.in_(names)).all()
            if scope == "package":
                rows = [r for r in rows if r.system_id in request.values.getlist("system_id", type=int)]
        if not rows:
            return scope, name, [], tr("Aucune mise à jour en attente pour la sélection.")
        by_system = {}
        for r in sorted(rows, key=lambda r: (r.system.name, r.name)):
            by_system.setdefault(r.system_id, []).append(r)
        targets = [{"system": rs[0].system, "kind": "package", "package": " ".join(r.name for r in rs), "rows": rs}
                   for rs in by_system.values()]
        return scope, name, targets, None

    abort(400)

@app.route("/updates/new", methods=["GET", "POST"])
@login_required
def update_new():
    if not current_user.has_right("update"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["update"])))
        return redirect(url_for("index"))

    scope, name, targets, problem = _update_targets()
    back = request.values.get("next") or url_for("systems")
    if not back.startswith("/") or back.startswith("//"):      # pas de redirection vers un autre site
        back = url_for("systems")
    if problem:
        flash(problem)
        return redirect(back)

    # Un système ne traite qu'une mise à jour à la fois : on écarte ceux qui en ont une en cours.
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    busy = [t for t in targets if t["system"].id in busy_ids]
    todo = [t for t in targets if t["system"].id not in busy_ids]

    if request.method == "POST":
        if not todo:
            flash(tr("Une mise à jour est déjà en cours sur ce(s) système(s)."))
            return redirect(url_for("updates"))
        batch = str(uuid.uuid4())
        jobs = [UpdateJob(system_id=t["system"].id, kind=t["kind"], package=t["package"],
                          requested_by=current_user.username, batch=batch) for t in todo]
        db.session.add_all(jobs)
        db.session.commit()
        audit_jobs(jobs)
        if busy:
            flash(tr("Ignoré (mise à jour déjà en cours) : {names}", names=", ".join(t["system"].name for t in busy)))
        flash(tr("{n} mise(s) à jour planifiée(s) : le worker les exécute, le journal se met à jour en direct.", n=len(jobs)))
        if len(jobs) == 1:
            return redirect(url_for("update_job", job_id=jobs[0].id))
        return redirect(url_for("updates", batch=batch))

    breadcrumbs = [(tr("Updates"), url_for("updates")), (tr("Confirmation"), None)]
    return render_template(
        "update_confirm.html",
        scope=scope,
        name=name,
        todo=todo,
        busy=busy,
        back=back,
        breadcrumbs=breadcrumbs)

UPDATES_PER_PAGE = 50

@app.route("/updates")
@login_required
def updates():
    page = request.args.get("page", 1, type=int)
    batch = request.args.get("batch", "").strip()
    query = UpdateJob.query.join(System).options(contains_eager(UpdateJob.system))
    if batch:
        query = query.filter(UpdateJob.batch == batch)
    pagination = query.order_by(UpdateJob.id.desc()).paginate(page=page, per_page=UPDATES_PER_PAGE, error_out=False)
    active = any(j.active for j in pagination.items)
    return render_template(
        "updates.html",
        pagination=pagination,
        batch=batch,
        active=active,
        breadcrumbs=[(tr("Updates"), url_for("updates"))])

@app.route("/updates/<int:job_id>")
@login_required
def update_job(job_id):
    job = db.get_or_404(UpdateJob, job_id)
    breadcrumbs = [(tr("Updates"), url_for("updates")), (tr("Mise à jour #{id}", id=job.id), None)]
    #return render_template("update_job.html", job=job, breadcrumbs=breadcrumbs)
    diff = diff_lines(job.previous, job.payload) if job.kind == "sources" and job.previous is not None else []
    return render_template("update_job.html", job=job, diff=diff, breadcrumbs=breadcrumbs)

@app.route("/updates/<int:job_id>/status")
@login_required
def update_job_status(job_id):
    """Appelé en JavaScript pendant l'exécution pour rafraîchir le journal sans recharger la page."""
    job = db.get_or_404(UpdateJob, job_id)
    return jsonify(status=job.status, active=job.active, output=job.output or "", error=job.error,
                   exit_code=job.exit_code)

def diff_lines(old, new):
    """Différences ligne à ligne, sous forme [(classe CSS, texte)] pour l'affichage."""
    rows = []
    for line in difflib.unified_diff((old or "").splitlines(), (new or "").splitlines(), "avant", "après", lineterm="", n=2):
        if line.startswith("+++") or line.startswith("---"):
            continue
        cls = "text-success" if line.startswith("+") else "text-danger" if line.startswith("-") else \
              "text-info" if line.startswith("@@") else "text-secondary"
        rows.append((cls, line))
    return rows


def _system_key(system):
    try:
        return system.secret
    except Exception:
        return None


def _read_sources(system):
    key = _system_key(system)
    if key is None:
        return {"ok": False, "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), "files": []}
    return list_sources(system.hostname, system.port, system.ssh_user, key, system.host_key_fingerprint)

@app.route("/systems/<int:system_id>/sources")
@login_required
def system_sources(system_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    data = _read_sources(system)
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, None)]
    history = (UpdateJob.query.filter_by(system_id=system.id, kind="sources").order_by(UpdateJob.id.desc()).limit(10).all())
    return render_template("system_sources.html", system=system, data=data, history=history,
                           busy=system.active_job, breadcrumbs=breadcrumbs)

@app.route("/systems/<int:system_id>/sources/preview", methods=["POST"])
@login_required
def system_sources_preview(system_id):
    """Étape de confirmation : montre les différences avant d'appliquer."""
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    path = request.form.get("path", "")
    if not SOURCE_PATH_RE.match(path):
        abort(400)
    try:
        content = normalize(request.form.get("content", ""))
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("system_sources", system_id=system.id))

    data = _read_sources(system)
    current = next((f for f in data["files"] if f["path"] == path), None)
    if not data["ok"] or current is None:
        flash(data["error"] or tr("{path} n'existe plus sur le serveur.", path=path))
        return redirect(url_for("system_sources", system_id=system.id))
    if request.form.get("sha") != current["sha"]:
        flash(tr("{path} a été modifié sur le serveur depuis l'ouverture de la page : rechargé, refaire la modification.", path=path))
        return redirect(url_for("system_sources", system_id=system.id))
    if not current["granted"]:
        flash(tr("DUM n'a pas encore le droit d'écrire ce fichier : utiliser « Autoriser l'édition »."))
        return redirect(url_for("system_sources", system_id=system.id))
    diff = diff_lines(normalize(current["content"]), content)
    if not diff:
        flash(tr("Aucune modification."))
        return redirect(url_for("system_sources", system_id=system.id))
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, url_for("system_packages", system_id=system.id)),
                   (tr("Sources apt"), url_for("system_sources", system_id=system.id)), (tr("Confirmation"), None)]
    return render_template("sources_confirm.html", system=system, path=path, content=content, diff=diff,
                           busy=system.active_job, breadcrumbs=breadcrumbs)

@app.route("/systems/<int:system_id>/sources/apply", methods=["POST"])
@login_required
def system_sources_apply(system_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    path = request.form.get("path", "")
    if not SOURCE_PATH_RE.match(path):
        abort(400)
    try:
        content = normalize(request.form.get("content", ""))
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("system_sources", system_id=system.id))
    if system.active_job:
        flash(tr("Une opération est déjà en cours sur ce système : réessayer quand elle est terminée."))
        return redirect(url_for("system_sources", system_id=system.id))
    job = UpdateJob(system_id=system.id, kind="sources", package=path, payload=content,
                    requested_by=current_user.username, batch=str(uuid.uuid4()))
    db.session.add(job)
    db.session.commit()
    audit_jobs([job])
    flash(tr("Modification planifiée : le worker l'applique, vérifie avec apt-get update et annule si les dépôts cassent."))
    return redirect(url_for("update_job", job_id=job.id))

@app.route("/systems/<int:system_id>/sources/new", methods=["GET", "POST"])
@login_required
def system_sources_new(system_id):
    """Ajoute un fichier dans /etc/apt/sources.list.d.

    Si dum_agent a le droit de créer ce type de fichier (règle sudoers regex, sudo >= 1.9.10, posée à l'enregistrement
    ou par « Autoriser l'édition »), aucun mot de passe n'est demandé : le worker crée et remplit le fichier.
    Sinon, un compte admin (mot de passe jamais stocké) crée le fichier vide et pose les droits, puis le worker écrit
    le contenu. Dans les deux cas : apt-get update avant/après, et annulation si les dépôts cassent."""
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))

    system = db.get_or_404(System, system_id)
    breadcrumbs = [(tr("Systems"), url_for("systems")), (system.name, url_for("system_packages", system_id=system.id)),
                   (tr("Sources apt"), url_for("system_sources", system_id=system.id)), (tr("Nouveau fichier"), None)]
    form = {"filename": "", "content": "", "admin_user": "root"}
    data = _read_sources(system)
    can_create = bool(data.get("can_create"))
    if request.method == "POST":
        form = {"filename": request.form.get("filename", "").strip(),
                "content": request.form.get("content", ""),
                "admin_user": request.form.get("admin_user", "").strip()}
        admin_password = request.form.get("admin_password", "")      # jamais stocké
        problem = None
        try:
            content = normalize(form["content"])
        except ValueError as exc:
            content, problem = "", str(exc)
        if problem:
            pass
        elif not NEW_NAME_RE.match(form["filename"]):
            problem = tr("Nom invalide : lettres, chiffres, point, tiret ou souligné, et extension .list ou .sources.")
        elif not content.strip():
            problem = tr("Le contenu ne peut pas être vide.")
        elif not data["ok"]:
            problem = data["error"]
        elif not can_create and (not form["admin_user"] or not admin_password):
            problem = tr("Compte administrateur et mot de passe obligatoires.")
        elif system.active_job:
            problem = tr("Une opération est déjà en cours sur ce système : réessayer quand elle est terminée.")
        if not problem:
            path = "/etc/apt/sources.list.d/" + form["filename"]
            if any(f["path"] == path for f in data["files"]):
                problem = tr("{path} existe déjà : le modifier depuis la page « Sources apt ».", path=path)
            elif not can_create:
                try:
                    create_source_file(system.hostname, system.port, form["admin_user"], admin_password,
                                       system.host_key_fingerprint, path, agent_key=_agent_key(system))
                except OnboardError as exc:
                    problem = str(exc)
                except Exception:
                    elog.exception("Erreur inattendue pendant la création de %s sur %s", path, system.hostname)
                    problem = tr("Erreur inattendue (voir les logs).")
        if problem:
            flash(problem)
        else:
            job = UpdateJob(system_id=system.id, kind="sources", package=path, payload=content,
                            requested_by=current_user.username, batch=str(uuid.uuid4()))
            db.session.add(job)
            db.session.commit()
            audit_jobs([job])
            flash(tr("{path} : le worker crée le fichier, écrit le contenu et vérifie avec apt-get update.", path=path))
            return redirect(url_for("update_job", job_id=job.id))
    return render_template("system_sources_new.html", system=system, form=form, data=data, can_create=can_create,
                           breadcrumbs=breadcrumbs)

@app.route("/updates/<int:job_id>/restore", methods=["POST"])
@login_required
def update_job_restore(job_id):
    """Remet le fichier de sources dans l'état d'avant une modification (nouvelle tâche)."""
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))

    old = db.get_or_404(UpdateJob, job_id)
    if old.kind != "sources" or old.previous is None or not SOURCE_PATH_RE.match(old.package or ""):
        abort(400)
    system = db.get_or_404(System, old.system_id)
    if system.active_job:
        flash(tr("Une opération est déjà en cours sur ce système : réessayer quand elle est terminée."))
        return redirect(url_for("update_job", job_id=old.id))
    job = UpdateJob(system_id=system.id, kind="sources", package=old.package, payload=old.previous,
                    requested_by=current_user.username, batch=str(uuid.uuid4()))
    db.session.add(job)
    db.session.commit()
    audit_jobs([job])
    flash(tr("Restauration de l'ancienne version de {package} planifiée.", package=old.package))
    return redirect(url_for("update_job", job_id=job.id))

PACKAGE_OPS = {
    "install": N_("Installer"),
    "remove": N_("Supprimer"),
    "purge": N_("Supprimer avec la configuration"),
}

def _manage_args(source, strict=False):
    """action / nom de paquet / systèmes choisis, depuis la query string ou le formulaire.
    strict=True (application réelle) : une opération inconnue est refusée au lieu d'être remplacée."""
    action = source.get("action", "install")
    if action not in PACKAGE_ACTIONS:
        if strict:
            abort(400)
        action = "install"
    name = source.get("package", "").strip()
    ids = [i for i in source.getlist("system_id", type=int)]
    return action, name, ids

@app.route("/packages/manage")
@login_required
def package_manage():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))

    action, name, selected = _manage_args(request.args)
    systems = System.query.order_by(System.name).all()
    installed = {}
    if name and PACKAGE_RE.match(name):
        installed = {p.system_id: p for p in Package.query.filter_by(name=name).all()}
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")), (tr("Installer / supprimer"), None)]
    return render_template("package_manage.html", action=action, name=name, selected=set(selected), systems=systems,
                           installed=installed, ops=PACKAGE_OPS, breadcrumbs=breadcrumbs)

def _simulate_many(systems, action, name):
    """Simulation (sans rien modifier) sur chaque système, en parallèle. Retourne {system_id: résultat}."""
    jobs = []
    for s in systems:
        try:
            key = s.secret
        except Exception:
            key = None
        jobs.append((s.id, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint))
    results = {}
    pool = ThreadPoolExecutor(max_workers=8)
    futures = {}
    for sid, host, port, user, key, fp in jobs:
        if key is None:
            results[sid] = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            futures[pool.submit(simulate, host, port, user, key, fp, action, name)] = sid
    try:
        for fut in as_completed(futures, timeout=25):
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Simulation en erreur")
                results[futures[fut]] = {"status": "error", "error": tr("Erreur inattendue (voir les logs).")}
    except Exception:                      # délai global dépassé : les serveurs restants sont signalés
        pass
    pool.shutdown(wait=False)
    for sid in futures.values():
        results.setdefault(sid, {"status": "offline", "error": tr("Délai dépassé.")})
    return results

def _verdict(s, res, action, name):
    """Résume la simulation d'un système : (sélectionnable, niveau, message, détails)."""
    if s.active_job:
        return False, "secondary", tr("Une opération est déjà en cours sur ce système."), res
    if res.get("status") != "ok":
        return False, "danger", res.get("error") or tr("Simulation impossible."), res
    if res.get("blocked"):
        return False, "danger", tr("Refusé : retirerait aussi {names} (indispensable à DUM ou au serveur).", names=", ".join(res["blocked"])), res
    if res.get("error"):
        return False, "danger", res["error"], res
    installs, removes = res.get("installs", []), res.get("removes", [])
    others = [r for r in removes if r.split(":")[0] != name.split(":")[0]]
    if action == "install":
        if res["installed"] and not installs:
            return False, "secondary", tr("Déjà installé ({version}), rien à faire.", version=res['version']), res
        if res["installed"]:
            return True, "info", tr("Déjà installé ({version}) : sera mis à jour.", version=res['version']), res
        note, level = tr("Sera installé."), "success"
    else:
        if not res["installed"] and not (action == "purge" and res["config_only"]):
            return False, "secondary", tr("N'est pas installé sur ce système."), res
        if not res["installed"]:
            note, level = tr("Seule la configuration reste : elle sera supprimée."), "success"
        else:
            note, level = tr("Sera supprimé ({version}).", version=res['version']), "success"
    if others:
        level = "warning"
        note += " " + (tr("Retirera aussi {n} autre(s) paquet(s).", n=len(others)) if action != "install" else tr("Retirera (conflit) {n} autre(s) paquet(s).", n=len(others)))
    return True, level, note, res

@app.route("/packages/manage/preview", methods=["POST"])
@login_required
def package_manage_preview():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))

    action, name, ids = _manage_args(request.form, strict=True)
    if not PACKAGE_RE.match(name):
        flash(tr("Nom de paquet invalide : minuscules, chiffres, + - . et éventuellement « :architecture »."))
        return redirect(url_for("package_manage", action=action, package=name, system_id=ids))
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("package_manage", action=action, package=name))
    results = _simulate_many(systems, action, name)
    rows = []
    for s in systems:
        ok, level, note, res = _verdict(s, results[s.id], action, name)
        others = [r for r in res.get("removes", []) if r.split(":")[0] != name.split(":")[0]] if res.get("status") == "ok" else []
        deps = [i["name"] for i in res.get("installs", []) if i["name"].split(":")[0] != name.split(":")[0]] if res.get("status") == "ok" else []
        rows.append({"system": s, "ok": ok, "level": level, "note": note, "others": others, "deps": deps})
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")),
                   (tr("Installer / supprimer"), url_for("package_manage", action=action, package=name)), (tr("Aperçu"), None)]
    return render_template("package_manage_confirm.html", action=action, name=name, rows=rows, ops=PACKAGE_OPS,
                           breadcrumbs=breadcrumbs)

@app.route("/packages/manage/apply", methods=["POST"])
@login_required
def package_manage_apply():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))

    action, name, ids = _manage_args(request.form, strict=True)
    if not PACKAGE_RE.match(name):
        abort(400)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Aucun système sélectionné."))
        return redirect(url_for("package_manage", action=action, package=name))
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    todo = [s for s in systems if s.id not in busy_ids]
    skipped = [s.name for s in systems if s.id in busy_ids]
    if skipped:
        flash(tr("Ignoré (opération déjà en cours) : {names}", names=", ".join(skipped)))
    if not todo:
        return redirect(url_for("updates"))
    batch = str(uuid.uuid4())
    jobs = [UpdateJob(system_id=s.id, kind=action, package=name, requested_by=current_user.username, batch=batch) for s in todo]
    db.session.add_all(jobs)
    db.session.commit()
    audit_jobs(jobs)
    flash(tr("{n} opération(s) planifiée(s) : le worker les exécute, le journal se met à jour en direct.", n=len(jobs)))
    if len(jobs) == 1:
        return redirect(url_for("update_job", job_id=jobs[0].id))
    return redirect(url_for("updates", batch=batch))

def _autoremove_many(systems):
    """Simule `apt-get autoremove` (lecture seule) sur plusieurs systèmes en parallèle. Retourne {system_id: résultat}."""
    results, futures = {}, {}
    pool = ThreadPoolExecutor(max_workers=8)
    for s in systems:
        key = _system_key(s)
        if key is None:
            results[s.id] = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            futures[pool.submit(simulate_autoremove, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint)] = s.id
    try:
        for fut in as_completed(futures, timeout=40):
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Simulation autoremove en erreur")
                results[futures[fut]] = {"status": "error", "error": tr("Erreur inattendue (voir les logs).")}
    except Exception:
        pass
    pool.shutdown(wait=False)
    for sid in futures.values():
        results.setdefault(sid, {"status": "offline", "error": tr("Délai dépassé.")})
    return results

@app.route("/packages/autoremove")
@login_required
def autoremove():
    """Paquets inutilisés (relevé du dernier contrôle) : un système par ligne."""
    rows = []
    for s in System.query.order_by(System.name).all():
        names = sorted(p.name for p in s.packages if p.autoremovable)
        rows.append({"system": s, "names": names})
    total = sum(len(r["names"]) for r in rows)
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")), (tr("Paquets inutilisés"), None)]
    return render_template("autoremove.html", rows=rows, total=total, breadcrumbs=breadcrumbs)

@app.route("/packages/autoremove/preview", methods=["GET", "POST"])
@login_required
def autoremove_preview():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))
    src = request.form if request.method == "POST" else request.args
    ids = src.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("autoremove"))
    results = _autoremove_many(systems)
    rows = []
    for s in systems:
        res = results[s.id]
        if s.active_job:
            ok, level, note = False, "secondary", tr("Une opération est déjà en cours sur ce système.")
        elif res.get("status") != "ok":
            ok, level, note = False, "danger", res.get("error") or tr("Simulation impossible.")
        elif res.get("blocked"):
            ok, level, note = False, "danger", tr("Refusé : retirerait {names} (indispensable à DUM ou au serveur).", names=", ".join(res["blocked"]))
        elif res.get("error"):
            ok, level, note = False, "danger", res["error"]
        elif not res.get("removes"):
            ok, level, note = False, "secondary", tr("Rien à supprimer.")
        else:
            ok, level, note = True, "success", tr("{n} paquet(s) seront supprimés.", n=len(res['removes']))
        rows.append({"system": s, "ok": ok, "level": level, "note": note,
                     "removes": sorted(res.get("removes", [])) if res.get("status") == "ok" else []})
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")), (tr("Paquets inutilisés"), url_for("autoremove")), (tr("Aperçu"), None)]
    return render_template("autoremove_confirm.html", rows=rows, breadcrumbs=breadcrumbs)

@app.route("/packages/autoremove/apply", methods=["POST"])
@login_required
def autoremove_apply():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Aucun système sélectionné."))
        return redirect(url_for("autoremove"))
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    todo = [s for s in systems if s.id not in busy_ids]
    skipped = [s.name for s in systems if s.id in busy_ids]
    if skipped:
        flash(tr("Ignoré (opération déjà en cours) : {names}", names=", ".join(skipped)))
    if not todo:
        return redirect(url_for("updates"))
    batch = str(uuid.uuid4())
    jobs = [UpdateJob(system_id=s.id, kind="autoremove", requested_by=current_user.username, batch=batch) for s in todo]
    db.session.add_all(jobs)
    db.session.commit()
    audit_jobs(jobs)
    flash(tr("{n} nettoyage(s) planifié(s) : le worker les exécute, le journal se met à jour en direct.", n=len(jobs)))
    if len(jobs) == 1:
        return redirect(url_for("update_job", job_id=jobs[0].id))
    return redirect(url_for("updates", batch=batch))

def _simulate_many(systems, func):
    """Lance func(hostname, port, user, clé, empreinte) (simulation en lecture seule) sur plusieurs systèmes en parallèle.
    Retourne {system_id: résultat}."""
    results, futures = {}, {}
    pool = ThreadPoolExecutor(max_workers=8)
    for s in systems:
        key = _system_key(s)
        if key is None:
            results[s.id] = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            futures[pool.submit(func, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint)] = s.id
    try:
        for fut in as_completed(futures, timeout=60):
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Simulation en erreur")
                results[futures[fut]] = {"status": "error", "error": tr("Erreur inattendue (voir les logs).")}
    except Exception:
        pass
    pool.shutdown(wait=False)
    for sid in futures.values():
        results.setdefault(sid, {"status": "offline", "error": tr("Délai dépassé.")})
    return results

@app.route("/packages/dist-upgrade")
@login_required
def dist_upgrade():
    """Mise à niveau complète (apt dist-upgrade) : un système par ligne, à choisir avant l'aperçu."""
    rows = [{"system": s, "online": s.status == "online"} for s in System.query.order_by(System.name).all()]
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")), (tr("Mise à niveau complète"), None)]
    return render_template("dist_upgrade.html", rows=rows, breadcrumbs=breadcrumbs)

@app.route("/packages/dist-upgrade/preview", methods=["GET", "POST"])
@login_required
def dist_upgrade_preview():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))
    src = request.form if request.method == "POST" else request.args
    ids = src.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("dist_upgrade"))
    results = _simulate_many(systems, simulate_dist_upgrade)
    rows = []
    for s in systems:
        res = results[s.id]
        ok_res = res.get("status") == "ok"
        upgrades, installs = (res.get("upgrades", []), res.get("installs", [])) if ok_res else ([], [])
        removes, kept = (sorted(res.get("removes", [])), res.get("kept_back", [])) if ok_res else ([], [])
        checked = False
        if s.active_job:
            ok, level, note = False, "secondary", tr("Une opération est déjà en cours sur ce système.")
        elif not ok_res:
            ok, level, note = False, "danger", res.get("error") or tr("Simulation impossible.")
        elif res.get("blocked"):
            ok, level, note = False, "danger", tr("Refusé : retirerait {names} (indispensable à DUM ou au serveur).", names=", ".join(res["blocked"]))
        elif res.get("error"):
            ok, level, note = False, "danger", res["error"]
        elif not (upgrades or installs or removes):
            ok, level, note = False, "secondary", tr("Rien à faire : le système est à jour.")
        elif removes:
            ok, level, checked = True, "warning", False          # suppression de paquets : à cocher explicitement
            note = tr("{up} mise(s) à jour, {new} nouveau(x) paquet(s), {rm} paquet(s) SUPPRIMÉ(S) : à cocher pour confirmer.",
                      up=len(upgrades), new=len(installs), rm=len(removes))
        else:
            ok, level, checked = True, "success", True
            note = tr("{up} mise(s) à jour, {new} nouveau(x) paquet(s), aucune suppression.", up=len(upgrades), new=len(installs))
        rows.append({"system": s, "ok": ok, "level": level, "note": note, "checked": checked,
                     "upgrades": [u["name"] for u in upgrades], "installs": [i["name"] for i in installs],
                     "removes": removes, "kept_back": kept})
    breadcrumbs = [(tr("Packages"), url_for("packages_grouped")), (tr("Mise à niveau complète"), url_for("dist_upgrade")), (tr("Aperçu"), None)]
    return render_template("dist_upgrade_confirm.html", rows=rows, breadcrumbs=breadcrumbs)

@app.route("/packages/dist-upgrade/apply", methods=["POST"])
@login_required
def dist_upgrade_apply():
    if not current_user.has_right("packages"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["packages"])))
        return redirect(url_for("index"))
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Aucun système sélectionné."))
        return redirect(url_for("dist_upgrade"))
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    todo = [s for s in systems if s.id not in busy_ids]
    skipped = [s.name for s in systems if s.id in busy_ids]
    if skipped:
        flash(tr("Ignoré (opération déjà en cours) : {names}", names=", ".join(skipped)))
    if not todo:
        return redirect(url_for("updates"))
    batch = str(uuid.uuid4())
    jobs = [UpdateJob(system_id=s.id, kind="dist-upgrade", requested_by=current_user.username, batch=batch) for s in todo]
    db.session.add_all(jobs)
    db.session.commit()
    audit_jobs(jobs)
    flash(tr("{n} mise(s) à niveau complète(s) planifiée(s) : le worker les exécute, le journal se met à jour en direct.", n=len(jobs)))
    if len(jobs) == 1:
        return redirect(url_for("update_job", job_id=jobs[0].id))
    return redirect(url_for("updates", batch=batch))

def _probe_many(systems):
    """Sonde (lecture seule) plusieurs systèmes en parallèle. Retourne {system_id: résultat de probe_reboot}."""
    results, futures = {}, {}
    pool = ThreadPoolExecutor(max_workers=8)
    for s in systems:
        key = _system_key(s)
        if key is None:
            results[s.id] = {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            futures[pool.submit(probe_reboot, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint)] = s.id
    try:
        for fut in as_completed(futures, timeout=25):
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Sonde de redémarrage en erreur")
                results[futures[fut]] = {"status": "error", "error": tr("Erreur inattendue (voir les logs).")}
    except Exception:
        pass
    pool.shutdown(wait=False)
    for sid in futures.values():
        results.setdefault(sid, {"status": "offline", "error": tr("Délai dépassé.")})
    return results

def _fmt_uptime(seconds):
    if seconds is None:
        return "—"
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    if days:
        return tr("{days} j {hours} h", days=days, hours=hours)
    return tr("{hours} h {minutes} min", hours=hours, minutes=rest // 60) if hours else tr("{minutes} min", minutes=rest // 60)

@app.route("/systems/reboot")
@login_required
def system_reboot():
    if not current_user.has_right("reboot"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["reboot"])))
        return redirect(url_for("index"))
    systems = System.query.order_by(System.name).all()
    selected = set(request.args.getlist("system_id", type=int))
    if request.args.get("needed") == "1":
        selected |= {s.id for s in systems if s.reboot_required}
    breadcrumbs = [(tr("Systems"), url_for("systems")), (tr("Redémarrer"), None)]
    return render_template("system_reboot.html", systems=systems, selected=selected, breadcrumbs=breadcrumbs)

@app.route("/systems/reboot/preview", methods=["POST"])
@login_required
def system_reboot_preview():
    if not current_user.has_right("reboot"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["reboot"])))
        return redirect(url_for("index"))
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("system_reboot"))
    results = _probe_many(systems)
    rows = []
    for s in systems:
        res = results[s.id]
        row = {"system": s, "res": res, "ok": False, "level": "danger", "note": "", "grant": False,
               "uptime": _fmt_uptime(res.get("uptime"))}
        if s.active_job:
            row.update(level="secondary", note=tr("Une opération est déjà en cours sur ce système."))
        elif res.get("status") != "ok":
            row["note"] = res.get("error") or tr("Serveur injoignable.")
        elif not res.get("granted"):
            row.update(note=tr("DUM n'a pas encore le droit de redémarrer ce serveur."), grant=True)
        elif res.get("users"):
            row.update(ok=True, level="warning", note=tr("Prêt, mais des sessions sont ouvertes : {users}.", users=", ".join(res["users"])))
        else:
            row.update(ok=True, level="success", note=tr("Prêt à redémarrer."))
        rows.append(row)
    breadcrumbs = [(tr("Systems"), url_for("systems")), (tr("Redémarrer"), url_for("system_reboot")), (tr("Confirmation"), None)]
    return render_template("system_reboot_confirm.html", rows=rows, breadcrumbs=breadcrumbs)

@app.route("/systems/reboot/apply", methods=["POST"])
@login_required
def system_reboot_apply():
    if not current_user.has_right("reboot"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["reboot"])))
        return redirect(url_for("index"))
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Aucun système sélectionné."))
        return redirect(url_for("system_reboot"))
    if request.form.get("confirm") != "1":
        flash(tr("Cocher la case de confirmation pour lancer le redémarrage."))
        return redirect(url_for("system_reboot", system_id=ids))
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    todo = [s for s in systems if s.id not in busy_ids]
    skipped = [s.name for s in systems if s.id in busy_ids]
    if skipped:
        flash(tr("Ignoré (opération déjà en cours) : {names}", names=", ".join(skipped)))
    if not todo:
        return redirect(url_for("updates"))
    batch = str(uuid.uuid4())
    jobs = [UpdateJob(system_id=s.id, kind="reboot", requested_by=current_user.username, batch=batch) for s in todo]
    db.session.add_all(jobs)
    db.session.commit()
    audit_jobs(jobs)
    flash(tr("{n} redémarrage(s) planifié(s) : le worker les lance, puis attend le retour de chaque serveur.", n=len(jobs)))
    if len(jobs) == 1:
        return redirect(url_for("update_job", job_id=jobs[0].id))
    return redirect(url_for("updates", batch=batch))

def _valid_template_filename(name):
    return name == "sources.list" or bool(NEW_NAME_RE.match(name))

def _list_many(systems):
    """Lit les fichiers de sources de plusieurs systèmes en parallèle. Retourne {system_id: résultat de list_sources}."""
    results, futures = {}, {}
    pool = ThreadPoolExecutor(max_workers=8)
    for s in systems:
        key = _system_key(s)
        if key is None:
            results[s.id] = {"ok": False, "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?"), "files": []}
        else:
            futures[pool.submit(list_sources, s.hostname, s.port, s.ssh_user, key, s.host_key_fingerprint)] = s.id
    try:
        for fut in as_completed(futures, timeout=25):
            try:
                results[futures[fut]] = fut.result()
            except Exception:
                elog.exception("Lecture des sources en erreur")
                results[futures[fut]] = {"ok": False, "error": tr("Erreur inattendue (voir les logs)."), "files": []}
    except Exception:
        pass
    pool.shutdown(wait=False)
    for sid in futures.values():
        results.setdefault(sid, {"ok": False, "error": tr("Délai dépassé."), "files": []})
    return results

@app.route("/source-templates")
@login_required
def source_templates():
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    templates_ = SourceTemplate.query.order_by(SourceTemplate.name).all()
    return render_template("source_templates.html", templates_=templates_,
                           selected=request.args.getlist("system_id", type=int),
                           breadcrumbs=[(tr("Templates apt"), None)])

def _template_form_values(tpl=None):
    if request.method == "POST":
        return {"name": request.form.get("name", "").strip(), "filename": request.form.get("filename", "").strip(),
                "description": request.form.get("description", "").strip(), "content": request.form.get("content", "")}
    if tpl is not None:
        return {"name": tpl.name, "filename": tpl.filename, "description": tpl.description or "", "content": tpl.content}
    return {"name": "", "filename": "", "description": "", "content": ""}

def _template_problem(form, tpl=None):
    """Valide le formulaire ; retourne (message d'erreur ou None, contenu normalisé)."""
    try:
        content = normalize(form["content"])
    except ValueError as exc:
        return str(exc), ""
    if not form["name"] or len(form["name"]) > 80:
        return tr("Nom du template obligatoire (80 caractères maximum)."), content
    if len(form["description"]) > 255:
        return tr("Description trop longue (255 caractères maximum)."), content
    if not _valid_template_filename(form["filename"]):
        return tr("Nom de fichier invalide : « sources.list », ou un nom en .list / .sources (lettres, chiffres, point, tiret, souligné)."), content
    if not content.strip():
        return tr("Le contenu ne peut pas être vide."), content
    other = SourceTemplate.query.filter_by(name=form["name"]).first()
    if other is not None and (tpl is None or other.id != tpl.id):
        return tr("Un template porte déjà ce nom."), content
    return None, content

@app.route("/source-templates/new", methods=["GET", "POST"])
@login_required
def source_template_new():
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    form = _template_form_values()
    if request.method == "GET" and request.args.get("system_id", type=int) and request.args.get("path"):
        # « Enregistrer comme template » depuis la page Sources apt d'un système : on préremplit avec le fichier actuel
        system = db.get_or_404(System, request.args.get("system_id", type=int))
        path = request.args.get("path", "")
        data = _read_sources(system)
        current = next((f for f in data["files"] if f["path"] == path), None) if data["ok"] else None
        if current is None:
            flash(data["error"] or tr("{path} introuvable sur {name}.", path=path, name=system.name))
        else:
            form.update(filename=path.rsplit("/", 1)[-1], content=current["content"],
                        description=tr("Copié depuis {name}", name=system.name))
    if request.method == "POST":
        problem, content = _template_problem(form)
        if problem:
            flash(problem)
        else:
            tpl = SourceTemplate(name=form["name"], filename=form["filename"], description=form["description"] or None,
                                 content=content, created_by=current_user.username)
            db.session.add(tpl)
            db.session.commit()
            flash(tr("Template « {name} » enregistré. Choisis maintenant les systèmes sur lesquels le déployer.", name=tpl.name))
            return redirect(url_for("source_template_deploy", template_id=tpl.id))
    return render_template("source_template_form.html", tpl=None, form=form,
                           breadcrumbs=[(tr("Templates apt"), url_for("source_templates")), (tr("Nouveau"), None)])

@app.route("/source-templates/<int:template_id>/edit", methods=["GET", "POST"])
@login_required
def source_template_edit(template_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    tpl = db.get_or_404(SourceTemplate, template_id)
    form = _template_form_values(tpl)
    if request.method == "POST":
        problem, content = _template_problem(form, tpl)
        if problem:
            flash(problem)
        else:
            tpl.name, tpl.filename, tpl.content = form["name"], form["filename"], content
            tpl.description = form["description"] or None
            db.session.commit()
            flash(tr("Template « {name} » mis à jour (les systèmes déjà déployés ne changent pas tant que tu ne redéploies pas).", name=tpl.name))
            return redirect(url_for("source_templates"))
    return render_template("source_template_form.html", tpl=tpl, form=form,
                           breadcrumbs=[(tr("Templates apt"), url_for("source_templates")), (tpl.name, None)])

@app.route("/source-templates/<int:template_id>/delete", methods=["POST"])
@login_required
def source_template_delete(template_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    tpl = db.get_or_404(SourceTemplate, template_id)
    db.session.delete(tpl)
    db.session.commit()
    audit("template supprimé", template=tpl.name, by=current_user.username)
    flash(tr("Template « {name} » supprimé (les fichiers déjà déployés sur les serveurs ne sont pas touchés).", name=tpl.name))
    return redirect(url_for("source_templates"))

@app.route("/source-templates/<int:template_id>/deploy")
@login_required
def source_template_deploy(template_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    tpl = db.get_or_404(SourceTemplate, template_id)
    systems = System.query.order_by(System.name).all()
    return render_template("source_template_deploy.html", tpl=tpl, systems=systems,
                           selected=set(request.args.getlist("system_id", type=int)),
                           breadcrumbs=[(tr("Templates apt"), url_for("source_templates")), (tpl.name, None), (tr("Déployer"), None)])

def _template_verdict(system, data, tpl, content):
    """(sélectionnable, niveau, message, lignes de différences) pour un système."""
    if system.active_job:
        return False, "secondary", tr("Une opération est déjà en cours sur ce système."), []
    if not data["ok"]:
        return False, "danger", data["error"], []
    current = next((f for f in data["files"] if f["path"] == tpl.path), None)
    if current is not None:
        if not current["granted"]:
            return False, "danger", tr("Droit d'écriture manquant sur ce fichier : page « Sources apt » du système, puis « Autoriser l'édition »."), []
        old = normalize(current["content"])
        if old == content:
            return False, "secondary", tr("Déjà identique au template."), []
        return True, "warning", tr("Le fichier existant sera remplacé."), diff_lines(old, content)
    if tpl.filename == "sources.list":
        return False, "danger", tr("/etc/apt/sources.list n'existe pas sur ce système."), []
    if not data.get("can_create"):
        return False, "danger", (tr("Création impossible sans mot de passe admin sur ce serveur (droit manquant ou sudo < 1.9.10) : créer le fichier depuis « Sources apt > Ajouter un fichier ».")), []
    return True, "success", tr("Le fichier sera créé."), [("text-success", "+" + line) for line in content.splitlines()]

@app.route("/source-templates/<int:template_id>/preview", methods=["POST"])
@login_required
def source_template_preview(template_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    tpl = db.get_or_404(SourceTemplate, template_id)
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Choisir au moins un système."))
        return redirect(url_for("source_template_deploy", template_id=tpl.id))
    content = normalize(tpl.content)
    results = _list_many(systems)
    rows = []
    for s in systems:
        ok, level, note, diff = _template_verdict(s, results[s.id], tpl, content)
        rows.append({"system": s, "ok": ok, "level": level, "note": note, "diff": diff})
    return render_template("source_template_confirm.html", tpl=tpl, rows=rows,
                           breadcrumbs=[(tr("Templates apt"), url_for("source_templates")), (tpl.name, None), (tr("Aperçu"), None)])

@app.route("/source-templates/<int:template_id>/apply", methods=["POST"])
@login_required
def source_template_apply(template_id):
    if not current_user.has_right("sources"):
        flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["sources"])))
        return redirect(url_for("index"))
    tpl = db.get_or_404(SourceTemplate, template_id)
    ids = request.form.getlist("system_id", type=int)
    systems = System.query.filter(System.id.in_(ids)).order_by(System.name).all() if ids else []
    if not systems:
        flash(tr("Aucun système sélectionné."))
        return redirect(url_for("source_template_deploy", template_id=tpl.id))
    content = normalize(tpl.content)                  # toujours la version enregistrée, jamais un contenu venu du formulaire
    busy_ids = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
    todo = [s for s in systems if s.id not in busy_ids]
    if len(todo) < len(systems):
        flash(tr("Ignoré (opération déjà en cours) : {names}", names=", ".join(s.name for s in systems if s.id in busy_ids)))
    if not todo:
        return redirect(url_for("updates"))
    batch = str(uuid.uuid4())
    jobs = [UpdateJob(system_id=s.id, kind="sources", package=tpl.path, payload=content,
                      requested_by=current_user.username, batch=batch) for s in todo]
    db.session.add_all(jobs)
    db.session.commit()
    audit_jobs(jobs)
    flash(tr("« {name} » : {n} déploiement(s) planifié(s). Chacun est vérifié par apt-get update et annulé si les dépôts cassent.", name=tpl.name, n=len(jobs)))
    if len(jobs) == 1:
        return redirect(url_for("update_job", job_id=jobs[0].id))
    return redirect(url_for("updates", batch=batch))

try:
    import fcntl  # Linux (Docker) ; absent sous Windows en développement
except ImportError:
    fcntl = None

@contextmanager
def _init_lock():
    """Verrou inter-processus : une seule initialisation de la base à la fois.

    Au démarrage, le site (2 workers gunicorn) et le worker importent tous app.py en même temps ;
    sans ce verrou, ils migrent la base en parallèle et s'écrasent mutuellement (« database is locked »,
    « no such column »...). Le premier prépare la base, les suivants trouvent tout déjà en place.
    """
    if fcntl is None:
        yield
        return
    with open(DB_PATH + ".init.lock", "w") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)  # attend son tour
        try:
            yield
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)

def create_default_admin():
    """Premier démarrage : aucun utilisateur -> création de l'administrateur par défaut."""
    if User.query.count() > 0:
        return
    username = os.environ.get("ADMIN_DEFAULT_USER", "admin")
    password = os.environ.get("ADMIN_DEFAULT_PASSWORD") or _read_secret_file("ADMIN_DEFAULT_PASSWORD_FILE")
    chosen = bool(password)                        # mot de passe fourni par l'exploitant : pas de changement imposé
    password = password or security.DEFAULT_PASSWORD
    user = User(username=username, email=os.environ.get("ADMIN_DEFAULT_EMAIL", "admin@localhost"), is_admin=True,
                must_change_password=not chosen)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    if chosen:
        print(f"[DUM] Premier démarrage : utilisateur « {username} » créé avec le mot de passe fourni.", flush=True)
    else:
        print(f"[DUM] Premier démarrage : utilisateur « {username} » créé avec le mot de passe par défaut ; "
              "il sera demandé d'en choisir un nouveau à la première connexion.", flush=True)

def _read_secret_file(var):
    path = os.environ.get(var)
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError as exc:
        print(f"[DUM] {var} illisible ({exc})", file=sys.stderr, flush=True)
        return None

def flag_default_passwords():
    """Comptes dont le mot de passe est encore celui d'usine (installations existantes) : changement imposé."""
    for user in User.query.filter_by(must_change_password=False).all():
        if user.check_password(security.DEFAULT_PASSWORD):
            user.must_change_password = True
            print(f"[DUM] « {user.username} » a encore le mot de passe par défaut : changement imposé à la prochaine connexion.", flush=True)
    db.session.commit()

import cve_data
cve_data.init(db, System=System, Package=Package, fernet=fernet)
import alerts
alerts.init(db, User=User, System=System, Package=Package, fernet=fernet)

# ---------------------------------------------------------------------------
# Vulnérabilités (CVE) : calcul par le worker, lecture ici
# ---------------------------------------------------------------------------
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,10}$")
CVE_STATE_LABELS = {"fix_available": N_("Correctif disponible"), "fix_pending": N_("Corrigée par Debian, pas dans vos dépôts"),
                    "unfixed": N_("Non corrigée"), "undetermined": N_("Non évaluée par Debian")}
CVE_STATE_CLASSES = {"fix_available": "success", "fix_pending": "warning text-dark", "unfixed": "danger", "undetermined": "secondary"}
CVE_SEV_CLASSES = {"CRITICAL": "danger", "HIGH": "warning text-dark", "MEDIUM": "info text-dark", "LOW": "secondary"}

def _cve_rows(findings, infos):
    """Ajoute à chaque résultat sa gravité d'affichage (NVD si connu, sinon urgence Debian) et trie du plus grave au moins grave."""
    rows = []
    for f in findings:
        info = infos.get(f.cve)
        severity = info.severity if info is not None and info.severity in cve_data.SEVERITIES else None
        low = (f.urgency or "").lower() in cve_data.LOW_URGENCIES
        rows.append({"f": f, "info": info, "severity": severity, "low": low,
                     "rank": cve_data.severity_rank(info, f.urgency), "cvss": info.cvss if info is not None else None})
    rows.sort(key=lambda r: (r["rank"], -(r["cvss"] or 0), r["f"].cve))
    return rows

def _cve_filter(rows, args):
    state, severity = args.get("state", ""), args.get("severity", "")
    query = (args.get("q") or "").strip().lower()
    show_low = args.get("low") == "1"
    out = []
    for r in rows:
        f = r["f"]
        if state == "fixable" and f.state != "fix_available":
            continue
        if state in cve_data.STATES and f.state != state:
            continue
        if not state and f.state == "undetermined" and not query:
            continue                                        # « non évaluée » : visible seulement sur demande
        if severity == "UNKNOWN" and r["severity"]:
            continue
        if severity in cve_data.SEVERITIES and r["severity"] != severity:
            continue
        if r["low"] and not show_low and not query:
            continue
        if args.get("src") and f.source != args.get("src"):    # paquet source exact (lien depuis la colonne CVE de la page Paquets)
            continue
        if query and query not in (f.cve + " " + (f.packages or "") + " " + (f.source or "") + " " + ((r["info"].description or "") if r["info"] else "")).lower():
            continue
        out.append(r)
    return out

def _cve_context():
    return {"cve_state_labels": CVE_STATE_LABELS, "cve_state_classes": CVE_STATE_CLASSES, "cve_sev_classes": CVE_SEV_CLASSES}

@app.context_processor
def inject_rights_helpers():
    """has_right('update') / has_any_right() / has_any_right('update', 'packages') dans les gabarits (un administrateur a tout)."""
    def has_right(name):
        return current_user.is_authenticated and current_user.has_right(name)

    def has_any_right(*names):
        return current_user.is_authenticated and bool(current_user.rights() & (set(names) if names else {k for k, _, _ in PERMISSIONS}))
    return dict(has_right=has_right, has_any_right=has_any_right, permissions_list=PERMISSIONS)

@app.context_processor
def inject_cve_helpers():
    #return dict(_cve_context(), cve_status=cve_data.status_summary, cve_counts=cve_counts)
    return dict(_cve_context(), cve_status=cve_data.status_summary, cve_counts=cve_counts,
                    cve_pkg_enabled=lambda: get_settings()["cve_enabled"], cve_for_package = cve_for_package, cve_for_name = cve_for_name)

def _cve_pkg_index():
    """Index des CVE « actionnables » (mêmes règles que cve_counts) par (système, paquet source), et correspondance nom binaire -> sources.
    Calculé une seule fois par requête : la page Paquets l'appelle à chaque ligne."""

    if hasattr(g, "_cve_pkg"):
        return g._cve_pkg
    Finding, Info = cve_data.M["Finding"], cve_data.M["Info"]
    infos = {i.cve: i for i in Info.query.all()}
    per = {}  # (system_id, source) -> {cve: {"sev", "fixable"}}

    for f in Finding.query.all():
        if f.state == "undetermined" or (f.urgency or "").lower() in cve_data.LOW_URGENCIES:
            continue
        info = infos.get(f.cve)
        sev = info.severity if info is not None and info.severity in cve_data.SEVERITIES else "UNKNOWN"
        per.setdefault((f.system_id, f.source), {})[f.cve] = {"sev": sev, "fixable": f.state == "fix_available"}
    names = {}  # nom du paquet binaire -> {(system_id, source)}
    sources = {src for _sid, src in per}
    if sources:
        rows = db.session.query(Package.system_id, Package.name, Package.source_name).filter(
            or_(Package.source_name.in_(sources), and_(Package.source_name.is_(None), Package.name.in_(sources)))).all()
        for sid, name, src in rows:
            key = (sid, src or name)
            if key in per:
                names.setdefault(name, set()).add(key)
    g._cve_pkg = (per, names)
    return g._cve_pkg

def _cve_summary(cves, source):
    out = {"total": len(cves), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "fixable": 0, "src": source}
    for c in cves.values():
        out[c["sev"]] += 1
        out["fixable"] += c["fixable"]
    return out

def cve_for_package(p):
    """Résumé des CVE d'une ligne de la page Paquets (un paquet sur un système), ou None."""
    cves = _cve_pkg_index()[0].get((p.system_id, p.source_name or p.name))
    return _cve_summary(cves, p.source_name or p.name) if cves else None

def cve_for_name(name):
    """Résumé des CVE d'un paquet sur l'ensemble des systèmes (liste groupée), ou None."""
    per, names = _cve_pkg_index()
    keys = sorted(names.get(name, ()), key=lambda k: k[1])
    if not keys:
        return None
    merged = {}
    for key in keys:
        for cve, c in per[key].items():
            if cve not in merged or (c["fixable"] and not merged[cve]["fixable"]):
                merged[cve] = c
    return _cve_summary(merged, keys[0][1])

def cve_counts():
    """{system_id: {"total", "critical", "high", "fixable"}} pour la liste des systèmes (résultats « actionnables » seulement)."""
    if hasattr(g, "_cve_counts"):                       # une seule requête par page, même appelé à chaque ligne du tableau
        return g._cve_counts
    Finding, Info = cve_data.M["Finding"], cve_data.M["Info"]
    infos = {i.cve: i for i in Info.query.all()}
    out = g._cve_counts = {}
    for f in Finding.query.all():
        if f.state == "undetermined" or (f.urgency or "").lower() in cve_data.LOW_URGENCIES:
            continue
        c = out.setdefault(f.system_id, {"total": 0, "critical": 0, "high": 0, "fixable": 0})
        info = infos.get(f.cve)
        c["total"] += 1
        c["critical"] += bool(info is not None and info.severity == "CRITICAL")
        c["high"] += bool(info is not None and info.severity == "HIGH")
        c["fixable"] += f.state == "fix_available"
    return out

@app.route("/systems/<int:system_id>/cves")
@login_required
def system_cves(system_id):
    system = db.get_or_404(System, system_id)
    Finding, Info = cve_data.M["Finding"], cve_data.M["Info"]
    findings = Finding.query.filter_by(system_id=system.id).all()
    infos = {i.cve: i for i in Info.query.filter(Info.cve.in_([f.cve for f in findings])).all()} if findings else {}
    rows = _cve_rows(findings, infos)
    shown = _cve_filter(rows, request.args)
    summary = {"total": 0, "fixable": 0, "unfixed": 0, "pending": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for r in rows:
        if r["f"].state == "undetermined" or r["low"]:
            continue
        summary["total"] += 1
        summary["fixable"] += r["f"].state == "fix_available"
        summary["unfixed"] += r["f"].state == "unfixed"
        summary["pending"] += r["f"].state == "fix_pending"
        summary[r["severity"] or "UNKNOWN"] += 1
    pkgs = Package.query.filter_by(system_id=system.id)
    no_source = pkgs.filter(Package.source_name.is_(None)).count()
    release = cve_data.release_of(system)
    meta = cve_data.status_summary()
    limit = 500
    return render_template("system_cves.html", system=system, rows=shown[:limit], truncated=len(shown) > limit, shown_count=len(shown),
                           summary=summary, no_source=no_source, package_count=pkgs.count(), release=release, meta=meta,
                           args=request.args, enabled=get_settings()["cve_enabled"],
                           evaluated=cve_data.meta_get("eval:%d" % system.id) is not None,
                           breadcrumbs=[(tr("Systems"), url_for("systems")), (system.name, None)])

@app.route("/cves")
@login_required
def cves_overview():
    Finding, Info = cve_data.M["Finding"], cve_data.M["Info"]
    findings = Finding.query.all()
    names = {s.id: s.name for s in System.query.all()}
    infos = {i.cve: i for i in Info.query.all()}
    rows = _cve_rows(findings, infos)
    rows = _cve_filter(rows, request.args)
    grouped = {}
    for r in rows:
        f = r["f"]
        g = grouped.setdefault(f.cve, {"cve": f.cve, "info": r["info"], "severity": r["severity"], "rank": r["rank"], "cvss": r["cvss"],
                                       "urgency": f.urgency, "systems": set(), "packages": set(), "fixable": set(), "states": set()})
        g["systems"].add(f.system_id)
        g["packages"].add(f.source)
        g["states"].add(f.state)
        if f.state == "fix_available":
            g["fixable"].add(f.system_id)
    items = sorted(grouped.values(), key=lambda g: (g["rank"], -(g["cvss"] or 0), -len(g["systems"]), g["cve"]))
    per_page = 100
    page = max(1, request.args.get("page", 1, type=int))
    pages = max(1, -(-len(items) // per_page))
    page = min(page, pages)
    return render_template("cves.html", items=items[(page - 1) * per_page: page * per_page], total=len(items), page=page, pages=pages,
                           args=request.args, page_args={k: v for k, v in request.args.items() if k != 'page'}, system_count=System.query.count(), names=names, meta=cve_data.status_summary(),
                           enabled=get_settings()["cve_enabled"],
                           breadcrumbs=[(tr("Vulnérabilités"), url_for("cves_overview"))])

@app.route("/cves/<cve_id>")
@login_required
def cve_detail(cve_id):
    if not CVE_ID_RE.match(cve_id):
        abort(404)
    Finding, Info = cve_data.M["Finding"], cve_data.M["Info"]
    findings = Finding.query.filter_by(cve=cve_id).all()
    if not findings:
        abort(404)
    info = db.session.get(Info, cve_id)
    names = {s.id: s for s in System.query.all()}
    rows = sorted(({"f": f, "system": names.get(f.system_id)} for f in findings if names.get(f.system_id)),
                  key=lambda r: (r["system"].name.lower(), r["f"].source))
    return render_template("cve_detail.html", cve=cve_id, info=info, rows=rows,
                           severity=info.severity if info is not None and info.severity in cve_data.SEVERITIES else None,
                           urgency=findings[0].urgency,
                           breadcrumbs=[(tr("Vulnérabilités"), url_for("cves_overview")), (cve_id, None)])

@app.route("/admin/cve/refresh", methods=["POST"])
@login_required
def admin_cve_refresh():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    cve_data.meta_set("refresh_requested", "1")
    audit("actualisation des CVE demandée", user=current_user.username)
    flash(tr("Actualisation demandée : le worker télécharge la base Debian au prochain cycle (moins d'une minute)."))
    return redirect(request.referrer if request.referrer and urlparse(request.referrer).netloc == request.host else url_for("cves_overview"))

# ---------------------------------------------------------------------------
# Alertes e-mail (administrateurs) : courrier sortant, destinataires, événements. Envoi : worker, voir alerts.py
# ---------------------------------------------------------------------------
@app.route("/admin/alerts", methods=["GET", "POST"])
@login_required
def admin_alerts():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    users = User.query.order_by(User.id).all()
    conf = alerts.load()
    if request.method == "POST":
        f = request.form
        errors = []
        new = {"enabled": "1" if f.get("enabled") else "0", "smtp_verify": "1" if f.get("smtp_verify") else "0"}
        for _flag, kind, _l, _h in alerts.EVENTS:
            new[_flag] = "1" if f.get(_flag) else "0"
        host = (f.get("smtp_host") or "").strip()
        if host and not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
            errors.append(tr("Serveur SMTP invalide."))
        port = (f.get("smtp_port") or "").strip()
        if port and not (port.isdigit() and 1 <= int(port) <= 65535):
            errors.append(tr("Port SMTP invalide (1 à 65535)."))
        security = f.get("smtp_security") or "starttls"
        if security not in dict(alerts.SECURITY):
            errors.append(tr("Sécurité SMTP invalide."))
        cve_min = f.get("cve_min") or "all"
        if cve_min not in dict(alerts.CVE_MIN):
            errors.append(tr("Gravité minimale invalide."))
        lang = f.get("lang") or "fr"
        if lang not in i18n.language_codes():
            errors.append(tr("Langue invalide."))
        sender = (f.get("mail_from") or "").strip()
        if sender and not alerts.EMAIL_RE.match(sender):
            errors.append(tr("Adresse d'expéditeur invalide."))
        good, bad = alerts.split_addresses(f.get("global_to"))
        if bad:
            errors.append(tr("Adresse(s) invalide(s) : {list}.", list=", ".join(bad[:5])))
        site_url = (f.get("site_url") or "").strip()
        if site_url and not re.fullmatch(r"https?://[^\s<>\"']{1,200}", site_url):
            errors.append(tr("Adresse du site invalide (http:// ou https://…)."))
        smtp_user = (f.get("smtp_user") or "").strip()
        if len(smtp_user) > 254 or "\n" in smtp_user:
            errors.append(tr("Identifiant SMTP invalide."))
        password = f.get("smtp_password") or ""
        if len(password) > 200:
            errors.append(tr("Mot de passe SMTP trop long."))
        if errors:
            for e in errors:
                flash(e)
            return redirect(url_for("admin_alerts"))
        new.update(smtp_host=host, smtp_port=port or "587", smtp_security=security, smtp_user=smtp_user, mail_from=sender,
                   global_to=", ".join(good), site_url=site_url, lang=lang, cve_min=cve_min)
        changed_kinds = [kind for flag, kind, _l, _h in alerts.EVENTS if new[flag] == "0" or (kind == "cve" and cve_min != conf["cve_min"])]
        for k, v in new.items():
            alerts.cset(k, v)
        if f.get("delete_password"):
            alerts.set_password("")
        elif password:
            alerts.set_password(password)
        if new["enabled"] == "0":
            alerts.reset_state()                                   # réactivation : on repart de l'état du moment
        else:
            alerts.reset_state(changed_kinds)
        chosen = {int(x) for x in f.getlist("alert_users") if x.isdigit()}
        for u in users:
            u.alert_optin = u.id in chosen
        alerts.cset("next_try", None)
        db.session.commit()
        audit("alertes e-mail : réglages enregistrés", user=current_user.username, enabled=new["enabled"] == "1",
              recipients=len(alerts.recipients()))
        flash(tr("Réglages des alertes enregistrés."))
        return redirect(url_for("admin_alerts"))
    why = alerts.ready(conf)
    return render_template("admin/alerts.html", conf=conf, users=users, events=alerts.EVENTS, cve_min=alerts.CVE_MIN,
                           security=alerts.SECURITY, languages=i18n.languages(), has_password=alerts.has_password(),
                           problem=why, last_error=alerts.cget("last_error", ""), last_sent=alerts.cget("last_sent", ""),
                           n_recipients=len(alerts.recipients(conf)),
                           breadcrumbs=[(tr("Administration"), ''), (tr("Alertes e-mail"), url_for('admin_alerts'))])

@app.route("/admin/alerts/test", methods=["POST"])
@login_required
def admin_alerts_test():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    to, bad = alerts.split_addresses(request.form.get("test_to") or current_user.email)
    if bad or len(to) != 1:
        flash(tr("Indiquez une adresse e-mail valide pour le test."))
    else:
        error = alerts.send_test(to[0])
        audit("alertes e-mail : message de test", user=current_user.username, to=to[0], ok=error is None)
        flash(tr("Message de test envoyé à {to}.", to=to[0]) if error is None else tr("Envoi impossible : {error}", error=error))
    return redirect(url_for("admin_alerts"))

@app.route("/admin/cve/nvd-key", methods=["POST"])
@login_required
def admin_cve_nvd_key():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    if request.form.get("delete"):
        cve_data.set_nvd_key("")
        audit("clé API NVD supprimée", user=current_user.username)
        flash(tr("Clé API NVD supprimée."))
    else:
        key = (request.form.get("nvd_key") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9-]{20,80}", key):
            flash(tr("Clé API NVD invalide : 20 à 80 caractères (lettres, chiffres, tirets)."))
        else:
            cve_data.set_nvd_key(key)
            audit("clé API NVD enregistrée", user=current_user.username)
            flash(tr("Clé API NVD enregistrée (chiffrée en base)."))
    return redirect(url_for("admin_settings") + "#nvd")

@app.route("/admin/cve/nvd-test", methods=["POST"])
@login_required
def admin_cve_nvd_test():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    key = cve_data.get_nvd_key()
    try:
        data = cve_data.nvd_fetch("CVE-2021-44228", key, timeout=15)
        if data["state"] == "ok":
            flash(tr("API NVD joignable{key} : CVE-2021-44228 = CVSS {score}.", key=tr(" avec votre clé") if key else tr(" (sans clé : débit réduit)"), score=data.get("cvss")))
        else:
            flash(tr("API NVD joignable, mais réponse inattendue."))
    except cve_data.RateLimited as exc:
        flash(tr("API NVD : refus (HTTP {code}) : clé invalide ou limite de débit atteinte.", code=exc))
    except Exception as exc:
        flash(tr("API NVD injoignable : {error}", error=str(exc)[:200]))
    return redirect(url_for("admin_settings") + "#nvd")

# ---------------------------------------------------------------------------
# APT-Mirror : miroir Debian local (conteneur « apt-mirror »), voir mirror.py
# Lecture ouverte à tout compte connecté ; modifier le mirror.list et lancer/annuler une synchronisation : droit « mirror » ;
# réglages généraux : administrateurs.
# ---------------------------------------------------------------------------
import mirror as mirror_mod

@app.template_filter("mirror_dt")
def _mirror_dt(value):
    return value[:16].replace("T", " ") if value else "—"

@app.template_filter("mirror_dur")
def _mirror_dur(seconds):
    if seconds is None:
        return "—"
    seconds = int(seconds)
    h, rest = divmod(seconds, 3600)
    m, s = divmod(rest, 60)
    return "%dh %02dmin" % (h, m) if h else ("%dmin %02ds" % (m, s) if m else "%ds" % s)

@app.template_filter("mirror_size")
def _mirror_size(value):
    return mirror_mod.human_size(value)

def _mirror_denied():
    flash(tr("Droit insuffisant : « {right} ».", right=tr(PERM_LABELS["mirror"])))
    return redirect(url_for("mirror_dashboard"))

def _mirror_current_log(state, history):
    run = state.get("run") or {}
    if run.get("log"):
        return run["log"]
    if history and history[0].get("log"):
        return history[0]["log"]
    names = mirror_mod.log_names()
    return names[0] if names else None

@app.route("/apt-mirror")
@login_required
def mirror_dashboard():
    init_error = None
    try:
        mirror_mod.ensure_initialized()
    except OSError as exc:
        init_error = str(exc)
    state = mirror_mod.read_state()
    history = mirror_mod.read_history(15)
    log_name = _mirror_current_log(state, history)
    log_text = mirror_mod.read_log(log_name, 80)[0] if log_name else None
    settings = mirror_mod.load_settings()
    disk = state.get("disk") or {}
    disk_pct = int(round(100.0 * disk["used"] / disk["total"])) if disk.get("total") else None
    return render_template("mirror_dashboard.html", state=state, history=history, log_name=log_name, log_text=log_text, settings=settings,
                           disk_pct=disk_pct, init_error=init_error, can_manage=current_user.has_right("mirror"),
                           breadcrumbs=[(tr("APT-Mirror"), None)])

@app.route("/apt-mirror/status.json")
@login_required
def mirror_status():
    state = mirror_mod.read_state()
    history = mirror_mod.read_history(1)
    log_name = _mirror_current_log(state, history)
    log_text = mirror_mod.read_log(log_name, 80)[0] if log_name else None
    return jsonify(alive=state.get("alive", False), running=bool(state.get("running")), progress=state.get("progress"),
                   nginx=state.get("nginx"), log_name=log_name, log=log_text or "",
                   last_status=(state.get("last") or {}).get("status"), run=(state.get("run") or {}).get("id"))

@app.route("/apt-mirror/sync", methods=["POST"])
@login_required
def mirror_sync():
    if not current_user.has_right("mirror"):
        return _mirror_denied()
    state = mirror_mod.read_state()
    if not state.get("alive"):
        flash(tr("Le conteneur apt-mirror ne répond pas : synchronisation impossible pour l'instant."))
    elif state.get("running"):
        flash(tr("Une synchronisation est déjà en cours."))
    else:
        mirror_mod.request_sync(current_user.username)
        audit("miroir : synchronisation demandée", user=current_user.username)
        flash(tr("Synchronisation demandée : elle démarre dans quelques secondes."))
    return redirect(url_for("mirror_dashboard"))

@app.route("/apt-mirror/cancel", methods=["POST"])
@login_required
def mirror_cancel():
    if not current_user.has_right("mirror"):
        return _mirror_denied()
    state = mirror_mod.read_state()
    if state.get("alive") and state.get("running"):
        mirror_mod.request_cancel(current_user.username)
        audit("miroir : annulation demandée", user=current_user.username)
        flash(tr("Annulation demandée : la synchronisation s'arrête dans quelques secondes (le miroir reste cohérent)."))
    else:
        flash(tr("Aucune synchronisation en cours."))
    return redirect(url_for("mirror_dashboard"))

@app.route("/apt-mirror/log/<name>")
@login_required
def mirror_log(name):
    text, truncated = mirror_mod.read_log(name, 2000)
    if text is None:
        abort(404)
    return render_template("mirror_log.html", name=name, text=text, truncated=truncated,
                           breadcrumbs=[(tr("APT-Mirror"), url_for("mirror_dashboard")), (name, None)])

@app.route("/apt-mirror/config", methods=["GET", "POST"])
@login_required
def mirror_config():
    if not current_user.is_admin:
        flash(tr("Accès réservé aux administrateurs."))
        return redirect(url_for("index"))
    try:
        mirror_mod.ensure_initialized()
    except OSError as exc:
        flash(tr("Dossier d'échange avec le miroir inaccessible : {error}", error=exc))
    values = mirror_mod.load_settings()
    if request.method == "POST":
        new, errors = mirror_mod.validate_settings(request.form)
        if errors:
            for message in errors:
                flash(message)
            values = {**values, **new}
        else:
            changed = sorted(k for k in new if new[k] != values.get(k))
            try:
                mirror_mod.save_settings(new)
            except OSError as exc:
                flash(tr("Enregistrement impossible : {error}", error=exc))
                values = new
            else:
                audit("miroir : configuration modifiée", user=current_user.username, changed=",".join(changed) or "-")
                flash(tr("Configuration enregistrée. Elle s'applique à la prochaine synchronisation."))
                return redirect(url_for("mirror_config"))
    return render_template("mirror_config.html", values=values, definitions=mirror_mod.SETTINGS, groups=mirror_mod.SETTING_GROUPS,
                           breadcrumbs=[(tr("APT-Mirror"), url_for("mirror_dashboard")), (tr("Configuration"), None)])

@app.route("/apt-mirror/list", methods=["GET", "POST"])
@login_required
def mirror_list():
    can = current_user.has_right("mirror")
    try:
        mirror_mod.ensure_initialized()
    except OSError as exc:
        flash(tr("Dossier d'échange avec le miroir inaccessible : {error}", error=exc))
    settings = mirror_mod.load_settings()
    text, checked, source = mirror_mod.load_repos(), False, None
    if request.method == "POST":
        if not can:
            return _mirror_denied()
        text = (request.form.get("repos") or "").replace("\r\n", "\n").replace("\r", "\n")
        checked = True
        if len(text) > 100000:
            flash(tr("Texte trop long."))
            text = text[:100000]
        repos, errors, warnings = mirror_mod.parse_repos(text)
        if request.form.get("action") == "save" and not errors:
            try:
                mirror_mod.save_repos(text, current_user.username)
            except OSError as exc:
                flash(tr("Enregistrement impossible : {error}", error=exc))
            else:
                audit("miroir : mirror.list modifié", user=current_user.username, depots=len(repos))
                state = mirror_mod.read_state()
                if request.form.get("sync_after") and state.get("alive") and not state.get("running"):
                    mirror_mod.request_sync(current_user.username)
                    audit("miroir : synchronisation demandée", user=current_user.username)
                    flash(tr("mirror.list enregistré ; synchronisation demandée."))
                else:
                    flash(tr("mirror.list enregistré. Lancez une synchronisation pour télécharger les changements."))
                return redirect(url_for("mirror_list"))
    else:
        if request.args.get("default"):
            text, source = mirror_mod.DEFAULT_REPOS, tr("Valeurs par défaut (Debian Trixie, amd64) chargées : rien n'est enregistré tant que vous ne cliquez pas sur « Enregistrer ».")
        elif request.args.get("version"):
            old = mirror_mod.read_version(request.args.get("version"))
            if old is None:
                flash(tr("Version introuvable."))
            else:
                text, source = old, tr("Version précédente chargée : rien n'est enregistré tant que vous ne cliquez pas sur « Enregistrer ».")
        repos, errors, warnings = mirror_mod.parse_repos(text)
        checked = source is not None
    deb822, classic = mirror_mod.client_sources(settings["public_url"], repos) if repos else ("", "")
    return render_template("mirror_list.html", text=text, repos=repos, errors=errors, warnings=warnings, checked=checked, source=source,
                           can_manage=can, versions=mirror_mod.list_versions(), full=mirror_mod.render_main_list(settings, text),
                           deb822=deb822, classic=classic, settings=settings, alive=mirror_mod.read_state().get("alive", False),
                           breadcrumbs=[(tr("APT-Mirror"), url_for("mirror_dashboard")), (tr("mirror.list"), None)])

def init_db():
    with _init_lock():
        with app.app_context():
            db.create_all()
            ensure_schema()
            create_default_admin()
            flag_default_passwords()
            logsetup.apply(get_settings(force=True), LOG_ROLE, DB_PATH)
            logging.getLogger("dum").info("%s démarré", "Worker" if LOG_ROLE == "worker" else "Site")

init_db()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    host = os.environ.get("FLASK_HOST", "0.0.0.0")
    app.run(debug=debug, host=host, port=int(os.environ.get("PORT", 5000)))