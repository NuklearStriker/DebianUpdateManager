# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later
Durcissement : protection CSRF, blocage après échecs de connexion, en-têtes HTTP, règles de mot de passe.

Tout est branché par un seul appel, init(app, db, ...), depuis app.py.

CSRF      : un jeton par session. Il est ajouté AUTOMATIQUEMENT à chaque <form method="post"> des pages HTML
            et aux requêtes fetch() non-GET (en-tête X-CSRFToken) : aucun gabarit à modifier.
Blocage   : les échecs de connexion sont comptés en base (table login_attempt, partagée entre les workers gunicorn).
En-têtes  : X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, CSP (désactivable), HSTS (HTTPS), no-store.
"""
import hmac
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask import current_app, request, session, flash, redirect, url_for

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
DEFAULT_PASSWORD = "AdminSecure123!"          # mot de passe d'usine de l'administrateur (voir app.create_default_admin)

# Balise <form ...> entière : un « > » dans la valeur d'un attribut (onsubmit="…</span>…") ne la termine pas.
_FORM_TAG = re.compile(r'<form\b(?:[^>"\']|"[^"]*"|\'[^\']*\')*>', re.I)
_ATTR = re.compile(r'([^\s"\'<>/=]+)(?:\s*=\s*("[^"]*"|\'[^\']*\'|[^\s"\'>]+))?')
_HEAD_END = re.compile(r"</head>", re.I)

CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "form-action 'self'; base-uri 'self'; object-src 'none'")

_state = {}       # rempli par init()

# --------------------------------------------------------------------------- CSRF
def token():
    """Jeton CSRF de la session (créé au besoin). Utilisable dans un gabarit : {{ csrf_token() }}."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]

def rotate_token():
    session.pop("_csrf", None)

def _cookie_state():
    """État du cookie de session reçu : absent / expired / clock (daté du futur) / bad (illisible) / ok."""
    from itsdangerous import BadSignature, SignatureExpired
    app = current_app
    raw = request.cookies.get(app.config.get("SESSION_COOKIE_NAME", "session"))
    if not raw:
        return "absent"
    serializer = app.session_interface.get_signing_serializer(app)
    if serializer is None:
        return "bad"
    try:
        serializer.loads(raw, max_age=int(app.permanent_session_lifetime.total_seconds()))
    except SignatureExpired as exc:            # trop ancien... ou signé « dans le futur » (horloge qui a reculé)
        signed = getattr(exc, "date_signed", None)
        return "clock" if signed is not None and signed.timestamp() > time.time() + 5 else "expired"
    except BadSignature:                       # y compris BadTimeSignature : cookie mal formé ou signé avec une autre clé
        return "bad"
    return "ok"


def _csrf_failed():
    st = _state
    cookie = _cookie_state()
    st["audit"]("CSRF refusé", endpoint=request.endpoint, method=request.method, ip=st["client_ip"](),
                user=st["username"](), referer=(request.referrer or "-")[:120], cookie=cookie,
                token="présent" if request.form.get("csrf_token") or request.headers.get("X-CSRFToken") else "absent")
    if request.endpoint in st["background"]:
        return ("", 400)
    if not st["authenticated"]() and request.endpoint != "login":
        return st["unauthorized"]()                 # session expirée : même parcours que d'habitude
    tr = st["tr"]
    minutes = max(1, int(current_app.permanent_session_lifetime.total_seconds() // 60))
    if cookie == "absent":
        # Le navigateur n'a pas renvoyé le cookie : HTTP + cookie « Secure », proxy qui le retire, autre application du même hôte…
        flash(tr("Le cookie de session n'est pas parvenu à DUM. Causes fréquentes : site en HTTP alors que SESSION_COOKIE_SECURE=1, reverse proxy qui retire ou met en cache les cookies, cookies bloqués par le navigateur."))
    elif cookie == "expired":
        flash(tr("La session a expiré (page ouverte depuis plus de {n} minutes). Rechargez la page, puis recommencez.", n=minutes))
    elif cookie == "clock":
        flash(tr("Le cookie de session est daté du futur : l'horloge du serveur a probablement reculé. Vérifiez l'heure de la machine (timedatectl), puis rechargez la page."))
    elif cookie == "bad":
        # Cookie reçu mais illisible : signé avec une autre clé (autre application sur le même nom d'hôte, clés régénérées)
        flash(tr("Le cookie de session reçu est illisible. Une autre application du même nom d'hôte utilise peut-être aussi un cookie « session » (réglez SESSION_COOKIE_NAME), ou les clés de DUM ont changé : videz les cookies du site."))
    else:
        flash(tr("Formulaire expiré ou invalide : recommencez l'action."))
    ref = request.referrer
    if ref and urlparse(ref).netloc == request.host:
        return redirect(ref)
    return redirect(url_for("login" if not st["authenticated"]() else "index"))


def _check_csrf():
    if request.method in SAFE_METHODS or request.endpoint in (None, "static"):
        return None
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRFToken") or ""
    expected = session.get("_csrf") or ""
    if expected and sent and hmac.compare_digest(sent, expected):
        return None
    return _csrf_failed()


def _is_post_form(tag):
    """La balise <form> a-t-elle method=post ? Les attributs sont lus un à un : un « method=post » dans la valeur d'un autre attribut ne compte pas."""
    for name, value in _ATTR.findall(tag[5:-1]):
        if name.lower() == "method":
            return value.strip("\"'").strip().lower() == "post"
    return False


def _inject_csrf(resp):
    """Ajoute le jeton aux formulaires POST et un petit script qui complète les fetch() non-GET."""
    if resp.direct_passthrough or resp.mimetype != "text/html":
        return
    body = resp.get_data(as_text=True)
    tok = token()
    hidden = '<input type="hidden" name="csrf_token" value="%s">' % tok
    new = _FORM_TAG.sub(lambda m: m.group(0) + hidden if _is_post_form(m.group(0)) else m.group(0), body)
    script = ('<meta name="csrf-token" content="%s"><script>(function(){var t=%r,f=window.fetch;if(!f){return;}'
              'window.fetch=function(u,o){o=o||{};var m=String(o.method||(u&&u.method)||"GET").toUpperCase();'
              'if(m!=="GET"&&m!=="HEAD"){var h=new Headers(o.headers||(u&&u.headers)||{});h.set("X-CSRFToken",t);o.headers=h;}'
              'return f.call(this,u,o);};})();</script>') % (tok, tok)
    new = _HEAD_END.sub(lambda m: script + m.group(0), new, count=1)
    if new != body:
        resp.set_data(new)


# --------------------------------------------------------------------------- en-têtes
def _headers(resp):
    if request.endpoint == "static":
        return
    h = resp.headers
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Cache-Control", "no-store")
    if _state["get_setting"]("security_csp"):
        h.setdefault("Content-Security-Policy", CSP)
    if request.is_secure:
        h.setdefault("Strict-Transport-Security", "max-age=31536000")


# --------------------------------------------------------------------------- blocage des connexions
def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _norm(username):
    return (username or "").strip().lower()[:64]


def login_blocked(ip, username):
    """Minutes d'attente restantes (0 = pas bloqué). Bloqué si N échecs pour ce couple IP + identifiant,
    ou 3 x N échecs depuis cette IP (tous identifiants confondus) dans la fenêtre."""
    st = _state
    limit = st["get_setting"]("login_max_attempts")
    if not limit:
        return 0
    window = timedelta(minutes=st["get_setting"]("login_lockout_minutes"))
    now = _now()
    LA = st["model"]
    rows = LA.query.filter(LA.ip == ip, LA.ts > now - window).order_by(LA.ts).all()
    wait = timedelta(0)
    for subset, n_max in ((rows, limit * 3), ([r for r in rows if r.username == _norm(username)], limit)):
        if len(subset) >= n_max:
            wait = max(wait, subset[len(subset) - n_max].ts + window - now)
    if wait <= timedelta(0):
        return 0
    return max(1, int(wait.total_seconds() // 60) + 1)


def login_failed(ip, username):
    st = _state
    if not st["get_setting"]("login_max_attempts"):
        return
    db, LA = st["db"], st["model"]
    now = _now()
    LA.query.filter(LA.ts < now - max(timedelta(minutes=st["get_setting"]("login_lockout_minutes")), timedelta(hours=1))).delete()
    db.session.add(LA(ip=ip, username=_norm(username), ts=now))
    db.session.commit()


def login_ok(ip, username):
    st = _state
    st["model"].query.filter_by(ip=ip, username=_norm(username)).delete()
    st["db"].session.commit()


# --------------------------------------------------------------------------- mots de passe
def password_problem(new, username, current=None):
    """Message d'erreur (traduit) si le mot de passe est refusé, sinon None."""
    tr = _state["tr"]
    minimum = _state["get_setting"]("password_min_length")
    if len(new) < minimum:
        return tr("Le mot de passe doit contenir au moins {n} caractères.", n=minimum)
    if new.strip().lower() == (username or "").strip().lower():
        return tr("Le mot de passe ne doit pas être identique au nom d'utilisateur.")
    if new == DEFAULT_PASSWORD:
        return tr("Ce mot de passe est le mot de passe par défaut : choisissez-en un autre.")
    if current is not None and new == current:
        return tr("Le nouveau mot de passe doit être différent de l'ancien.")
    return None


# --------------------------------------------------------------------------- branchement
def init(app, db, *, get_setting, tr, audit, client_ip, username, authenticated, unauthorized, background):
    """À appeler dans app.py après la création de db, avant init_db(). Retourne la classe LoginAttempt."""
    import os
    hops = int(os.environ.get("DUM_PROXY_HOPS", "0") or 0)
    if hops:                                        # derrière un reverse proxy : IP, schéma et hôte réels du client
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)

    class LoginAttempt(db.Model):
        __tablename__ = "login_attempt"
        id = db.Column(db.Integer, primary_key=True)
        ip = db.Column(db.String(64), index=True, nullable=False)
        username = db.Column(db.String(64), nullable=False, default="")
        ts = db.Column(db.DateTime, index=True, nullable=False)

    _state.update(db=db, model=LoginAttempt, get_setting=get_setting, tr=tr, audit=audit, client_ip=client_ip,
                  username=username, authenticated=authenticated, unauthorized=unauthorized, background=background)

    app.before_request(_check_csrf)

    @app.after_request
    def _after(resp):
        try:
            _inject_csrf(resp)
        except Exception:                           # ne jamais casser une page pour un jeton
            app.logger.exception("injection du jeton CSRF impossible")
        _headers(resp)
        return resp

    app.jinja_env.globals["csrf_token"] = token
    return LoginAttempt
