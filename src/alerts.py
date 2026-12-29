# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later
Alertes par e-mail.

Le worker (thread « alerts », voir worker.py) appelle cycle() chaque minute :
  1. il relève ce qui est « nouveau » depuis la dernière alerte : mise à jour de paquet, mise à jour de sécurité, CVE ;
  2. il envoie UN SEUL e-mail récapitulatif (regroupé par système) aux destinataires ;
  3. il mémorise ce qui a été notifié (table alert_seen) pour ne jamais le renvoyer.

Première activation d'un type d'alerte : l'état actuel est mémorisé SANS envoi (sinon tout l'existant serait notifié d'un coup).
Si l'envoi échoue, rien n'est mémorisé : nouvel essai 10 minutes plus tard.
Réglages : table alert_config (clé/valeur). Le mot de passe SMTP y est chiffré (Fernet) et n'est jamais réaffiché.
Le site (app.py) ne fait que lire/écrire les réglages et envoyer le message de test.
"""
import logging
import re
import smtplib
import ssl
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from html import escape

import i18n

log = logging.getLogger("dum.alerts")

M = {}
RETRY_MINUTES = 10
MAX_LINES = 60                      # lignes détaillées par rubrique et par système ; le reste est résumé par un compteur
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+$")

# Types d'alertes : clé de réglage -> (nature mémorisée, libellé, aide)
EVENTS = (
    ("ev_updates", "update", i18n.N_("Nouvelle mise à jour de paquet"),
     i18n.N_("Un paquet (hors sécurité) a une nouvelle version disponible sur un système.")),
    ("ev_security", "security", i18n.N_("Nouvelle mise à jour de sécurité"),
     i18n.N_("Un paquet a une nouvelle version corrigeant une faille (dépôt de sécurité).")),
    ("ev_cve", "cve", i18n.N_("Nouvelle CVE"),
     i18n.N_("Une vulnérabilité (CVE) touche un système (voir la page Vulnérabilités). Les CVE « unimportant » sont ignorées.")),
)
CVE_MIN = (("all", i18n.N_("Toutes")), ("high", i18n.N_("Élevée ou critique (HIGH, CRITICAL)")), ("critical", i18n.N_("Critique seulement (CRITICAL)")))
SECURITY = (("none", i18n.N_("Aucun (port 25, déconseillé)")), ("starttls", i18n.N_("STARTTLS (port 587)")), ("ssl", i18n.N_("SSL/TLS (port 465)")))
DEFAULTS = {"enabled": "0", "smtp_host": "", "smtp_port": "587", "smtp_security": "starttls", "smtp_verify": "1", "smtp_user": "",
            "mail_from": "", "global_to": "", "site_url": "", "lang": "fr", "ev_updates": "0", "ev_security": "1", "ev_cve": "1",
            "cve_min": "all"}
FLAGS = ("enabled", "smtp_verify", "ev_updates", "ev_security", "ev_cve")


# --------------------------------------------------------------------------- réglages
def cget(key, default=None):
    row = M["db"].session.get(M["Config"], key)
    if row is None or row.value is None:
        return DEFAULTS.get(key, default) if default is None else default
    return row.value


def cset(key, value):
    db, Config = M["db"], M["Config"]
    row = db.session.get(Config, key)
    if value is None:
        if row is not None:
            db.session.delete(row)
    elif row is None:
        db.session.add(Config(key=key, value=str(value)))
    else:
        row.value = str(value)


def load():
    """Tous les réglages (str), sans le mot de passe. Les cases à cocher valent True/False."""
    conf = {k: cget(k) for k in DEFAULTS}
    for k in FLAGS:
        conf[k] = conf[k] == "1"
    return conf


def get_password():
    token = cget("smtp_password", "")
    if not token:
        return ""
    try:
        return M["fernet"].decrypt(token.encode()).decode()
    except Exception:
        log.error("mot de passe SMTP illisible (clé Fernet changée ?) : saisissez-le à nouveau")
        return ""


def set_password(password):
    cset("smtp_password", M["fernet"].encrypt(password.encode()).decode() if password else None)


def has_password():
    return bool(cget("smtp_password", ""))


def split_addresses(raw):
    """« a@x.fr, b@y.fr ; c@z.fr » -> (adresses valides, adresses invalides)"""
    good, bad = [], []
    for part in re.split(r"[,;\s]+", raw or ""):
        part = part.strip()
        if not part:
            continue
        (good if EMAIL_RE.match(part) and len(part) <= 254 else bad).append(part)
    seen, unique = set(), []
    for a in good:
        if a.lower() not in seen:
            seen.add(a.lower())
            unique.append(a)
    return unique, bad


def recipients(conf=None):
    """Adresse(s) globale(s) + adresses des utilisateurs cochés, sans doublon."""
    conf = conf or load()
    out, _bad = split_addresses(conf["global_to"])
    for user in M["User"].query.filter_by(alert_optin=True).order_by(M["User"].id):
        for a in split_addresses(user.email)[0]:
            if a.lower() not in {x.lower() for x in out}:
                out.append(a)
    return out


def sender(conf):
    addr = (conf["mail_from"] or "").strip()
    if addr:
        return addr
    return conf["smtp_user"] if EMAIL_RE.match(conf["smtp_user"] or "") else ""


def ready(conf):
    """None si l'envoi est possible, sinon la raison (texte français, traduit à l'affichage)."""
    if not conf["smtp_host"]:
        return i18n.N_("Serveur SMTP non renseigné.")
    if not sender(conf):
        return i18n.N_("Adresse d'expéditeur non renseignée.")
    return None


# --------------------------------------------------------------------------- envoi
def send(conf, msg, to_addrs, timeout=20):
    """Envoie msg à to_addrs (en copie cachée : seul l'enveloppe les porte). Lève une exception en cas d'échec."""
    host, port = conf["smtp_host"], int(conf["smtp_port"] or 0) or {"ssl": 465, "starttls": 587}.get(conf["smtp_security"], 25)
    ctx = ssl.create_default_context()
    if not conf["smtp_verify"]:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if conf["smtp_security"] == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    try:
        server.ehlo()
        if conf["smtp_security"] == "starttls":
            server.starttls(context=ctx)
            server.ehlo()
        if conf["smtp_user"]:
            server.login(conf["smtp_user"], get_password())
        server.send_message(msg, from_addr=parseaddr(msg["From"])[1], to_addrs=list(to_addrs))
    finally:
        try:
            server.quit()
        except Exception:
            server.close()


def _message(conf, subject, text, html, to_header):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender(conf)
    msg["To"] = to_header
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(sender(conf).rsplit("@", 1)[-1] or "dum.local"))
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def _t(lang):
    """Fonction de traduction vers une langue donnée (indépendante de la requête en cours)."""
    i18n._scan()
    cat = i18n._state["catalogs"].get(lang, {})

    def tr(text, **kw):
        msg = cat.get(text) or text
        try:
            return msg.format(**kw) if kw else msg
        except (KeyError, IndexError, ValueError):
            return text.format(**kw) if kw else text
    return tr


def send_test(to):
    """Message de test (appelé par le site). Retourne None si envoyé, sinon le texte de l'erreur."""
    conf = load()
    why = ready(conf)
    if why:
        return i18n.tr(why)
    tr = _t(conf["lang"])
    text = tr("Ceci est un message de test envoyé par DUM – Debian Update Manager.\nSi vous le lisez, la configuration du courrier sortant fonctionne.")
    try:
        send(conf, _message(conf, tr("[DUM] Message de test"), text, None, sender(conf)), [to])
    except Exception as exc:
        log.warning("message de test non envoyé : %s", exc)
        return "%s: %s" % (type(exc).__name__, str(exc)[:300])
    return None


# --------------------------------------------------------------------------- détection
def _current(kind, conf):
    """{clé: (nom du système, texte)} de tout ce qui est actuellement signalable pour ce type d'alerte."""
    db, System, Package = M["db"], M["System"], M["Package"]
    names = dict(db.session.query(System.id, System.name).all())
    out = {}
    if kind in ("update", "security"):
        want_sec = kind == "security"
        for p in Package.query.filter(Package.candidate_version.isnot(None)):
            if bool(p.is_security) != want_sec or p.system_id not in names:
                continue
            out["%d:%s:%s" % (p.system_id, p.name, p.candidate_version)] = (names[p.system_id], "%s  %s -> %s" % (p.name, p.version, p.candidate_version))
    elif kind == "cve":
        import cve_data
        info = {r.cve: r for r in M["Info"].query.all()}
        allowed = {"all": None, "high": ("HIGH", "CRITICAL"), "critical": ("CRITICAL",)}.get(conf["cve_min"])
        for f in M["Finding"].query.filter(M["Finding"].state.in_(("fix_available", "fix_pending", "unfixed"))):
            if f.system_id not in names or f.urgency in cve_data.LOW_URGENCIES:
                continue
            i = info.get(f.cve)
            sev = (i.severity if i is not None and i.severity else "")
            if allowed is not None and sev not in allowed:
                continue                                   # gravité inconnue ou insuffisante : retenue jusqu'à l'enrichissement NVD
            score = " CVSS %.1f" % i.cvss if i is not None and i.cvss is not None else ""
            out["%d:%s" % (f.system_id, f.cve)] = (names[f.system_id], "%s  [%s%s]  %s" % (f.cve, sev or "?", score, f.packages or f.source))
    return out


def _kind_label(kind, tr):
    return {"update": tr("Mises à jour disponibles"), "security": tr("Mises à jour de sécurité"), "cve": tr("Nouvelles CVE")}[kind]


def _build(conf, news, to_header):
    tr = _t(conf["lang"])
    total = sum(len(v) for v in news.values())
    systems = sorted({s for items in news.values() for s, _ in items.values()})
    subject = tr("[DUM] {n} nouvelle(s) alerte(s) : {systems}", n=total, systems=", ".join(systems[:3]) + ("…" if len(systems) > 3 else ""))
    intro = tr("DUM – Debian Update Manager : {n} nouvelle(s) alerte(s).", n=total)
    text, html = [intro, ""], ["<p>%s</p>" % escape(intro)]
    for kind in ("security", "cve", "update"):
        items = news.get(kind)
        if not items:
            continue
        text += ["== %s (%d) ==" % (_kind_label(kind, tr), len(items))]
        html.append("<h3>%s (%d)</h3>" % (escape(_kind_label(kind, tr)), len(items)))
        by_sys = {}
        for s, line in items.values():
            by_sys.setdefault(s, []).append(line)
        for s in sorted(by_sys):
            lines = sorted(by_sys[s])
            shown = lines[:MAX_LINES]
            text.append("[%s]" % s)
            html.append("<p><b>%s</b></p><ul>" % escape(s))
            for line in shown:
                text.append("  " + line)
                html.append("<li><code>%s</code></li>" % escape(line))
            if len(lines) > len(shown):
                more = tr("… et {n} autre(s)", n=len(lines) - len(shown))
                text.append("  " + more)
                html.append("<li>%s</li>" % escape(more))
            html.append("</ul>")
        text.append("")
    if conf["site_url"]:
        text.append(conf["site_url"])
        html.append('<p><a href="%s">%s</a></p>' % (escape(conf["site_url"], quote=True), escape(conf["site_url"])))
    return _message(conf, subject, "\n".join(text), "<html><body>%s</body></html>" % "".join(html), to_header)


def cycle():
    """À appeler dans un contexte d'application. Retourne le nombre d'éléments notifiés."""
    db, Seen = M["db"], M["Seen"]
    conf = load()
    if not conf["enabled"] or ready(conf):
        return 0
    nxt = cget("next_try", "")
    if nxt and datetime.now(timezone.utc) < datetime.fromisoformat(nxt):
        return 0
    news, current_by_kind = {}, {}
    for flag, kind, _l, _h in EVENTS:
        if not conf[flag]:
            continue
        current = _current(kind, conf)
        current_by_kind[kind] = current
        seen = {r.key for r in Seen.query.filter_by(kind=kind)}
        if cget("baseline:" + kind, "") != "1":
            db.session.add_all(Seen(kind=kind, key=k) for k in current if k not in seen)      # état de départ : mémorisé, pas notifié
            cset("baseline:" + kind, "1")
            log.info("alertes « %s » : état de départ mémorisé (%d élément(s)), aucun envoi", kind, len(current))
            continue
        new = {k: v for k, v in current.items() if k not in seen}
        if new:
            news[kind] = new
        gone = seen - set(current)                           # plus d'actualité (mis à jour, corrigé) : on oublie
        if gone:
            Seen.query.filter(Seen.kind == kind, Seen.key.in_(gone)).delete(synchronize_session=False)
    db.session.commit()
    if not news:
        return 0
    to = recipients(conf)
    total = sum(len(v) for v in news.values())
    if not to:
        log.warning("%d nouvelle(s) alerte(s) mais aucun destinataire configuré", total)
        return 0
    try:
        send(conf, _build(conf, news, ", ".join(split_addresses(conf["global_to"])[0]) or sender(conf)), to)
    except Exception as exc:
        log.error("envoi de l'alerte impossible : %s", exc, extra={"fields": {"items": total}})
        cset("last_error", "%s %s: %s" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), type(exc).__name__, str(exc)[:300]))
        cset("next_try", (datetime.now(timezone.utc) + timedelta(minutes=RETRY_MINUTES)).isoformat())
        db.session.commit()
        return 0
    for kind, items in news.items():
        db.session.add_all(Seen(kind=kind, key=k) for k in items)
    cset("last_error", None)
    cset("next_try", None)
    cset("last_sent", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") + " — " + str(total))
    db.session.commit()
    log.info("alerte envoyée : %d élément(s) à %d destinataire(s)", total, len(to), extra={"fields": {"items": total, "recipients": len(to)}})
    return total


def reset_state(kinds=None):
    """Oublie l'état mémorisé (utilisé quand un type d'alerte est désactivé : à la réactivation on repart de l'état du moment)."""
    Seen = M["Seen"]
    for _f, kind, _l, _h in EVENTS:
        if kinds is None or kind in kinds:
            Seen.query.filter_by(kind=kind).delete()
            cset("baseline:" + kind, None)


# --------------------------------------------------------------------------- branchement
def init(db, *, User, System, Package, fernet):
    import cve_data

    class Config(db.Model):
        __tablename__ = "alert_config"
        key = db.Column(db.String(64), primary_key=True)
        value = db.Column(db.Text)

    class Seen(db.Model):
        __tablename__ = "alert_seen"
        id = db.Column(db.Integer, primary_key=True)
        kind = db.Column(db.String(16), nullable=False, index=True)
        key = db.Column(db.String(255), nullable=False)
        __table_args__ = (db.UniqueConstraint("kind", "key", name="uq_alert_seen"),)

    M.update(db=db, User=User, System=System, Package=Package, fernet=fernet, Config=Config, Seen=Seen,
             Finding=cve_data.M["Finding"], Info=cve_data.M["Info"])
