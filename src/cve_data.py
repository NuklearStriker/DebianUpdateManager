# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later
Vulnérabilités (CVE) des paquets installés.

Sources
  * Debian Security Tracker (JSON) : DIT QUELLES CVE touchent quel paquet SOURCE, pour quelle release, et à partir de
    quelle version elles sont corrigées. C'est la seule source qui tient compte des correctifs rétroportés par Debian.
  * API NVD (clé facultative mais conseillée) : ENRICHIT chaque CVE trouvée (score CVSS, gravité, description, date).

Tables : deb_advisory (copie filtrée du tracker), cve_info (cache NVD), cve_finding (résultat par système), cve_meta (état).
Le site ne fait que lire ; tout le travail réseau est fait par le worker (worker.py appelle cve_cycle()).
"""
import gzip
import json
import logging
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

log = logging.getLogger("dum.cve")

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "DUM-DebianUpdateManager/1.0"

# États d'un résultat : fix_available (apt upgrade suffit), fix_pending (corrigée par Debian, pas encore dans vos dépôts),
# unfixed (pas de correctif Debian), undetermined (Debian n'a pas tranché)
STATES = ("fix_available", "fix_pending", "unfixed", "undetermined")
LOW_URGENCIES = ("unimportant", "end-of-life")        # masquées par défaut dans l'interface
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

M = {}       # modèles + dépendances, remplis par init()


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --------------------------------------------------------------------------- comparaison de versions Debian
def _order(ch):
    if ch == "~":
        return -1
    if ch == "":
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _cmp_fragment(a, b):
    """Compare deux fragments (amont ou révision) selon l'algorithme de dpkg (deb-version(7))."""
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1 if i < len(a) and not a[i].isdigit() else 0
            j += 1 if j < len(b) and not b[j].isdigit() else 0
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[si:i] or 0), int(b[sj:j] or 0)
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _split(version):
    version = version.strip()
    epoch = 0
    m = re.match(r"^(\d+):(.*)$", version)
    if m:
        epoch, version = int(m.group(1)), m.group(2)
    if "-" in version:
        upstream, _sep, revision = version.rpartition("-")
    else:
        upstream, revision = version, ""
    return epoch, upstream, revision


def compare_versions(a, b):
    """-1, 0 ou 1 : a < b, a == b, a > b (ordre des versions de paquets Debian)."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_fragment(ua, ub) or _cmp_fragment(ra, rb)


def _strip_binnmu(version):
    return re.sub(r"\+b\d+$", "", version or "")


def release_of(system):
    """Nom de code Debian d'un système (« 12 (bookworm) » -> « bookworm »), None si inconnu."""
    m = re.search(r"\(([a-z][a-z0-9-]*)\)", system.os_version or "")
    return m.group(1) if m else None


# --------------------------------------------------------------------------- méta (clé/valeur)
def meta_get(key, default=None):
    row = M["db"].session.get(M["Meta"], key)
    return row.value if row is not None else default


def meta_set(key, value):
    db = M["db"]
    row = db.session.get(M["Meta"], key)
    if value is None:
        if row is not None:
            db.session.delete(row)
    elif row is None:
        db.session.add(M["Meta"](key=key, value=str(value)))
    else:
        row.value = str(value)
    db.session.commit()


def get_nvd_key():
    """Clé API NVD : saisie dans la Configuration (chiffrée en base), sinon variable NVD_API_KEY."""
    token = meta_get("nvd_key")
    if token:
        try:
            return M["fernet"].decrypt(token.encode()).decode()
        except Exception:
            log.error("clé NVD illisible (clé Fernet changée ?) : saisissez-la à nouveau")
            return ""
    return (os.environ.get("NVD_API_KEY") or "").strip()


def set_nvd_key(key):
    key = (key or "").strip()
    meta_set("nvd_key", M["fernet"].encrypt(key.encode()).decode() if key else None)


# --------------------------------------------------------------------------- Debian Security Tracker
def _http_get(url, headers, timeout=60):
    req = urllib.request.Request(url, headers=dict(headers, **{"User-Agent": USER_AGENT}))
    return urllib.request.urlopen(req, timeout=timeout)


def wanted_releases():
    return sorted({r for r in (release_of(s) for s in M["System"].query.all()) if r})


def advisories_stale(hours):
    """Faut-il retélécharger la base Debian ? (échéance, demande manuelle, ou release non couverte)"""
    if meta_get("refresh_requested"):
        return True
    done = meta_get("debian_refreshed_at")
    have = set(filter(None, (meta_get("debian_releases") or "").split(",")))
    if not done or not set(wanted_releases()) <= have:
        return True
    return _now() - datetime.fromisoformat(done) > timedelta(hours=hours)


def refresh_debian(url=DEBIAN_URL, force=False):
    """Télécharge le JSON du tracker (téléchargement conditionnel ETag/Last-Modified), le lit en flux et remplace
    la table deb_advisory (releases utilisées par vos systèmes seulement). Retourne le nombre de lignes, None si inchangé."""
    db = M["db"]
    releases = wanted_releases()
    if not releases:
        log.info("aucun système avec une release Debian connue : base CVE non téléchargée")
        return None
    headers = {"Accept-Encoding": "gzip"}
    covered = set(filter(None, (meta_get("debian_releases") or "").split(",")))
    if not force and not meta_get("refresh_requested") and set(releases) <= covered:
        if meta_get("debian_etag"):
            headers["If-None-Match"] = meta_get("debian_etag")
        elif meta_get("debian_last_modified"):
            headers["If-Modified-Since"] = meta_get("debian_last_modified")
    started = time.time()
    try:
        resp = _http_get(url, headers, timeout=120)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            meta_set("debian_refreshed_at", _now().isoformat())
            meta_set("refresh_requested", None)
            log.info("base Debian Security Tracker inchangée (304)")
            return None
        raise
    tmp = tempfile.NamedTemporaryFile(prefix="debian-tracker-", suffix=".json", delete=False,
                                      dir=os.path.dirname(os.path.abspath(os.environ.get("DATABASE_PATH", "/app/data/app.db"))))
    try:
        with resp, tmp:
            raw = gzip.GzipFile(fileobj=resp) if resp.headers.get("Content-Encoding") == "gzip" else resp
            while True:
                chunk = raw.read(1 << 20)
                if not chunk:
                    break
                tmp.write(chunk)
        size = os.path.getsize(tmp.name)
        total = _load_advisories(tmp.name, set(releases))
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    meta_set("debian_etag", resp.headers.get("ETag"))
    meta_set("debian_last_modified", resp.headers.get("Last-Modified"))
    meta_set("debian_releases", ",".join(releases))
    meta_set("debian_rows", total)
    meta_set("debian_refreshed_at", _now().isoformat())
    meta_set("debian_version", str(int(time.time())))           # invalide les évaluations par système
    meta_set("refresh_requested", None)
    log.info("base Debian Security Tracker chargée : %d lignes (%s), %.0f Mo en %.0f s", total, ", ".join(releases), size / 1048576, time.time() - started)
    return total


def _iter_tracker(path):
    try:
        import ijson
    except ImportError:                                     # sans ijson : lecture complète (≈ 1 Go de RAM)
        with open(path, "rb") as fh:
            yield from json.load(fh).items()
        return
    with open(path, "rb") as fh:
        yield from ijson.kvitems(fh, "")


def _load_advisories(path, releases):
    """Charge dans une table de transit puis l'échange en une transaction courte (le site n'est jamais bloqué longtemps)."""
    db = M["db"]
    with db.engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS deb_advisory_stage"))
        conn.execute(text("CREATE TABLE deb_advisory_stage (id INTEGER PRIMARY KEY, source VARCHAR(128) NOT NULL, cve VARCHAR(32) NOT NULL, "
                          "release VARCHAR(32) NOT NULL, status VARCHAR(16) NOT NULL, fixed_version VARCHAR(128), urgency VARCHAR(32))"))
    ins = text("INSERT INTO deb_advisory_stage (source, cve, release, status, fixed_version, urgency) "
               "VALUES (:source, :cve, :release, :status, :fixed_version, :urgency)")
    batch, total = [], 0
    for source, cves in _iter_tracker(path):
        if not isinstance(cves, dict):
            continue
        for cve, info in cves.items():
            if not cve.startswith("CVE-") or not isinstance(info, dict):
                continue
            for release, data in (info.get("releases") or {}).items():
                if release not in releases or not isinstance(data, dict):
                    continue
                status = data.get("status") or "undetermined"
                fixed = data.get("fixed_version")
                if status == "resolved" and (not fixed or fixed == "0"):
                    continue                                # jamais touché dans cette release
                batch.append({"source": source, "cve": cve, "release": release, "status": status,
                              "fixed_version": fixed if fixed not in ("", "0") else None,
                              "urgency": (data.get("urgency") or "").rstrip("*") or None})
        if len(batch) >= 20000:
            with db.engine.begin() as conn:
                conn.execute(ins, batch)
            total += len(batch)
            batch = []
    if batch:
        with db.engine.begin() as conn:
            conn.execute(ins, batch)
        total += len(batch)
    with db.engine.begin() as conn:                         # échange rapide
        conn.execute(text("DROP TABLE IF EXISTS deb_advisory"))
        conn.execute(text("ALTER TABLE deb_advisory_stage RENAME TO deb_advisory"))
        conn.execute(text("CREATE INDEX ix_deb_advisory_lookup ON deb_advisory (release, source)"))
    return total


# --------------------------------------------------------------------------- évaluation d'un système
def evaluate_system(system):
    """Recalcule les CVE applicables aux paquets installés de ce système. Retourne le nombre de résultats."""
    db, Pkg, Finding = M["db"], M["Package"], M["Finding"]
    release = release_of(system)
    rows = []
    if release:
        wanted = {}                                         # (source, version source) -> [paquets binaires]
        for p in Pkg.query.filter_by(system_id=system.id):
            key = (p.source_name or p.name, p.source_version or p.version)
            wanted.setdefault(key, []).append(p)
        sources = sorted({k[0] for k in wanted})
        advisories = []
        with db.engine.connect() as conn:
            for i in range(0, len(sources), 400):
                part = sources[i:i + 400]
                marks = ",".join(":s%d" % n for n in range(len(part)))
                advisories += conn.execute(text("SELECT source, cve, status, fixed_version, urgency FROM deb_advisory "
                                                "WHERE release = :r AND source IN (%s)" % marks),
                                           dict({"r": release}, **{"s%d" % n: s for n, s in enumerate(part)})).fetchall()
        by_source = {}
        for (source, version), pkgs in wanted.items():
            by_source.setdefault(source, []).append((version, pkgs))
        seen = set()
        for source, cve, status, fixed, urgency in advisories:
            for version, pkgs in by_source.get(source, ()):
                if (source, cve, version) in seen:
                    continue
                if status == "resolved":
                    if not fixed or compare_versions(version, fixed) >= 0:
                        continue
                    candidates = [_strip_binnmu(p.candidate_version) for p in pkgs if p.candidate_version]
                    state = "fix_available" if any(compare_versions(c, fixed) >= 0 for c in candidates) else "fix_pending"
                elif status == "open":
                    state = "unfixed"
                else:
                    state = "undetermined"
                seen.add((source, cve, version))
                rows.append(Finding(system_id=system.id, cve=cve, source=source, packages=", ".join(sorted(p.name for p in pkgs))[:500],
                                    installed=version, fixed=fixed, state=state, urgency=urgency))
    Finding.query.filter_by(system_id=system.id).delete()
    db.session.add_all(rows)
    db.session.commit()
    meta_set("eval:%d" % system.id, "%s|%s" % (system.last_check.isoformat() if system.last_check else "", meta_get("debian_version", "")))
    return len(rows)


def evaluate_pending():
    """Réévalue les systèmes dont l'inventaire ou la base Debian ont changé depuis la dernière évaluation."""
    if not meta_get("debian_refreshed_at"):
        return 0
    done = 0
    systems = M["System"].query.all()
    M["Finding"].query.filter(~M["Finding"].system_id.in_([x.id for x in systems] or [0])).delete(synchronize_session=False)   # systèmes supprimés
    M["db"].session.commit()
    for system in systems:
        stamp = "%s|%s" % (system.last_check.isoformat() if system.last_check else "", meta_get("debian_version", ""))
        if meta_get("eval:%d" % system.id) != stamp:
            n = evaluate_system(system)
            done += 1
            log.info("CVE de %s : %d résultat(s)", system.name, n, extra={"fields": {"system": system.name, "cves": n}})
    return done


# --------------------------------------------------------------------------- NVD
def nvd_parse(payload):
    """Extrait d'une réponse NVD 2.0 : dict(state, cvss, severity, description, published)."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return {"state": "missing"}
    cve = vulns[0].get("cve") or {}
    out = {"state": "ok", "cvss": None, "severity": None, "published": (cve.get("published") or "")[:10] or None}
    if (cve.get("vulnStatus") or "").lower() == "rejected":
        out["state"] = "rejected"
    for lang in ("en", "fr"):
        desc = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == lang), None)
        if desc:
            out["description"] = desc
            break
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key) or []:
            data = metric.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            out["cvss"] = float(score)
            out["severity"] = (data.get("baseSeverity") or metric.get("baseSeverity") or severity_of(score)).upper()
            return out
    return out


def severity_of(score):
    if score is None:
        return None
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"


def nvd_fetch(cve, key="", url=NVD_URL, timeout=30):
    """Interroge l'API NVD 2.0 pour une CVE. Lève RateLimited / urllib.error.URLError."""
    headers = {"User-Agent": USER_AGENT}
    if key:
        headers["apiKey"] = key
    req = urllib.request.Request(url + "?" + urllib.parse.urlencode({"cveId": cve}), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return nvd_parse(json.load(resp))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404, 429, 503):             # limite de débit, ou clé refusée (NVD répond 404 / 403)
            raise RateLimited(exc.code)
        raise


class RateLimited(Exception):
    pass


def nvd_due():
    """CVE des résultats à (re)interroger, les plus utiles d'abord. Liste d'identifiants."""
    db, Info, Finding = M["db"], M["Info"], M["Finding"]
    now = _now()
    known = {i.cve: i for i in Info.query.all()}
    counts = dict(db.session.query(Finding.cve, db.func.count(Finding.id)).group_by(Finding.cve).all())
    due = []
    for cve, n in counts.items():
        info = known.get(cve)
        if info is None:
            due.append((0, -n, cve))
            continue
        age = now - (info.fetched_at or datetime(1970, 1, 1))
        if info.state == "error" and age > timedelta(hours=1):
            due.append((1, -n, cve))
        elif info.state in ("missing",) and age > timedelta(days=3):
            due.append((2, -n, cve))
        elif info.state == "ok" and info.cvss is None and age > timedelta(days=3):
            due.append((2, -n, cve))                        # en attente d'analyse NVD
        elif info.state == "ok" and age > timedelta(days=30):
            due.append((3, -n, cve))
    return [c for _p, _n, c in sorted(due)]


def enrich_batch(budget_seconds=50, url=NVD_URL):
    """Interroge NVD pour un lot de CVE dans le temps imparti. Retourne le nombre de CVE traitées."""
    db, Info = M["db"], M["Info"]
    key = get_nvd_key()
    interval = 0.7 if key else 6.5                           # 50 requêtes / 30 s avec clé, 5 / 30 s sans
    deadline = time.time() + budget_seconds
    done = 0
    for cve in nvd_due():
        if time.time() + interval > deadline:
            break
        info = db.session.get(Info, cve) or Info(cve=cve)
        try:
            data = nvd_fetch(cve, key, url)
            info.state = data["state"]
            if data["state"] in ("ok", "rejected"):
                info.cvss, info.severity = data.get("cvss"), data.get("severity")
                info.description, info.published = data.get("description"), data.get("published")
        except RateLimited as exc:
            log.warning("NVD : requête refusée (HTTP %s : limite de débit ou clé invalide), reprise au prochain cycle", exc)
            break
        except Exception as exc:
            info.state = "error"
            log.warning("NVD : %s : %s", cve, exc)
        info.fetched_at = _now()
        db.session.add(info)
        db.session.commit()
        done += 1
        time.sleep(interval)
    return done


# --------------------------------------------------------------------------- cycle du worker
def cve_cycle(settings):
    """Appelé périodiquement par le worker : base Debian, évaluation des systèmes, enrichissement NVD.
    Retourne True s'il reste probablement du travail NVD (le worker enchaîne alors sans attendre)."""
    busy = False
    if not settings.get("cve_enabled"):
        return busy
    try:
        if advisories_stale(settings["cve_refresh_hours"]):
            if meta_get("last_attempt") and _now() - datetime.fromisoformat(meta_get("last_attempt")) < timedelta(minutes=30) \
                    and not meta_get("refresh_requested"):
                pass                                        # on ne martèle pas le tracker après un échec
            else:
                meta_set("last_attempt", _now().isoformat())
                refresh_debian(settings["cve_debian_url"] or DEBIAN_URL)
                meta_set("last_error", None)
    except Exception as exc:
        log.error("téléchargement de la base Debian Security Tracker impossible : %s", exc)
        meta_set("last_error", "%s: %s" % (type(exc).__name__, exc))
        M["db"].session.rollback()
    try:
        evaluate_pending()
    except Exception:
        M["db"].session.rollback()
        log.exception("évaluation des CVE impossible")
    if settings.get("cve_nvd_enabled"):
        try:
            busy = enrich_batch() > 0
        except Exception:
            M["db"].session.rollback()
            log.exception("enrichissement NVD impossible")
    return busy


# --------------------------------------------------------------------------- requêtes pour les pages
def status_summary():
    db, Info, Finding = M["db"], M["Info"], M["Finding"]
    cves = db.session.query(Finding.cve).distinct().count()
    pending = len(nvd_due()) if cves else 0
    return {"refreshed_at": meta_get("debian_refreshed_at"), "rows": meta_get("debian_rows"), "releases": meta_get("debian_releases"),
            "error": meta_get("last_error"), "cves": cves, "nvd_pending": pending, "has_key": bool(get_nvd_key()),
            "requested": bool(meta_get("refresh_requested"))}


def severity_rank(info, urgency):
    """Rang de tri (0 = le plus grave) : NVD si connu, sinon urgence Debian."""
    if info is not None and info.severity in SEVERITIES:
        return SEVERITIES.index(info.severity)
    return {"high": 1, "medium": 2, "low": 3}.get((urgency or "").lower(), 4)


# --------------------------------------------------------------------------- branchement
def init(db, *, System, Package, fernet):
    """À appeler dans app.py après la définition des modèles System et Package, avant init_db()."""

    class Finding(db.Model):
        __tablename__ = "cve_finding"
        id = db.Column(db.Integer, primary_key=True)
        system_id = db.Column(db.Integer, db.ForeignKey("system.id", ondelete="CASCADE"), index=True, nullable=False)
        cve = db.Column(db.String(32), index=True, nullable=False)
        source = db.Column(db.String(128), nullable=False)
        packages = db.Column(db.String(500))
        installed = db.Column(db.String(128))
        fixed = db.Column(db.String(128))
        state = db.Column(db.String(16), nullable=False)
        urgency = db.Column(db.String(32))

    class Info(db.Model):
        __tablename__ = "cve_info"
        cve = db.Column(db.String(32), primary_key=True)
        state = db.Column(db.String(16), default="ok")          # ok | missing | rejected | error
        cvss = db.Column(db.Float)
        severity = db.Column(db.String(10))
        description = db.Column(db.Text)
        published = db.Column(db.String(10))
        fetched_at = db.Column(db.DateTime)

    class Meta(db.Model):
        __tablename__ = "cve_meta"
        key = db.Column(db.String(64), primary_key=True)
        value = db.Column(db.Text)

    class Advisory(db.Model):                                   # remplacée par échange de table : voir _load_advisories
        __tablename__ = "deb_advisory"
        id = db.Column(db.Integer, primary_key=True)
        source = db.Column(db.String(128), nullable=False)
        cve = db.Column(db.String(32), nullable=False)
        release = db.Column(db.String(32), nullable=False)
        status = db.Column(db.String(16), nullable=False)
        fixed_version = db.Column(db.String(128))
        urgency = db.Column(db.String(32))
        __table_args__ = (db.Index("ix_deb_advisory_lookup", "release", "source"),)

    M.update(db=db, System=System, Package=Package, fernet=fernet, Finding=Finding, Info=Info, Meta=Meta, Advisory=Advisory)
    return M
