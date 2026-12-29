# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Worker DUM : vérifie périodiquement l'état des mises à jour de chaque système.

Lancé dans un conteneur à part (même image, même volume de données que le site) :
    command: python worker.py

Toutes les CHECK_TICK_SECONDS secondes, il cherche les systèmes « à vérifier » :
  - jamais vérifiés (système tout juste ajouté)                    -> tout de suite ;
  - en ligne, dernière vérification plus ancienne que l'intervalle -> CHECK_INTERVAL_MINUTES (360 = 6 h) ;
  - injoignables / en erreur                                       -> CHECK_RETRY_MINUTES (15 min).
Les mises à jour demandées depuis le site (table UpdateJob) sont exécutées par une 2e boucle, dans un fil à part,
pour qu'une vérification lente ne les retarde pas : un seul traitement à la fois par système, plusieurs systèmes en
parallèle. Pendant qu'un système est en cours de mise à jour, il est exclu des vérifications périodiques (verrou apt).
Les vérifications se font en parallèle (CHECK_PARALLEL), chacune avec ses propres délais : un serveur éteint
ne retarde pas les autres. Les écritures en base se font ici, dans le fil principal, au fur et à mesure.
"""
import logging
import os
import signal
import threading

os.environ["DUM_LOG_ROLE"] = "worker"      # avant d'importer app : journal worker.log

import ssh_onboard
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

from cryptography.fernet import InvalidToken

from app import app, db, System, UpdateJob, apply_check_result, utcnow, get_settings, DB_PATH
import logsetup
from ssh_check import run_check
from ssh_sources import apply_source_change
from ssh_update import run_update
from ssh_reboot import run_reboot, resume_reboot
from i18n import tr

# Intervalles, parallélisme, délais SSH, rétention : réglés depuis le site (Configuration), relus à chaque cycle.
# Les variables d'environnement CHECK_INTERVAL_MINUTES, CHECK_RETRY_MINUTES, CHECK_PARALLEL, JOB_PARALLEL… ne servent
# plus que de valeur de départ.
TICK_SECONDS = float(os.environ.get("CHECK_TICK_SECONDS", 30))
JOB_TICK_SECONDS = float(os.environ.get("JOB_TICK_SECONDS", 2))
MAX_THREADS = 50      # plafond des pools ; le nombre réellement utilisé vient de la configuration

log = logging.getLogger("dum.worker")
stop = threading.Event()


def _aware(dt):
    """SQLite renvoie des dates sans fuseau (stockées en UTC)."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def collect_due():
    """Liste (sous forme de simples dicts, utilisables dans les threads) des systèmes à vérifier."""
    now = utcnow()
    jobs = []
    with app.app_context():
        conf = get_settings(force=True)
        INTERVAL_MIN, RETRY_MIN = conf["check_interval_minutes"], conf["check_retry_minutes"]
        busy = {j.system_id for j in UpdateJob.query.filter(UpdateJob.status.in_(("pending", "running"))).all()}
        for s in System.query.order_by(System.id).all():
            if s.id in busy:
                continue
            last = _aware(s.last_check)
            wait = INTERVAL_MIN if s.status == "online" else RETRY_MIN
            if last is not None and now - last < timedelta(minutes=wait):
                continue
            try:
                key = s.secret
            except InvalidToken:
                key = None
            jobs.append({"id": s.id, "name": s.name, "hostname": s.hostname, "port": s.port,
                         "user": s.ssh_user, "key": key, "fingerprint": s.host_key_fingerprint})
    return jobs


def check_job(job):
    if job["key"] is None:
        return job, {"status": "error", "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
    return job, run_check(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"])


def run_due():
    jobs = collect_due()
    if not jobs:
        return
    log.info("%d système(s) à vérifier : %s", len(jobs), ", ".join(j["name"] for j in jobs))
    with app.app_context():
        parallel = get_settings()["check_parallel"]
    with ThreadPoolExecutor(max_workers=parallel) as pool:
        futures = [pool.submit(check_job, job) for job in jobs]
        for future in as_completed(futures):
            try:
                job, result = future.result()
            except Exception:
                log.exception("Erreur inattendue pendant une vérification")
                continue
            with app.app_context():
                system = db.session.get(System, job["id"])
                if system is None:          # supprimé pendant la vérification
                    continue
                apply_check_result(system, result)
                db.session.commit()
            # le résultat de chaque vérification est journalisé par apply_check_result (journal « dum.check »)


# ---------------------------------------------------------------------------
# Mises à jour demandées depuis le site
# ---------------------------------------------------------------------------
def fail_interrupted():
    """Au démarrage : une tâche restée « running » vient d'un worker arrêté en cours de route.

    Exception : un redémarrage dont l'ordre a été envoyé (boot_id d'avant enregistré dans « previous ») n'est PAS un
    échec : le worker a pu être arrêté par ce redémarrage (DUM hébergé sur le serveur redémarré). La tâche reste
    « running » et sa surveillance est reprise (resume_reboot_job). Retourne la liste de ces tâches.
    """
    resumable = []
    with app.app_context():
        stale = UpdateJob.query.filter_by(status="running").all()
        failed = 0
        for job in stale:
            system = db.session.get(System, job.system_id)
            if job.kind == "reboot" and job.previous and system is not None:
                resumable.append(_job_dict(job, system))
                continue
            failed += 1
            job.status, job.finished_at = "failed", utcnow()
            job.error = tr("Interrompue : le worker a été arrêté ou redémarré pendant l'exécution. Vérifier l'état du serveur.")
            job.output = (job.output or "") + "\n[DUM] " + job.error
        db.session.commit()
        if failed:
            log.warning("%d mise(s) à jour interrompue(s) marquée(s) en échec", failed)
        if resumable:
            log.info("%d redémarrage(s) interrompu(s) par l'arrêt du worker : reprise de la vérification", len(resumable))
    return resumable


def claim_jobs(slots):
    """Passe en « running » (au plus `slots`) les tâches en attente, une seule par système. Retourne des dicts."""
    picked = []
    with app.app_context():
        running = {j.system_id for j in UpdateJob.query.filter_by(status="running").all()}
        for job in UpdateJob.query.filter_by(status="pending").order_by(UpdateJob.id).all():
            if len(picked) >= slots:
                break
            if job.system_id in running:
                continue
            system = db.session.get(System, job.system_id)
            if system is None:
                continue
            running.add(job.system_id)
            job.status, job.started_at = "running", utcnow()
            picked.append(_job_dict(job, system))
        db.session.commit()
    return picked


def _job_dict(job, system):
    """Données d'une tâche utilisables hors de la session de base (dans un fil du pool)."""
    try:
        key = system.secret
    except InvalidToken:
        key = None
    return {"id": job.id, "system_id": system.id, "name": system.name, "hostname": system.hostname,
            "port": system.port, "user": system.ssh_user, "key": key,
            "fingerprint": system.host_key_fingerprint, "kind": job.kind, "package": job.package,
            "payload": job.payload, "by": job.requested_by, "previous": job.previous, "output": job.output or ""}


def _save_previous(job_id, text):
    with app.app_context():
        UpdateJob.query.filter_by(id=job_id).update({"previous": text})
        db.session.commit()


def _save_output(job_id, text):
    with app.app_context():
        UpdateJob.query.filter_by(id=job_id).update({"output": text})
        db.session.commit()


def run_job(job):
    """Exécute une tâche (dans un fil du pool), enregistre le journal en direct puis le résultat, puis relève
    l'état du système (nombre de mises à jour, inventaire, redémarrage nécessaire)."""
    started = utcnow()
    log.info("Tâche #%d démarrée sur %s : %s%s (demandée par %s)", job["id"], job["name"], job["kind"],
             f" {job['package']}" if job["package"] else "", job["by"] or "?")
    if job["key"] is None:
        result = {"ok": False, "exit_code": None, "output": "",
                  "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
    elif job["kind"] == "sources":
        result = apply_source_change(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"],
                                     job["package"], job["payload"],
                                     on_output=lambda text: _save_output(job["id"], text))
        # exit_code : 0 = OK, 1 = échec mais serveur atteint (on relève alors son état), None = injoignable
        result["exit_code"] = 0 if result["ok"] else (1 if result["previous"] is not None else None)
    elif job["kind"] == "reboot":
        result = run_reboot(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"],
                            on_output=lambda text: _save_output(job["id"], text),
                            on_boot_id=lambda boot_id: _save_previous(job["id"], boot_id))
    else:
        result = run_update(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"],
                            job["kind"], job["package"], on_output=lambda text: _save_output(job["id"], text))

    _finish_job(job, result, started)


def resume_reboot_job(job):
    """Reprend l'attente d'un redémarrage interrompu par l'arrêt du worker (voir fail_interrupted)."""
    started = utcnow()
    log.info("Tâche #%d sur %s : reprise de la vérification du redémarrage", job["id"], job["name"])
    try:
        if job["key"] is None:
            result = {"ok": False, "exit_code": None, "output": job["output"],
                      "error": tr("Clé SSH illisible : DUM_FERNET_KEY a-t-elle changé ?")}
        else:
            result = resume_reboot(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"],
                                   job["previous"], job["output"],
                                   on_output=lambda text: _save_output(job["id"], text))
        _finish_job(job, result, started)
    except Exception:
        log.exception("Erreur inattendue pendant la reprise du redémarrage #%d", job["id"])
        with app.app_context():
            row = db.session.get(UpdateJob, job["id"])
            if row is not None and row.status == "running":
                row.status, row.finished_at, row.error = "failed", utcnow(), tr("Erreur interne du worker (voir ses logs).")
                db.session.commit()


def _finish_job(job, result, started):
    # Relevé d'état après coup, seulement si on a pu atteindre le serveur
    check = None
    if job["key"] is not None and (result["ok"] or result["exit_code"] is not None):
        check = run_check(job["hostname"], job["port"], job["user"], job["key"], job["fingerprint"])

    with app.app_context():
        row = db.session.get(UpdateJob, job["id"])
        if row is not None:
            row.status = "done" if result["ok"] else "failed"
            row.output = result["output"]
            row.exit_code = result["exit_code"]
            row.error = (result["error"] or None) and result["error"][:500]
            if job["kind"] == "sources":
                row.previous = result.get("previous")
            row.finished_at = utcnow()
        system = db.session.get(System, job["system_id"])
        if system is not None and check is not None:
            apply_check_result(system, check)
        db.session.commit()
    seconds = int((utcnow() - started).total_seconds())
    if result["ok"]:
        log.info("Tâche #%d sur %s terminée en %d s (%s)", job["id"], job["name"], seconds, job["kind"])
    else:
        log.warning("Tâche #%d sur %s : ÉCHEC après %d s (%s) — %s", job["id"], job["name"], seconds, job["kind"], result["error"])


def purge_old_jobs():
    """Supprime les opérations terminées plus anciennes que la rétention configurée (0 = jamais),
    et les échecs de connexion devenus inutiles (table login_attempt)."""
    with app.app_context():
        days = get_settings()["job_retention_days"]
        if days:
            limit = utcnow() - timedelta(days=days)
            n = UpdateJob.query.filter(UpdateJob.status.in_(("done", "failed")), UpdateJob.finished_at < limit).delete(synchronize_session=False)
            db.session.commit()
            if n:
                log.info("%d opération(s) de plus de %d jour(s) supprimée(s) de l'historique", n, days)
        attempts = security_model()
        if attempts is not None:
            attempts.query.filter(attempts.ts < datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)).delete(synchronize_session=False)
            db.session.commit()


def security_model():
    try:
        from security import _state
        return _state.get("model")
    except Exception:
        return None


HEARTBEAT = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "worker.heartbeat")


def heartbeat():
    """Fichier touché à chaque tour de la boucle principale : lu par healthcheck.py (HEALTHCHECK Docker)."""
    try:
        with open(HEARTBEAT, "a"):
            os.utime(HEARTBEAT, None)
    except OSError:
        pass


def job_loop():
    inflight = set()
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as pool:
        while not stop.is_set():
            try:
                with app.app_context():
                    job_parallel = get_settings()["job_parallel"]
                    ssh_onboard.CONNECT_TIMEOUT = get_settings()["ssh_connect_timeout"]
                inflight = {f for f in inflight if not f.done()}
                for job in claim_jobs(job_parallel - len(inflight)):
                    future = pool.submit(_safe_run_job, job)
                    inflight.add(future)
            except Exception:
                log.exception("Erreur dans la boucle des mises à jour")
            stop.wait(JOB_TICK_SECONDS)


def _safe_run_job(job):
    try:
        run_job(job)
    except Exception:
        log.exception("Erreur inattendue pendant la mise à jour #%d", job["id"])
        with app.app_context():
            row = db.session.get(UpdateJob, job["id"])
            if row is not None and row.status == "running":
                row.status, row.finished_at, row.error = "failed", utcnow(), tr("Erreur interne du worker (voir ses logs).")
                db.session.commit()


def cve_loop():
    """Thread dédié : base Debian, évaluation des systèmes, enrichissement NVD. Réseau lent : ne ralentit jamais les vérifications."""
    import cve_data
    while not stop.is_set():
        busy = False
        try:
            with app.app_context():
                busy = cve_data.cve_cycle(get_settings(force=True))
        except Exception:
            log.exception("Erreur dans le cycle CVE")
        stop.wait(2 if busy else 60)          # enrichissement NVD en cours : on enchaîne les lots


def alert_loop():
    """Thread dédié : alertes e-mail (alerts.py). Le réseau SMTP peut être lent : il ne ralentit jamais les vérifications."""
    import alerts
    while not stop.is_set():
        try:
            with app.app_context():
                alerts.cycle()
        except Exception:
            db.session.rollback()
            log.exception("Erreur dans le cycle des alertes e-mail")
        stop.wait(60)


def main():
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())   # arrêt propre avec « docker stop »
    with app.app_context():
        conf = get_settings(force=True)
    log.info("Worker démarré : vérification toutes les %g min (nouvel essai après %g min), %d en parallèle "
             "(réglages modifiables depuis le site)", conf["check_interval_minutes"], conf["check_retry_minutes"],
             conf["check_parallel"])
    for job in fail_interrupted():
        threading.Thread(target=resume_reboot_job, args=(job,), name=f"reboot-{job['id']}", daemon=True).start()
    threading.Thread(target=job_loop, name="jobs", daemon=True).start()
    threading.Thread(target=cve_loop, name="cve", daemon=True).start()
    threading.Thread(target=alert_loop, name="alerts", daemon=True).start()
    while not stop.is_set():
        try:
            with app.app_context():
                conf = get_settings(force=True)
                ssh_onboard.CONNECT_TIMEOUT = conf["ssh_connect_timeout"]
                logsetup.apply(conf, "worker", DB_PATH)      # niveau, rotation, format : modifiables sans redémarrer
            log.debug("Cycle de vérification")
            heartbeat()
            run_due()
            purge_old_jobs()
        except Exception:
            log.exception("Erreur dans le cycle de vérification")
        heartbeat()
        stop.wait(TICK_SECONDS)
    log.info("Worker arrêté")


if __name__ == "__main__":
    main()
