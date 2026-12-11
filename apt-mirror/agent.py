# -*- coding: utf-8 -*-
"""Agent du conteneur apt-mirror.

Rôle : lancer apt-mirror2 (planification + demandes de DUM), surveiller Nginx, publier l'état pour DUM.
Aucun accès réseau entrant autre que Nginx ; DUM et l'agent échangent uniquement des fichiers dans /ctl :

  DUM -> agent   /ctl/mirror.list              fichier de configuration complet d'apt-mirror (généré par DUM)
                 /ctl/settings.json            réglages utiles à l'agent (planification, rétention des journaux)
                 /ctl/commands/sync.request    « synchroniser maintenant »        (supprimé une fois lu)
                 /ctl/commands/cancel.request  « annuler la synchronisation »     (supprimé une fois lu)
  agent -> DUM   /ctl/state.json               état courant, mis à jour toutes les 5 s
                 /ctl/history.json             dernières synchronisations
                 /ctl/logs/sync-*.log          sortie d'apt-mirror pour chaque synchronisation
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta

CTL = os.environ.get("MIRROR_CTL", "/ctl")
DATA = os.environ.get("MIRROR_DATA", "/data")
APT_MIRROR = os.environ.get("APT_MIRROR_BIN", "apt-mirror")
NGINX_CMD = os.environ.get("NGINX_CMD", "nginx -c /etc/nginx/dum-nginx.conf -g").split() + ["daemon off;"]
NGINX_PORT = int(os.environ.get("MIRROR_PORT", "8080"))
METRICS_URL = os.environ.get("MIRROR_METRICS_URL", "http://127.0.0.1:8000/metrics")
TICK = float(os.environ.get("MIRROR_TICK", "2"))
SAVE_EVERY = 5.0
MAX_HISTORY = 50

F_LIST = os.path.join(CTL, "mirror.list")
F_SETTINGS = os.path.join(CTL, "settings.json")
F_STATE = os.path.join(CTL, "state.json")
F_HISTORY = os.path.join(CTL, "history.json")
D_LOGS = os.path.join(CTL, "logs")
D_CMD = os.path.join(CTL, "commands")

DEFAULTS = {"schedule_enabled": True, "schedule_time": "03:30", "log_retention": 30}
_stop = threading.Event()
_lock = threading.Lock()


def log(msg):
    print("[agent] " + msg, flush=True)


def now():
    return datetime.now().astimezone()


def iso(dt):
    return dt.isoformat(timespec="seconds") if dt else None


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fp:
        json.dump(obj, fp, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def settings():
    s = dict(DEFAULTS)
    s.update({k: v for k, v in read_json(F_SETTINGS, {}).items() if k in DEFAULTS})
    return s


# --------------------------------------------------------------------------- planification
def last_slot(hhmm, ref):
    """Dernier créneau quotidien (HH:MM) passé à l'instant ref."""
    try:
        h, m = (int(x) for x in hhmm.split(":"))
        slot = ref.replace(hour=h, minute=m, second=0, microsecond=0)
    except (ValueError, AttributeError):
        return None
    return slot if slot <= ref else slot - timedelta(days=1)


def next_slot(hhmm, ref):
    last = last_slot(hhmm, ref)
    return last + timedelta(days=1) if last else None


# --------------------------------------------------------------------------- Nginx
class Nginx:
    def __init__(self):
        self.proc = None

    def ensure(self):
        if self.proc is not None and self.proc.poll() is None:
            return
        if self.proc is not None:
            log("nginx s'est arrêté (code %s), redémarrage" % self.proc.returncode)
        os.makedirs("/tmp/nginx", exist_ok=True)
        try:
            self.proc = subprocess.Popen(NGINX_CMD)
        except OSError as exc:
            self.proc = None
            log("impossible de lancer nginx : %s" % exc)

    def alive(self):
        if self.proc is None or self.proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % NGINX_PORT, timeout=2) as r:
                return r.status == 200
        except Exception:
            return False

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# --------------------------------------------------------------------------- statistiques du miroir
def parse_release(path):
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fp:
            for line in fp:
                if not line.strip() or line[0] in " \t":
                    if out.get("Date"):
                        break
                    continue
                key, _, value = line.partition(":")
                if key in ("Origin", "Suite", "Codename", "Version", "Date", "Components", "Architectures"):
                    out[key] = value.strip()
    except OSError:
        pass
    return out


def scan_mirror():
    """Suites présentes (fichiers Release), nombre et taille des .deb. Peut prendre du temps : lancé en tâche de fond."""
    root = os.path.join(DATA, "mirror")
    suites, deb_count, deb_size = [], 0, 0
    for cur, dirs, files in os.walk(root):
        name = os.path.basename(cur)
        if name == "dists":
            rel = os.path.relpath(os.path.dirname(cur), root)
            for suite in sorted(dirs):
                rel_file = None
                for cand in ("InRelease", "Release"):
                    if os.path.isfile(os.path.join(cur, suite, cand)):
                        rel_file = os.path.join(cur, suite, cand)
                        break
                if rel_file:
                    info = parse_release(rel_file)
                    suites.append({"repo": rel.replace(os.sep, "/"), "suite": suite, "codename": info.get("Codename", ""),
                                   "version": info.get("Version", ""), "date": info.get("Date", ""),
                                   "components": info.get("Components", ""), "arch": info.get("Architectures", "")})
            dirs[:] = []
            continue
        if name == "pool":
            for pcur, _, pfiles in os.walk(cur):
                for f in pfiles:
                    if f.endswith(".deb"):
                        deb_count += 1
                        try:
                            deb_size += os.path.getsize(os.path.join(pcur, f))
                        except OSError:
                            pass
            dirs[:] = []
    return {"suites": suites, "deb_count": deb_count, "deb_size": deb_size, "stats_ts": time.time()}


# --------------------------------------------------------------------------- métriques Prometheus d'apt-mirror2
_METRIC = re.compile(r'^apt_mirror_(\w+?)\{[^}]*\}\s+([0-9.eE+-]+)\s*$')


def scrape_progress():
    try:
        with urllib.request.urlopen(METRICS_URL, timeout=2) as resp:
            text = resp.read().decode("utf-8", "replace")
    except Exception:
        return None
    sums = {}
    for line in text.splitlines():
        m = _METRIC.match(line)
        if m:
            sums[m.group(1)] = sums.get(m.group(1), 0) + float(m.group(2))
    if not sums:
        return None
    pick = lambda k: int(sums.get(k, 0))
    return {"queue_files": pick("queue_files_count"), "queue_size": pick("queue_files_size"),
            "downloaded_files": pick("downloaded_files_count"), "downloaded_size": pick("downloaded_files_size"),
            "error_files": pick("error_files_count"), "missing_files": pick("missing_files_count"),
            "unmodified_files": pick("unmodified_files_count")}


_FINISHED = re.compile(r"Download finished: (\d+) \(([0-9.]+) ([KMGT]?i?B)[^)]*\); unmodified: \d+ \([^)]*\); missing: \d+ \([^)]*\); errors: (\d+)")
_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4}


def log_totals(path):
    """Total téléchargé pendant une synchronisation : somme des lignes « Download finished » du journal d'apt-mirror."""
    files = size = errors = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as fp:
            for line in fp:
                m = _FINISHED.search(line)
                if m:
                    files += int(m.group(1))
                    size += int(float(m.group(2)) * _UNITS.get(m.group(3), 1))
                    errors += int(m.group(4))
    except OSError:
        pass
    return {"downloaded_files": files, "downloaded_size": size, "error_files": errors}


# --------------------------------------------------------------------------- agent
class Agent:
    def __init__(self):
        self.nginx = Nginx()
        self.proc = None
        self.run = None                 # synchronisation en cours : dict
        self.progress = None
        self.stats = {}
        self.scanning = False
        old = read_json(F_STATE, {})
        self.state = {"installed_at": old.get("installed_at") or iso(now()), "last_ok": old.get("last_ok"),
                      "last_started": old.get("last_started")}
        self.stats = {k: old[k] for k in ("suites", "deb_count", "deb_size", "stats_ts") if k in old}
        self.history = read_json(F_HISTORY, [])
        self.last_save = 0.0

    # -- commandes de DUM
    def take_command(self, name):
        path = os.path.join(D_CMD, name)
        if not os.path.exists(path):
            return None
        data = read_json(path, {})
        try:
            os.remove(path)
        except OSError:
            pass
        return data or {}

    # -- synchronisation
    def start_sync(self, trigger, by=None):
        if self.proc is not None:
            return
        if not os.path.isfile(F_LIST):
            self.finish_immediately(trigger, by, "mirror.list absent : enregistrez la configuration dans DUM")
            return
        os.makedirs(D_LOGS, exist_ok=True)
        stamp = now()
        name = "sync-%s.log" % stamp.strftime("%Y%m%d-%H%M%S")
        logfile = open(os.path.join(D_LOGS, name), "w", encoding="utf-8")
        logfile.write("# %s - synchronisation (%s%s)\n" % (iso(stamp), trigger, ", par " + by if by else ""))
        logfile.flush()
        try:
            self.proc = subprocess.Popen([APT_MIRROR, F_LIST], stdout=logfile, stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as exc:
            logfile.write("Impossible de lancer apt-mirror : %s\n" % exc)
            logfile.close()
            self.finish_immediately(trigger, by, str(exc), log_name=name)
            return
        logfile.close()
        self.run = {"id": stamp.strftime("%Y%m%d-%H%M%S"), "log": name, "trigger": trigger, "by": by, "started": iso(stamp),
                    "t0": time.time(), "cancelled": False}
        self.progress = None
        self.state["last_started"] = iso(stamp)
        log("synchronisation lancée (%s)" % trigger)

    def finish_immediately(self, trigger, by, message, log_name=None):
        stamp = now()
        self.add_history({"id": stamp.strftime("%Y%m%d-%H%M%S"), "log": log_name, "trigger": trigger, "by": by, "started": iso(stamp),
                          "finished": iso(stamp), "duration": 0, "exit_code": None, "status": "error", "message": message})
        self.state["last_started"] = iso(stamp)

    def cancel_sync(self):
        if self.proc is not None and self.run is not None:
            self.run["cancelled"] = True
            self.run["cancel_ts"] = time.time()
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except OSError:
                pass

    def poll_sync(self):
        if self.proc is None:
            return
        prog = scrape_progress()
        if prog:
            self.progress = prog
        code = self.proc.poll()
        if code is None:
            if self.run["cancelled"] and time.time() - self.run["cancel_ts"] > 20:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)         # n'a pas obéi à SIGTERM
                except OSError:
                    pass
            return
        end = now()
        status = "cancelled" if self.run["cancelled"] else ("ok" if code == 0 else "error")
        entry = {k: self.run[k] for k in ("id", "log", "trigger", "by", "started")}
        entry.update(finished=iso(end), duration=int(time.time() - self.run["t0"]), exit_code=code, status=status)
        entry.update(log_totals(os.path.join(D_LOGS, self.run["log"])))
        self.add_history(entry)
        if status == "ok":
            self.state["last_ok"] = iso(end)
        log("synchronisation terminée : %s (code %s)" % (status, code))
        self.proc, self.run = None, None
        self.rescan()

    def add_history(self, entry):
        self.history = ([entry] + self.history)[:MAX_HISTORY]
        write_json(F_HISTORY, self.history)
        keep = {h.get("log") for h in self.history if h.get("log")}
        retention = int(settings().get("log_retention") or 30)
        try:
            logs = sorted(f for f in os.listdir(D_LOGS) if f.startswith("sync-") and f.endswith(".log"))
            for f in logs[:-retention] if retention > 0 else []:
                if f not in keep or len(logs) > MAX_HISTORY:
                    os.remove(os.path.join(D_LOGS, f))
        except OSError:
            pass

    # -- statistiques en tâche de fond
    def rescan(self):
        if self.scanning:
            return
        self.scanning = True

        def work():
            try:
                self.stats = scan_mirror()
            except Exception as exc:
                log("analyse du miroir impossible : %s" % exc)
            finally:
                self.scanning = False
        threading.Thread(target=work, daemon=True).start()

    # -- état publié
    def publish(self, force=False):
        t = time.time()
        if not force and t - self.last_save < SAVE_EVERY:
            return
        self.last_save = t
        s = settings()
        n = now()
        nxt = next_slot(s["schedule_time"], n) if s["schedule_enabled"] else None
        last = self.history[0] if self.history else None
        try:
            du = shutil.disk_usage(DATA)
            disk = {"total": du.total, "used": du.used, "free": du.free}
        except OSError:
            disk = None
        state = {"agent_ts": t, "agent_version": "1", "now": iso(n), "installed_at": self.state["installed_at"],
                 "running": self.proc is not None, "run": ({k: self.run[k] for k in ("id", "log", "trigger", "by", "started")}
                                                           | {"cancelling": self.run["cancelled"]}) if self.run else None,
                 "progress": self.progress if self.proc is not None else None,
                 "last": last, "last_ok": self.state.get("last_ok"), "last_started": self.state.get("last_started"),
                 "next_run": iso(nxt), "disk": disk, "nginx": self.nginx.alive(), "scanning": self.scanning,
                 "has_list": os.path.isfile(F_LIST)}
        state.update(self.stats)
        write_json(F_STATE, state)

    # -- boucle principale
    def loop(self):
        os.makedirs(D_LOGS, exist_ok=True)
        os.makedirs(D_CMD, exist_ok=True)
        for leftover in ("sync.request", "cancel.request"):
            try:
                os.remove(os.path.join(D_CMD, leftover))
            except OSError:
                pass
        self.nginx.ensure()
        if not self.stats.get("stats_ts"):
            self.rescan()
        self.publish(force=True)
        while not _stop.is_set():
            self.nginx.ensure()
            self.poll_sync()
            if self.take_command("cancel.request") is not None:
                self.cancel_sync()
            req = self.take_command("sync.request")
            if req is not None and self.proc is None:
                self.start_sync("manuel", req.get("by"))
            elif self.proc is None:
                s = settings()
                if s["schedule_enabled"]:
                    slot = last_slot(s["schedule_time"], now())
                    started = self.state.get("last_started") or self.state["installed_at"]
                    try:
                        due = slot is not None and datetime.fromisoformat(started) < slot
                    except ValueError:
                        due = False
                    if due:
                        self.start_sync("planifiée")
            self.publish(force=req is not None)
            _stop.wait(TICK)
        self.cancel_sync()
        if self.proc is not None:
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                pass
        self.nginx.stop()


def main():
    signal.signal(signal.SIGTERM, lambda *_: _stop.set())
    signal.signal(signal.SIGINT, lambda *_: _stop.set())
    log("démarrage (ctl=%s data=%s)" % (CTL, DATA))
    Agent().loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
