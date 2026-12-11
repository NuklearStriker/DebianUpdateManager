# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Informations « en direct » d'un système (lecture seule ; seul « sudo -l » liste les droits de dum_agent) : réseau, uptime, charge, mémoire, disques…

collect() se connecte avec la clé de dum_agent, exécute UN script de lecture et renvoie un dict prêt à afficher.
Rien n'est écrit sur le serveur, rien n'est enregistré dans la base. Appelé par la route /systems/<id>/live.
"""
import socket

import paramiko

from ssh_onboard import OnboardError, _clean_err, _run, connect
from i18n import tr, N_

_SCRIPT = r"""
export LC_ALL=C
p() { printf '%s\t%s\n' "$1" "$2"; }
[ -r /etc/os-release ] && . /etc/os-release || true
p HOST "$(hostname 2>/dev/null || true)"
p OS "${PRETTY_NAME:-}"
p KERNEL "$(uname -r 2>/dev/null || true)"
p ARCH "$(uname -m 2>/dev/null || true)"
p UPTIME "$(cut -d' ' -f1 /proc/uptime 2>/dev/null || true)"
p BOOT "$(uptime -s 2>/dev/null || true)"
p LOAD "$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || true)"
p CPUS "$(nproc 2>/dev/null || true)"
p CPUMODEL "$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo 2>/dev/null | head -1)"
p MEM "$(awk '/^MemTotal/{t=$2}/^MemAvailable/{a=$2}/^SwapTotal/{st=$2}/^SwapFree/{sf=$2}END{print t" "a" "st" "sf}' /proc/meminfo 2>/dev/null || true)"
p TIME "$(date +%s 2>/dev/null || true)"
p TZ "$(cat /etc/timezone 2>/dev/null || true)"
p VIRT "$(systemd-detect-virt 2>/dev/null || true)"
p GATEWAY "$(ip route show default 2>/dev/null | awk '/default/{print $3; exit}' || true)"
p DNS "$(awk '/^nameserver/{printf "%s ", $2}' /etc/resolv.conf 2>/dev/null || true)"
ip -o -4 addr show scope global 2>/dev/null | awk '{print $2" "$4}' | while read -r l; do p IP "$l"; done || true
ip -o -6 addr show scope global 2>/dev/null | awk '{print $2" "$4}' | while read -r l; do p IP6 "$l"; done || true
df -PT -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | awk 'NR>1{print $7"|"$2"|"$3"|"$4"|"$6}' | while read -r l; do p DISK "$l"; done || true
who 2>/dev/null | awk '{print $1}' | sort -u | while read -r l; do p USER "$l"; done || true
systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -10 | while read -r l; do p FAILED "$l"; done || true
S=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || stat -c %Y /var/lib/apt/lists 2>/dev/null || true)
p APTUPDATE "$S"
p LASTAPT "$(awk '/^Start-Date/{d=$2" "$3}/^Commandline/{c=$0; sub(/^Commandline: /,"",c)}END{print d"|"c}' /var/log/apt/history.log 2>/dev/null || true)"
p REBOOTPKGS "$(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')"
# Droits sudo de dum_agent (liste seulement, rien n'est exécuté)
SL=$(sudo -n -l 2>/dev/null || true)
R=""
printf '%s' "$SL" | grep -q 'apt-get' && R="$R apt"
printf '%s' "$SL" | grep -Eq 'systemctl.*reboot' && R="$R reboot"
printf '%s' "$SL" | grep -Eq 'systemctl.*restart' && R="$R services"
printf '%s' "$SL" | grep -Eq 'systemctl.*reload' && R="$R reload"
p RIGHTS "${R# }"
true
"""


# Droits attendus de dum_agent : clé du script -> libellé (affiché dans le bandeau « droits incomplets »)
RIGHTS_EXPECTED = {"apt": N_("mises à jour apt"), "reboot": N_("redémarrage"), "services": N_("démarrer / arrêter / redémarrer des services"),
                   "reload": N_("recharger des services")}


def human_bytes(n):
    n = float(n or 0)
    for unit in ("o", "Kio", "Mio", "Gio", "Tio"):
        if n < 1024 or unit == "Tio":
            return (f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}".replace(".", ","))
        n /= 1024


def human_duration(seconds):
    seconds = int(seconds or 0)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return tr("{days} j {hours} h {minutes} min", days=days, hours=hours, minutes=f"{minutes:02d}")
    if hours:
        return tr("{hours} h {minutes} min", hours=hours, minutes=f"{minutes:02d}")
    return tr("{minutes} min", minutes=minutes)


def _int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def parse(out):
    """Transforme la sortie du script en dictionnaire d'affichage."""
    raw, multi = {}, {"IP": [], "IP6": [], "DISK": [], "USER": [], "FAILED": []}
    for line in out.splitlines():
        key, _, val = line.partition("\t")
        val = val.strip()
        if key in multi:
            if val:
                multi[key].append(val)
        elif key:
            raw[key] = val

    d = {
        "host": raw.get("HOST", ""), "os": raw.get("OS", ""), "kernel": raw.get("KERNEL", ""), "arch": raw.get("ARCH", ""),
        "boot": raw.get("BOOT", ""), "cpus": _int(raw.get("CPUS")), "cpu_model": raw.get("CPUMODEL", ""),
        "timezone": raw.get("TZ", ""), "gateway": raw.get("GATEWAY", ""), "dns": raw.get("DNS", "").split(),
        "virt": "" if raw.get("VIRT") in ("", "none") else raw.get("VIRT", ""),
        "users": multi["USER"], "failed": multi["FAILED"], "reboot_pkgs": raw.get("REBOOTPKGS", "").split(),
    }
    up = _int(raw.get("UPTIME"))
    d["uptime_seconds"] = up
    d["uptime"] = human_duration(up) if up is not None else "—"
    try:
        d["load"] = [float(x) for x in raw.get("LOAD", "").split()[:3]]
    except ValueError:
        d["load"] = []
    d["server_time"] = _int(raw.get("TIME"))
    if "RIGHTS" in raw:                                   # absent : ancienne sortie, on ne conclut rien
        have = set(raw["RIGHTS"].split())
        d["rights_missing"] = [label for key, label in RIGHTS_EXPECTED.items() if key not in have]
    else:
        d["rights_missing"] = []
    d["apt_update"] = _int(raw.get("APTUPDATE"))
    last_date, _, last_cmd = raw.get("LASTAPT", "").partition("|")
    d["last_apt_date"], d["last_apt_cmd"] = last_date.strip(), last_cmd.strip()

    d["ips"] = []
    for entry in multi["IP"] + multi["IP6"]:
        iface, _, addr = entry.partition(" ")
        d["ips"].append({"iface": iface, "addr": addr, "v6": ":" in addr})

    mem = [_int(x) for x in raw.get("MEM", "").split()]
    if len(mem) == 4 and all(x is not None for x in mem) and mem[0]:
        total, avail, swap_total, swap_free = (x * 1024 for x in mem)
        used = total - avail
        d["mem"] = {"total": human_bytes(total), "used": human_bytes(used), "pct": round(100 * used / total)}
        d["swap"] = ({"total": human_bytes(swap_total), "used": human_bytes(swap_total - swap_free),
                      "pct": round(100 * (swap_total - swap_free) / swap_total)} if swap_total else None)
    else:
        d["mem"], d["swap"] = None, None

    d["disks"] = []
    for entry in multi["DISK"]:
        parts = entry.split("|")
        if len(parts) != 5:
            continue
        mount, fstype, size, used, pct = parts
        size_b, used_b = (_int(size) or 0) * 1024, (_int(used) or 0) * 1024
        d["disks"].append({"mount": mount, "type": fstype, "size": human_bytes(size_b), "used": human_bytes(used_b),
                           "pct": _int(pct.rstrip("%")) or 0})
    d["disk_max"] = max((x["pct"] for x in d["disks"]), default=None)
    return d


def collect(hostname, port, ssh_user, private_key, fingerprint):
    """Retourne {"ok": bool, "error": str|None, "data": dict}. Ne lève pas d'exception."""
    try:
        client, _ = connect(hostname, port, ssh_user, private_key=private_key, expected_fingerprint=fingerprint)
    except OnboardError as exc:
        return {"ok": False, "error": str(exc), "data": {}}
    except Exception as exc:
        return {"ok": False, "error": tr("Connexion impossible : {exc}", exc=exc), "data": {}}
    try:
        code, out, err = _run(client, _SCRIPT, timeout=30)
    except (socket.timeout, TimeoutError, paramiko.SSHException, OSError) as exc:
        return {"ok": False, "error": tr("Lecture impossible : {exc}", exc=exc), "data": {}}
    finally:
        client.close()
    if code != 0:
        return {"ok": False, "error": tr("Lecture impossible : {detail}", detail=_clean_err(err) or tr('erreur inconnue')), "data": {}}
    return {"ok": True, "error": None, "data": parse(out)}
