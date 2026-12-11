# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Sonde de santé Docker.   python healthcheck.py site     -> GET /healthz du site
                            python healthcheck.py worker   -> le worker a-t-il tourné récemment ?
Code de sortie 0 = sain, 1 = défaillant."""
import os
import sys
import time
import urllib.request

mode = sys.argv[1] if len(sys.argv) > 1 else "site"
try:
    if mode == "worker":
        beat = os.path.join(os.path.dirname(os.path.abspath(os.environ.get("DATABASE_PATH", "/app/data/app.db"))), "worker.heartbeat")
        age = time.time() - os.path.getmtime(beat)
        sys.exit(0 if age < int(os.environ.get("WORKER_HEALTH_MAX_AGE", "900")) else 1)
    url = "http://127.0.0.1:%s/healthz" % os.environ.get("PORT", "5000")
    with urllib.request.urlopen(url, timeout=4) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
