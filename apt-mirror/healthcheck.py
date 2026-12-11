# -*- coding: utf-8 -*-
"""Sonde de santé du conteneur apt-mirror : l'agent est vivant (état récent) et Nginx répond. Code 0 = sain."""
import json
import os
import sys
import time
import urllib.request

try:
    with open(os.path.join(os.environ.get("MIRROR_CTL", "/ctl"), "state.json"), encoding="utf-8") as fp:
        age = time.time() - float(json.load(fp).get("agent_ts", 0))
    if age > 120:
        sys.exit(1)
    with urllib.request.urlopen("http://127.0.0.1:%s/healthz" % os.environ.get("MIRROR_PORT", "8080"), timeout=4) as resp:
        sys.exit(0 if resp.status == 200 else 1)
except Exception:
    sys.exit(1)
