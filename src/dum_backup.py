# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Sauvegarde à chaud de la base SQLite (cohérente même pendant que le site et le worker écrivent).

  docker compose exec -T dum python dum_backup.py            # dans data/backups/app-AAAAMMJJ-HHMMSS.db
  docker compose exec -T dum python dum_backup.py --keep 14  # garde les 14 dernières (7 par défaut)

Ne sauvegarde PAS les clés (fichiers /etc/dum/dum_*_key) : voir README, à stocker séparément."""
import argparse
import glob
import os
import sqlite3
import sys
from datetime import datetime

ap = argparse.ArgumentParser()
ap.add_argument("--keep", type=int, default=7, help="nombre de sauvegardes conservées (0 = toutes)")
ap.add_argument("--dest", help="dossier de destination (défaut : <dossier de la base>/backups)")
args = ap.parse_args()

src_path = os.environ.get("DATABASE_PATH", "/app/data/app.db")
dest_dir = args.dest or os.path.join(os.path.dirname(os.path.abspath(src_path)), "backups")
os.makedirs(dest_dir, exist_ok=True)
os.chmod(dest_dir, 0o700)
dest = os.path.join(dest_dir, "app-%s.db" % datetime.now().strftime("%Y%m%d-%H%M%S"))

src = sqlite3.connect("file:%s?mode=ro" % src_path, uri=True, timeout=30)
out = sqlite3.connect(dest)
try:
    src.backup(out)                                   # API de sauvegarde en ligne de SQLite
    out.commit()
    if out.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise RuntimeError("contrôle d'intégrité de la copie en échec")
finally:
    out.close()
    src.close()
os.chmod(dest, 0o600)

if args.keep > 0:
    for old in sorted(glob.glob(os.path.join(dest_dir, "app-*.db")))[:-args.keep]:
        os.remove(old)
print("Sauvegarde : %s (%.1f Mo)" % (dest, os.path.getsize(dest) / 1048576))
sys.exit(0)
