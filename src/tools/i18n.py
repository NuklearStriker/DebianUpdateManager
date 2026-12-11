#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Gestion des traductions de DUM (à lancer depuis le dossier du projet).

    python src/tools/i18n.py status                 état de chaque langue (traduit / manquant / obsolète)
    python src/tools/i18n.py update [--prune]       ajoute aux fichiers les textes nouveaux du code (--prune : retire les obsolètes)
    python src/tools/i18n.py new <code> "<Nom>"     crée translations/<code>.json (ex. : new de "Deutsch")
    python src/tools/i18n.py missing <code>         liste les textes pas encore traduits dans cette langue

Les textes du code (gabarits  {{ _("…") }}  et python  tr("…") / N_("…")) sont la clé ; la valeur est la traduction.
Une valeur vide = pas encore traduit (le français s'affiche). Les {noms} entre accolades doivent être conservés tels quels.
"""
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TR_DIR = os.path.join(ROOT, "translations")
SOURCE = "fr"
TPL_RE = re.compile(r"""(?<![\w.])_\(\s*(?P<q>["'])(?P<s>(?:\\.|(?!(?P=q)).)*)(?P=q)""", re.S)


def scan():
    """Retourne la liste ordonnée des textes à traduire trouvés dans le code."""
    keys = {}
    for dp, dn, fn in os.walk(os.path.join(ROOT, "templates")):
        dn.sort()
        for f in sorted(fn):
            if not f.endswith(".html"):
                continue
            with open(os.path.join(dp, f), encoding="utf-8") as fh:
                src = fh.read()
            for m in TPL_RE.finditer(src):
                try:
                    keys.setdefault(ast.literal_eval(m.group("q") + m.group("s") + m.group("q")), None)
                except (ValueError, SyntaxError):
                    print("Texte illisible dans %s : %s" % (f, m.group(0)[:60]), file=sys.stderr)
    for f in sorted(os.listdir(ROOT)):
        if not f.endswith(".py"):
            continue
        with open(os.path.join(ROOT, f), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                fn_ = node.func
                name = fn_.id if isinstance(fn_, ast.Name) else (fn_.attr if isinstance(fn_, ast.Attribute) else "")
                if name in ("tr", "N_"):
                    keys.setdefault(node.args[0].value, None)
    return list(keys)


def load(code):
    path = os.path.join(TR_DIR, code + ".json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save(code, data):
    os.makedirs(TR_DIR, exist_ok=True)
    with open(os.path.join(TR_DIR, code + ".json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def codes():
    return sorted(f[:-5] for f in os.listdir(TR_DIR) if f.endswith(".json")) if os.path.isdir(TR_DIR) else []


def placeholders(text):
    return sorted(set(re.findall(r"\{(\w+)\}", text)))


def cmd_status():
    keys = scan()
    print("%d textes dans le code" % len(keys))
    for code in codes():
        data = load(code) or {}
        msgs = data.get("messages", {})
        name = (data.get("_meta") or {}).get("name", code)
        done = sum(1 for k in keys if msgs.get(k, "").strip())
        absent = sum(1 for k in keys if k not in msgs)
        obsolete = sum(1 for k in msgs if k not in keys)
        bad = [k for k in keys if msgs.get(k, "").strip() and placeholders(k) != placeholders(msgs[k])]
        print("  %-6s %-14s traduit %4d/%d | absent du fichier %d | obsolète %d | {noms} incohérents %d"
              % (code, name, done, len(keys), absent, obsolete, len(bad)))
        for k in bad[:10]:
            print("      ! %s" % k[:80])


def cmd_update(prune):
    keys = scan()
    for code in codes():
        data = load(code) or {}
        old = data.get("messages", {})
        new = {k: old.get(k, k if code == SOURCE else "") for k in keys}
        extra = {k: v for k, v in old.items() if k not in keys}
        if not prune:
            new.update(extra)
        data["_meta"] = data.get("_meta") or {"name": code}
        data["messages"] = new
        save(code, data)
        print("%s : %d textes, %d ajouté(s), %d obsolète(s) %s" % (code, len(new), sum(1 for k in keys if k not in old),
              len(extra), "retiré(s)" if prune else "conservé(s)"))


def cmd_new(code, name):
    if not re.fullmatch(r"[a-z]{2,3}(-[A-Za-z]{2,4})?", code):
        sys.exit("Code de langue invalide (exemples : de, es, pt-BR).")
    if load(code) is not None:
        sys.exit("translations/%s.json existe déjà." % code)
    save(code, {"_meta": {"name": name}, "messages": {k: "" for k in scan()}})
    print("translations/%s.json créé : renseigner les valeurs vides, puis recharger l'application (la langue apparaît dans le menu)." % code)


def cmd_missing(code):
    data = load(code)
    if data is None:
        sys.exit("Langue inconnue : %s" % code)
    msgs = data.get("messages", {})
    todo = [k for k in scan() if not msgs.get(k, "").strip()]
    for k in todo:
        print(k)
    print("-- %d texte(s) à traduire" % len(todo), file=sys.stderr)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["status"]:
        cmd_status()
    elif a[:1] == ["update"]:
        cmd_update("--prune" in a)
    elif a[:1] == ["new"] and len(a) >= 3:
        cmd_new(a[1], a[2])
    elif a[:1] == ["missing"] and len(a) >= 2:
        cmd_missing(a[1])
    else:
        print(__doc__)
