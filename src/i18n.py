# -*- coding: utf-8 -*-
"""DUM – Debian Update Manager
Copyright (C) 2026 Kevin Leclercq
SPDX-License-Identifier: AGPL-3.0-or-later

Traductions de DUM.

Les textes de l'application sont écrits en français dans le code et les gabarits :
    gabarits :  {{ _("Texte à traduire") }}   ou avec des valeurs   {{ _("{n} paquet(s)", n=total) }}
    python   :  tr("Texte à traduire")       ou                    tr("{n} paquet(s)", n=total)
Le texte français sert de clé. Chaque langue est un fichier  translations/<code>.json  :

    {"_meta": {"name": "English"},
     "messages": {"Texte à traduire": "Text to translate", ...}}

Le menu de langues se construit tout seul avec les fichiers présents ; un texte absent d'un fichier (ou laissé vide) s'affiche
en français. Voir tools/i18n.py pour créer une langue ou lister ce qui reste à traduire.
"""
import json
import os
import threading

from markupsafe import Markup

DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "translations")
SOURCE_LANG = "fr"

_lock = threading.Lock()
_state = {"sig": None, "catalogs": {}, "names": {}}
_resolver = {"fn": None}


def N_(text):
    """Marque un texte à traduire sans le traduire tout de suite (constantes, listes) ; traduit plus tard avec tr()/_()."""
    return text


def _scan():
    try:
        files = sorted(f for f in os.listdir(DIR) if f.endswith(".json"))
    except OSError:
        files = []
    sig = []
    for f in files:
        try:
            sig.append((f, os.stat(os.path.join(DIR, f)).st_mtime_ns))
        except OSError:
            pass
    sig = tuple(sig)
    if sig == _state["sig"]:
        return
    with _lock:
        catalogs, names = {}, {}
        for f, _m in sig:
            code = f[:-5]
            try:
                with open(os.path.join(DIR, f), encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue                                 # fichier illisible : la langue n'est pas proposée
            msgs = data.get("messages") if isinstance(data, dict) else None
            if not isinstance(msgs, dict):
                continue
            catalogs[code] = {k: v for k, v in msgs.items() if isinstance(v, str) and v.strip()}
            names[code] = str((data.get("_meta") or {}).get("name") or code.upper())
        _state.update(sig=sig, catalogs=catalogs, names=names)


def languages():
    """[(code, nom)] des langues disponibles (une par fichier translations/*.json), triées par nom."""
    _scan()
    return sorted(_state["names"].items(), key=lambda kv: kv[1].lower())


def language_codes():
    return [c for c, _n in languages()]


def set_resolver(fn):
    """fn() -> code de la langue à utiliser pour la requête / le contexte en cours."""
    _resolver["fn"] = fn


def current_lang():
    codes = language_codes()
    lang = None
    if _resolver["fn"]:
        try:
            lang = _resolver["fn"]()
        except Exception:
            lang = None
    if lang in codes:
        return lang
    if SOURCE_LANG in codes or not codes:
        return SOURCE_LANG
    return codes[0]


def _lookup(text):
    _scan()
    return _state["catalogs"].get(current_lang(), {}).get(text) or text


def tr(text, **kw):
    """Texte traduit (str). Les valeurs {nom} sont insérées par str.format."""
    msg = _lookup(text)
    if not kw:
        return msg
    try:
        return msg.format(**kw)
    except (KeyError, IndexError, ValueError):
        try:
            return text.format(**kw)
        except (KeyError, IndexError, ValueError):
            return msg


def jtr(text, **kw):
    """Version gabarits : renvoie du HTML sûr (la phrase peut contenir <code>, <b>… ; les valeurs insérées sont échappées)."""
    msg = Markup(_lookup(text))
    if not kw:
        return msg
    try:
        return msg.format(**kw)
    except (KeyError, IndexError, ValueError):
        try:
            return Markup(text).format(**kw)
        except (KeyError, IndexError, ValueError):
            return msg
