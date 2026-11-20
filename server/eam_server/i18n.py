"""Tiny i18n: JSON dictionaries in locales/, English fallback."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

from fastapi import Request

LANGS = {"en": "English", "zh": "中文"}
_DIR = Path(__file__).parent / "locales"


@cache
def catalog(lang: str) -> dict[str, str]:
    return json.loads((_DIR / f"{lang}.json").read_text(encoding="utf-8"))


def translate(lang: str, key: str, **kw) -> str:
    text = catalog(lang).get(key) or catalog("en").get(key) or key
    return text.format(**kw) if kw else text


def pick_lang(request: Request) -> str:
    lang = request.session.get("lang") or request.cookies.get("lang")
    if lang in LANGS:
        return lang
    accept = request.headers.get("accept-language", "").lower()
    return "zh" if accept.startswith("zh") else "en"
