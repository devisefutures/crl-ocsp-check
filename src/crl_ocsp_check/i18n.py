# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""Minimal translation layer.

Source strings are English and double as keys. ``set_lang("pt")`` loads the
Portuguese (pt-PT) catalogues; a missing entry falls back to the English text.
Use ``_("text {x}", x=1)``: ``str.format`` is applied only when kwargs are given,
so literal braces in text without kwargs are safe.
"""
from __future__ import annotations

_lang = "en"
_cat: dict[str, str] = {}


def set_lang(lang: str) -> None:
    global _lang, _cat
    _lang = lang
    _cat = {}
    if lang == "pt":
        from . import pt_cli, pt_report
        _cat = {**pt_cli.PT, **pt_report.PT}


def get_lang() -> str:
    return _lang


def _(text: str, **kw) -> str:
    msg = _cat.get(text, text)
    return msg.format(**kw) if kw else msg


def nf(v, dec: int = 0) -> str:
    """Format a number for display: 1,234.5 (en) or 1 234,5 (pt-PT, non-breaking space)."""
    s = f"{v:,.{dec}f}"
    return s.translate({ord(","): "\u00a0", ord("."): ","}) if _lang == "pt" else s


def loc(s: str) -> str:
    """Localise the separators of a string that is a plain number (pt-PT: 1 234,5)."""
    return s.translate({ord(","): "\u00a0", ord("."): ","}) if _lang == "pt" else s
