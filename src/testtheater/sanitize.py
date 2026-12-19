"""Prompt-injection and control-character sanitization for untrusted source text."""

from __future__ import annotations

import unicodedata

MAX_SNIPPET_LENGTH = 200

# Characters explicitly stripped even outside Cf (C0/C1 controls except \t and \n, DEL).
_ALLOWED_CONTROLS = frozenset({"\n", "\t"})


def _is_forbidden_char(ch: str) -> bool:
    code = ord(ch)
    # C0 controls (except \n, \t), DEL, and C1 controls.
    if (code < 0x20 and ch not in _ALLOWED_CONTROLS) or 0x7F <= code <= 0x9F:
        return True
    # Zero-width, bidi override/isolate, BOM, soft hyphen, Arabic letter mark, Unicode tags.
    if unicodedata.category(ch) == "Cf":
        return True
    # Combining grapheme joiner and Mongolian vowel separator (Mn/Zs edge cases).
    return code in (0x034F, 0x180E)


def sanitize_text(text: str) -> str:
    """Strip control, zero-width, bidi override, and Unicode format characters."""
    normalized = text.replace("\r\n", "\n").replace("\r", "")
    return "".join(ch for ch in normalized if not _is_forbidden_char(ch))


def sanitize_snippet(text: str, max_length: int = MAX_SNIPPET_LENGTH) -> str:
    """Sanitize untrusted code snippet and cap length at ``max_length`` characters."""
    cleaned = sanitize_text(text).strip()
    if max_length <= 0:
        return ""
    if len(cleaned) <= max_length:
        return cleaned
    if max_length <= 3:
        return cleaned[:max_length]
    return cleaned[: max_length - 3] + "..."
