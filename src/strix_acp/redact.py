"""Mask credentials before text leaves the adapter: worker stderr, error messages, logs."""

from __future__ import annotations

import re
from collections.abc import Iterable

REDACTED = "[redacted]"

# Environment variables whose values are always secrets when present.
SECRET_ENV_RE = re.compile(r"(?i)(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$")

_PATTERNS = (
    # key=value / "key": "value" pairs with a secret-looking name
    re.compile(
        r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd)"
        r"[\"']?\s*[:=]\s*[\"']?)([^\s\"',;&}]{4,})"
    ),
    # Authorization headers
    re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})"),
    # URL userinfo passwords
    re.compile(r"(\b[a-z][a-z0-9+.-]*://[^/\s:@]*:)([^/\s@]+)(@)"),
)
_TOKEN_SHAPES = re.compile(
    r"\b(?:sk-(?:[A-Za-z0-9]+-)*[A-Za-z0-9_]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)


def secret_values(env: dict[str, str] | None = None, extra: Iterable[str] = ()) -> list[str]:
    """Known secret values: those passed in, plus secret-named variables of ``env``."""
    values = {v for v in extra if v}
    for name, value in (env or {}).items():
        if value and SECRET_ENV_RE.search(name):
            values.add(value)
    # Short values would mask ordinary words; longest first so overlaps mask fully.
    return sorted((v for v in values if len(v) >= 6), key=len, reverse=True)


def redact(text: str, secrets: Iterable[str] = ()) -> str:
    """Replace known secret values and credential-shaped substrings with ``[redacted]``."""
    if not text:
        return text
    for value in secrets:
        text = text.replace(value, REDACTED)
    for pattern in _PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + REDACTED + (m.group(3) if m.lastindex == 3 else ""), text)
    return _TOKEN_SHAPES.sub(REDACTED, text)
