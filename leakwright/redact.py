from __future__ import annotations

import re

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def redact(secret: str) -> str:
    """Mask a secret. At most a quarter of it, and never more than 8 characters, stays visible."""
    if not secret:
        return ""
    if len(secret) < 16:
        return "*" * len(secret)
    if "PRIVATE KEY" in secret or "\n" in secret or "\r" in secret:
        return "****[redacted]"
    if len(secret) > 80:
        return _clean_visible(secret[:4]) + "****[redacted]"
    if len(secret) < 32:
        return _clean_visible(secret[:4]) + "*" * (len(secret) - 4)
    return _clean_visible(secret[:4]) + "*" * (len(secret) - 8) + _clean_visible(secret[-4:])


def _clean_visible(value: str) -> str:
    return _CONTROL_RE.sub("\ufffd", value)
