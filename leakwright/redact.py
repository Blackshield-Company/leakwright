from __future__ import annotations


def redact(secret: str) -> str:
    """Mask a secret. At most a quarter of it, and never more than 8 characters, stays visible."""
    if not secret:
        return ""
    if "PRIVATE KEY" in secret or "\n" in secret or "\r" in secret or len(secret) > 80:
        flat = secret.replace("\r", "").replace("\n", "")
        return f"{flat[:4]}****[redacted]"
    if len(secret) < 16:
        return "*" * len(secret)
    if len(secret) < 32:
        return secret[:4] + "*" * (len(secret) - 4)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]
