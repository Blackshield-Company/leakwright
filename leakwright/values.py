from __future__ import annotations

import math
import re

from leakwright.entropy import shannon_entropy

FULL_LENGTH = 20
_HEX = re.compile(r"[0-9a-fA-F]{16,}")

_PLACEHOLDER_WORDS = re.compile(
    r"(?i)example|change[-_ ]?me|placeholder|dummy|redacted|x{4,}|\*{3,}|\.{3}"
    r"|(?:^|[^a-z])(?:your|insert|replace|enter)[-_ ]"
)
_TEMPLATE = re.compile(r"\$\{|\{\{|\{[A-Za-z_][A-Za-z0-9_.[\]]*\}|\$\(|%\(|^\$[A-Za-z_]|^%[A-Za-z_]+%$|^<.*>$")
_PLAIN_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_CODE_REFERENCE = re.compile(r"[A-Za-z_][A-Za-z_]*(?:(?:\.|::|->)[A-Za-z_]+)+(?:[(\[].*)?")
_WORDS = re.compile(r"[A-Za-z]+[.,:;!?]?(?:[-_ /.]+[A-Za-z]+[.,:;!?]?)+")
# Four or more plain lowercase words are a passphrase, unless they read like a sentence.
_PASSPHRASE = re.compile(r"[a-z]+(?: [a-z]+){3,}")
_SENTENCE_WORDS = {
    "a", "an", "and", "are", "at", "be", "can", "cannot", "do", "does", "enter", "for", "from", "has", "have",
    "if", "in", "invalid", "is", "it", "missing", "must", "no", "not", "of", "on", "or", "password", "please",
    "required", "secret", "set", "should", "the", "this", "to", "token", "use", "was", "with", "you", "your",
}
_URL_PASSWORDS = {"password", "passwd", "pass", "pwd", "secret", "token", "user", "username"}


def is_placeholder(value: str) -> bool:
    """True for templates, code references, URLs and plain words, which are not secrets."""
    if _PLACEHOLDER_WORDS.search(value) or _TEMPLATE.search(value):
        return True
    if _PLAIN_URL.match(value) or _CODE_REFERENCE.fullmatch(value):
        return True
    if _PASSPHRASE.fullmatch(value) and not _SENTENCE_WORDS.intersection(value.split()):
        return False
    # A run of capitals inside a word ("xKqT-pLmZ") looks generated, not written.
    return bool(_WORDS.fullmatch(value)) and not re.search(r"[a-z][A-Z]", value)


def is_url_placeholder(value: str) -> bool:
    return is_placeholder(value) or value.lower() in _URL_PASSWORDS or value.startswith("$")


def is_mixed(value: str) -> bool:
    """True when the value has letters plus a digit or a symbol that names do not use."""
    has_letter = any(char.isalpha() for char in value)
    return has_letter and any(not char.isalpha() and char not in "_-./:" for char in value)


def is_random_enough(value: str, threshold: float) -> bool:
    """Shannon entropy check. Short values and hex cannot reach the full score, so their bar is lower."""
    adjusted = threshold
    if 1 < len(value) < FULL_LENGTH:
        adjusted *= math.log2(len(value)) / math.log2(FULL_LENGTH)
    if _HEX.fullmatch(value):
        adjusted *= 0.8
    return shannon_entropy(value) >= adjusted
