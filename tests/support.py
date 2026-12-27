from __future__ import annotations

import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def aws_access_key_id() -> str:
    return ("AK" + "IA") + ("FA" + "KE") * 4


def aws_secret_access_key() -> str:
    return ("FA" + "KE") * 10


def github_token() -> str:
    return ("gh" + "p_") + ("FA" + "KE") * 9


def github_fine_grained() -> str:
    return ("github_" + "pat_") + ("FA" + "KE") * 20 + "XX"


def slack_token() -> str:
    return ("xo" + "xb-") + "0000000000-" + "1111111111-" + ("FA" + "KE") * 6


def private_key() -> str:
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end = "-----END " + "RSA PRIVATE KEY-----"
    body = "FAKE" + "KEY" + "DATA" + "ONLY"
    return begin + "\n" + body + "\n" + end


def openssh_header() -> str:
    return "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def pkcs8_header() -> str:
    return "-----BEGIN " + "PRIVATE KEY-----"


def jwt() -> str:
    head = ("ey" + "J") + "FAKEHEADER"
    middle = "FAKE" + "PAYLOADX"
    tail = "FAKE" + "SIGNATURE"
    return head + "." + middle + "." + tail


def stripe_live() -> str:
    return ("sk_" + "live_") + ("FA" + "KE") * 6


def stripe_restricted() -> str:
    return ("rk_" + "live_") + ("FA" + "KE") * 6


def stripe_test() -> str:
    return ("sk_" + "test_") + ("FA" + "KE") * 6


def discord_token() -> str:
    first = "M" + ("FA" + "KE") * 5 + "XXX"
    second = "NOT" + "REA"
    third = "X" * 27
    return first + "." + second + "." + third


def discord_mfa() -> str:
    return ("mf" + "a.") + ("FA" + "KE") * 8


def high_entropy_value() -> str:
    parts = ["aB3", "xY9", "qR7", "mN2", "kL8", "pQ4", "wZ6", "tV5"]
    return "".join(parts)


def low_entropy_value() -> str:
    return "pass" + "word" + "pass" + "word"


def all_secrets() -> list[str]:
    return [
        aws_access_key_id(),
        aws_secret_access_key(),
        github_token(),
        github_fine_grained(),
        slack_token(),
        private_key(),
        openssh_header(),
        pkcs8_header(),
        jwt(),
        stripe_live(),
        stripe_restricted(),
        stripe_test(),
        discord_token(),
        discord_mfa(),
        high_entropy_value(),
        low_entropy_value(),
    ]


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = [
        "git",
        "-c",
        "user.name=Test User",
        "-c",
        "user.email=dev@example.com",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "init.defaultBranch=main",
        *args,
    ]
    return subprocess.run(
        cmd,
        cwd=repo,
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
