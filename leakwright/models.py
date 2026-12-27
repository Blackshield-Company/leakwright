from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: str
    regex: object
    severity: str = "medium"
    entropy: float | None = None
    secret_group: int = 0
    keywords: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()
    mixed: bool = False
    skip_placeholders: bool = False


@dataclass(frozen=True)
class Finding:
    rule_id: str
    description: str
    severity: str
    path: str
    line: int
    column: int
    end_line: int
    end_column: int
    secret: str
    commit: str | None = None

    def identity(self) -> tuple:
        return (
            self.commit or "",
            self.path,
            self.line,
            self.column,
            self.end_line,
            self.end_column,
            self.rule_id,
            self.secret,
        )

    def __repr__(self) -> str:
        return (
            f"Finding(rule_id={self.rule_id!r}, path={self.path!r}, "
            f"line={self.line}, column={self.column}, commit={self.commit!r})"
        )


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    files_scanned: int = 0
