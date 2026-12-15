"""Deterministic line controls. A golden configuration can itself violate policy."""

import hashlib
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .inventory import NAME, AuditError

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Rule:
    id: str
    platform: str
    severity: str
    action: str
    match: str
    value: str

    def passes(self, lines: set[str]) -> bool:
        found = self.value in lines
        if self.match == "prefix" and not found:
            found = any(line.startswith(self.value + " ") for line in lines)
        return found == (self.action == "require")


def load(path: Path | None) -> tuple[list[Rule], str | None]:
    if path is None:
        return [], None
    try:
        raw = path.read_bytes()
        parsed = tomllib.loads(raw.decode())
        entries = parsed["rules"]
        if set(parsed) != {"rules"} or not isinstance(entries, list) or not entries:
            raise ValueError
        rules = [Rule(**item) for item in entries]
    except (OSError, KeyError, ValueError, TypeError, RecursionError) as exc:
        raise AuditError("Cannot read policy. Check [[rules]] fields and TOML syntax.") from exc
    seen = set()
    for index, rule in enumerate(rules, 1):
        if (
            not isinstance(rule.id, str)
            or not NAME.fullmatch(rule.id)
            or rule.id in seen
            or rule.severity not in SEVERITIES
            or rule.action not in ("require", "forbid")
            or rule.match not in ("exact", "prefix")
            or rule.platform not in ("ios", "vrp", "all")
            or not isinstance(rule.value, str)
            or not rule.value.strip()
            or rule.value != rule.value.strip()
            or len(rule.value.splitlines()) != 1
        ):
            raise AuditError(f"Invalid or duplicate policy rule #{index}.")
        seen.add(rule.id)
    return rules, hashlib.sha256(raw).hexdigest()


def evaluate(rules: list[Rule], platform: str, lines: list[str]) -> tuple[int, list[dict]]:
    applicable = [rule for rule in rules if rule.platform in (platform, "all")]
    stripped = {line.strip() for line in lines}
    failures = [
        {"id": rule.id, "severity": rule.severity}
        for rule in applicable
        if not rule.passes(stripped)
    ]
    failures.sort(key=lambda row: SEVERITIES.index(row["severity"]))
    return len(applicable), failures
