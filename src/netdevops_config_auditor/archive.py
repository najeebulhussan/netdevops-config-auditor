"""Local run directories. A checksums file is written only after all outputs are complete."""

import hashlib
import json
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from .inventory import AuditError

ARTIFACT = re.compile(
    r"report\.(?:html|json)|(?:backups/[A-Za-z0-9_-]+\.cfg|diffs/[A-Za-z0-9_-]+\.diff)"
)


def new_run(output: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run = output / f"{stamp}-{secrets.token_hex(5)}"
    run.mkdir(parents=True, mode=0o700)
    for folder in ("backups", "diffs"):
        (run / folder).mkdir(mode=0o700)
    return run


def write(path: Path, text: str) -> None:
    """Never leave a partially written backup at its final path."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(text.encode("utf-8"))
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(path)


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _hashes(run: Path) -> dict[str, str]:
    files = {}
    for path in sorted(run.rglob("*")):
        relative = path.relative_to(run).as_posix()
        if path.is_symlink():
            raise AuditError("Unexpected symlink in archive.")
        if relative in ("backups", "diffs") and path.is_dir():
            continue
        if relative == "checksums.json" and path.is_file():
            continue
        if not ARTIFACT.fullmatch(relative) or not path.is_file():
            raise AuditError("Unexpected archive entry.")
        files[relative] = checksum(path)
    if not {"report.json", "report.html"} <= files.keys():
        raise AuditError("Incomplete run.")
    return files


def seal(run: Path) -> None:
    write(run / "checksums.json", json.dumps(_hashes(run), indent=2) + "\n")


def verify(run: Path) -> None:
    if run.is_symlink() or not run.is_dir():
        raise AuditError("Expected a run directory.")
    actual = _hashes(run)
    manifest = run / "checksums.json"
    try:
        expected = json.loads(manifest.read_bytes())
    except (ValueError, OSError, RecursionError) as exc:
        raise AuditError("Cannot read checksums.json.") from exc
    if actual != expected:
        raise AuditError("File list or SHA-256 mismatch.")
