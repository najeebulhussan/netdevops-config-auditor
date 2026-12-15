"""Immutable snapshots, legacy checksum verification and explicit local recovery."""

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .crypto import Vault
from .inventory import NAME, RESERVED, AuditError

ARTIFACT = re.compile(
    r"report\.(?:html|json)|(?:backups/[A-Za-z0-9_-]+\.cfg|diffs/[A-Za-z0-9_-]+\.diff)(?:\.enc)?"
)


def new_run(output: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run = output / f"{stamp}-{secrets.token_hex(8)}"
    run.mkdir(parents=True, mode=0o700)
    for folder in ("backups", "diffs"):
        (run / folder).mkdir(mode=0o700)
    return run


def write(path: Path, data: str | bytes) -> None:
    """Never expose partial files under the final filename."""
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(data.encode() if isinstance(data, str) else data)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def store(run: Path, relative: str, text: str, vault: Vault | None) -> str:
    data = text.encode()
    if vault:
        relative += ".enc"
        data = vault.encrypt(relative, data)
    write(run / relative, data)
    return relative


def _hashes(run: Path) -> dict[str, str]:
    files = {}
    if run.is_symlink() or not run.is_dir():
        raise AuditError("Expected a run directory.")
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
        with path.open("rb") as source:
            files[relative] = hashlib.file_digest(source, "sha256").hexdigest()
    if not {"report.json", "report.html"} <= files.keys():
        raise AuditError("Incomplete run.")
    return files


def seal(run: Path, vault: Vault | None = None) -> None:
    files = _hashes(run)
    if vault:
        files = {
            "files": files,
            "hmac_sha256": vault.mac(json.dumps(files, sort_keys=True).encode()),
        }
    write(run / "checksums.json", json.dumps(files, indent=2) + "\n")


@dataclass(frozen=True)
class Snapshot:
    run: Path
    files: dict[str, str]
    vault: Vault | None

    def read(self, relative: str) -> bytes:
        if self.vault:
            relative += ".enc"
        if relative not in self.files:
            raise AuditError("Selected file is absent from the verified run.")
        data = (self.run / relative).read_bytes()
        if hashlib.sha256(data).hexdigest() != self.files[relative]:
            raise AuditError("File changed after verification.")
        return self.vault.decrypt(relative, data) if self.vault else data


def verify(run: Path, key: bytes | None = None) -> Snapshot:
    actual = _hashes(run)
    try:
        manifest = json.loads((run / "checksums.json").read_bytes())
    except (ValueError, OSError, RecursionError) as exc:
        raise AuditError("Cannot read checksums.json.") from exc
    vault = None
    if isinstance(manifest, dict) and "hmac_sha256" in manifest:
        if not key:
            raise AuditError("This run requires its archive key.")
        vault = Vault(key, run.name)
        expected = vault.mac(json.dumps(actual, sort_keys=True).encode())
        tag = manifest["hmac_sha256"]
        if (
            not isinstance(tag, str)
            or not tag.isascii()
            or not hmac.compare_digest(tag, expected)
            or manifest.get("files") != actual
            or set(manifest) != {"files", "hmac_sha256"}
        ):
            raise AuditError("Manifest authentication failed. Check the files, run name and key.")
    elif key or any(path.endswith(".enc") for path in actual):
        raise AuditError(
            "Expected an authenticated manifest. Verify legacy plaintext without a key."
        )
    elif actual != manifest:
        raise AuditError("File list or SHA-256 mismatch.")
    return Snapshot(run, actual, vault)


def export(snapshot: Snapshot, name: str, destination: Path, diff: bool) -> None:
    if not NAME.fullmatch(name) or RESERVED.fullmatch(name):
        raise AuditError("Invalid device alias.")
    relative = f"diffs/{name}.diff" if diff else f"backups/{name}.cfg"
    data = snapshot.read(relative)
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise AuditError("Export destination exists. Choose a new file.") from exc
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
