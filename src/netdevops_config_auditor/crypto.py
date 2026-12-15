"""Authenticated artifacts with separate per-run encryption and authentication keys."""

import base64
import binascii
import hashlib
import hmac
import os
import secrets
import stat
from pathlib import Path

from .inventory import AuditError

MAGIC = b"NCA\x02"


def create_key(path: Path) -> None:
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise AuditError("Key already exists. Choose a new file.") from exc
    with os.fdopen(fd, "wb") as stream:
        stream.write(base64.b64encode(secrets.token_bytes(32)) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def load_key(path: Path | None) -> bytes | None:
    if path is None:
        return None
    try:
        if path.is_symlink() or not path.is_file():
            raise AuditError("Expected a regular key file.")
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise AuditError("Restrict key permissions to the owner (chmod 600).")
        key = base64.b64decode(path.read_bytes().strip(), validate=True)
    except (OSError, binascii.Error) as exc:
        raise AuditError("Cannot load the archive key.") from exc
    if len(key) != 32:
        raise AuditError("Expected a 32-byte base64 archive key.")
    return key


class Vault:
    def __init__(self, key: bytes, run_id: str):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        except ImportError as exc:
            raise AuditError("Install the secure or live extra for encrypted runs.") from exc
        self.context = MAGIC + run_id.encode() + b"\0"
        material = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=self.context).derive(
            key
        )
        self.cipher = AESGCM(material[:32])
        self.mac_key = material[32:]

    def mac(self, data: bytes) -> str:
        return hmac.new(self.mac_key, data, hashlib.sha256).hexdigest()

    def encrypt(self, relative: str, data: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return MAGIC + nonce + self.cipher.encrypt(nonce, data, self.context + relative.encode())

    def decrypt(self, relative: str, data: bytes) -> bytes:
        from cryptography.exceptions import InvalidTag

        if not data.startswith(MAGIC) or len(data) < 32:
            raise AuditError("Invalid encrypted file.")
        try:
            return self.cipher.decrypt(data[4:16], data[16:], self.context + relative.encode())
        except InvalidTag as exc:
            raise AuditError("File authentication failed.") from exc
