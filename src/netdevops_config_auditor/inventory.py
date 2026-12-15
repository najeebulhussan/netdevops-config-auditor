"""A deliberately small inventory format. No inline credentials or arbitrary commands."""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RESERVED = re.compile(r"con|prn|aux|nul|(?:com|lpt)[0-9]", re.I)


class AuditError(Exception):
    """An operator-safe message, never raw exception text from a driver or parser."""


@dataclass(frozen=True)
class Device:
    name: str
    platform: str
    host: str
    port: int = 22
    username_env: str = "NCA_USERNAME"
    password_env: str = "NCA_PASSWORD"
    enable_env: str | None = None


def inventory(path: Path) -> list[Device]:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, ValueError, RecursionError) as exc:
        raise AuditError("Cannot read inventory. Check TOML syntax and file access.") from exc
    return validate(data)


def validate(data: dict) -> list[Device]:
    if set(data) != {"devices"} or not isinstance(data["devices"], list) or not data["devices"]:
        raise AuditError("Expected a non-empty list of [[devices]] entries.")
    names = set()
    devices = []
    for index, row in enumerate(data["devices"], 1):
        prefix = f"Device #{index}"
        try:
            device = Device(**row)
        except TypeError as exc:
            raise AuditError(f"{prefix} has missing or unknown fields.") from exc
        name = device.name
        if not isinstance(name, str) or not NAME.fullmatch(name) or RESERVED.fullmatch(name):
            raise AuditError(f"{prefix} has an invalid name.")
        if name.casefold() in names:
            raise AuditError(f"{prefix} has a duplicate name.")
        names.add(name.casefold())
        if device.platform not in ("ios", "vrp"):
            raise AuditError(f"{prefix} requires platform ios or vrp.")
        if not isinstance(device.host, str) or not re.fullmatch(
            r"[A-Za-z0-9:._-]{1,253}", device.host
        ):
            raise AuditError(f"{prefix} requires a hostname or IP address.")
        if type(device.port) is not int or not 1 <= device.port <= 65535:
            raise AuditError(f"{prefix} requires a port between 1 and 65535.")
        refs = [device.username_env, device.password_env]
        if device.enable_env is not None:
            if device.platform != "ios":
                raise AuditError(f"{prefix} only supports enable_env on IOS.")
            refs.append(device.enable_env)
        if not all(isinstance(ref, str) and ENV.fullmatch(ref) for ref in refs):
            raise AuditError(f"{prefix} requires valid environment variable names.")
        devices.append(device)
    return devices
