"""Validate complete captures, then compare ordered lines. No global line sorting."""

import difflib
import re

from .inventory import AuditError

_IOS_NOISE = re.compile(
    r"^(?:Building configuration\.*|Current configuration\s*:\s*\d+ bytes"
    r"|! Last configuration change at .*|! NVRAM config last updated at .*)$"
)
_VRP_NOISE = re.compile(r"^!Last configuration was (?:updated|saved) at .*$")
_PAGER = re.compile(r"--+\s*more\s*--+", re.I)


def lines(text: str, platform: str) -> list[str]:
    """Keep leading spaces, duplicates, and banner contents intact."""
    if not isinstance(text, str) or "\0" in text or "\ufffd" in text or _PAGER.search(text):
        raise AuditError("invalid_capture")
    raw = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")
    terminator = "end" if platform == "ios" else "return"
    if raw[-1].strip() != terminator:
        raise AuditError("invalid_capture")
    noise = _IOS_NOISE if platform == "ios" else _VRP_NOISE
    result = []
    preamble = True
    for line in raw:
        if preamble:
            if noise.fullmatch(line) or (not result and not line):
                continue
            if line and not line.startswith(("!", "#")):
                preamble = False
        result.append(line)
    if not any(
        line.strip() and not line.startswith(("!", "#", "%", "Error:")) for line in result[:-1]
    ):
        raise AuditError("invalid_capture")
    return result


def compare(name: str, golden: list[str], running: list[str]) -> tuple[str, int, int]:
    patch = list(
        difflib.unified_diff(
            golden,
            running,
            fromfile=f"golden/{name}.cfg",
            tofile=f"running/{name}.cfg",
            lineterm="",
        )
    )
    if not patch:
        return "", 0, 0
    return (
        "\n".join(patch) + "\n",
        sum(line.startswith("+") for line in patch[2:]),
        sum(line.startswith("-") for line in patch[2:]),
    )
