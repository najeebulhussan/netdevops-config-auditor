"""The operator desktop consumes verified data, never active content in a run directory."""

import csv
import hashlib
import io
import json
import re
from pathlib import Path

from .. import archive, crypto
from ..inventory import NAME, RESERVED, AuditError, validate
from ..report import LABELS

COLUMNS = ("name", "platform", "host", "port", "username_env", "password_env", "enable_env")


def serialize(rows: list[list[str]]) -> str:
    data = []
    for index, cells in enumerate(rows, 1):
        item = dict(zip(COLUMNS, (s.strip() for s in cells), strict=True))
        try:
            item["port"] = int(item["port"] or "22")
        except ValueError as exc:
            raise AuditError(f"Device #{index} needs a numeric port.") from exc
        data.append({k: v for k, v in item.items() if v != ""})
    validate({"devices": data})
    return "\n".join(
        "[[devices]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in d.items()) for d in data
    )


def read_run(directory: Path, key_file: Path | None):
    snapshot = archive.verify(directory, crypto.load_key(key_file))
    content = (directory / "report.json").read_bytes()
    if hashlib.sha256(content).hexdigest() != snapshot.files["report.json"]:
        raise AuditError("Report changed while opening.")
    try:
        data = json.loads(content)
        if data["schema_version"] not in (1, 2) or data["mode"] not in ("backup", "audit"):
            raise ValueError
        if data["source"] not in ("live", "offline") or data["run_id"] != directory.name:
            raise ValueError
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{10,16}", directory.name):
            raise ValueError
        if bool(data.get("encrypted")) != bool(snapshot.vault) or not data["devices"]:
            raise ValueError
        seen = set()
        for r in data["devices"]:
            name = r["name"]
            if not NAME.fullmatch(name) or RESERVED.fullmatch(name) or name.casefold() in seen:
                raise ValueError
            seen.add(name.casefold())
            if r["status"] not in LABELS or r["platform"] not in ("ios", "vrp"):
                raise ValueError
            if any(type(r[k]) is not int or r[k] < 0 for k in ("added", "removed")):
                raise ValueError
            if r.setdefault("transition", "clear") not in (
                "new",
                "changed",
                "resolved",
                "ongoing",
                "clear",
            ):
                raise ValueError
            if not all(s in LABELS for s in r.setdefault("trail", [r["status"]])):
                raise ValueError
            if r["error"] is not None and not isinstance(r["error"], str):
                raise ValueError
            for v in r.setdefault("violations", []):
                if not NAME.fullmatch(v["id"]) or v["severity"] not in (
                    "critical",
                    "high",
                    "medium",
                    "low",
                ):
                    raise ValueError
            for field, expected in (
                ("backup", f"backups/{name}.cfg"),
                ("diff", f"diffs/{name}.diff"),
            ):
                if snapshot.vault:
                    expected += ".enc"
                if r[field] is not None and (
                    r[field] != expected or expected not in snapshot.files
                ):
                    raise ValueError
        if not isinstance(data["started_at"], str) or not isinstance(
            data.get("notifications"), dict
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise AuditError("Unsupported or malformed audit report.") from exc
    return snapshot, data


def csv_report(rows) -> str:
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(["Device", "OS", "Status", "Incident", "Added", "Removed", "Failed checks"])
    for r in rows:
        writer.writerow(
            [
                r["name"],
                r["platform"],
                r["status"],
                r["transition"],
                r["added"],
                r["removed"],
                len(r["violations"]),
            ]
        )
    return stream.getvalue()
