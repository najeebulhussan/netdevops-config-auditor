"""Collect independently, preserve inventory order, and report partial failures."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import archive, notify, report
from .collect import collect
from .compare import compare, lines
from .inventory import AuditError, Device, inventory


@dataclass(frozen=True)
class Settings:
    mode: str
    offline: Path | None
    golden: Path
    known_hosts: Path
    timeout: int
    run: Path


def _read(path: Path, kind: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise AuditError(f"missing_{kind}")
    try:
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise AuditError(f"unreadable_{kind}") from exc


def _device(device: Device, config: Settings) -> dict:
    name = device.name
    result = dict(
        name=name,
        platform=device.platform,
        status="error",
        error=None,
        added=0,
        removed=0,
        backup=None,
        diff=None,
        baseline_sha256=None,
    )
    try:
        if config.offline is None:
            text = collect(device, config.known_hosts, config.timeout)
        else:
            text = _read(config.offline / f"{name}.cfg", "capture")
        current = lines(text, device.platform)
        backup = f"backups/{name}.cfg"
        archive.write(config.run / backup, text)
        result["backup"] = backup
        if config.mode == "backup":
            result["status"] = "backed_up"
            return result

        baseline = _read(config.golden / f"{name}.cfg", "baseline")
        result["baseline_sha256"] = hashlib.sha256(baseline.encode()).hexdigest()
        try:
            expected = lines(baseline, device.platform)
        except AuditError as exc:
            raise AuditError("invalid_baseline") from exc
        patch, added, removed = compare(name, expected, current)
        if patch:
            diff = f"diffs/{name}.diff"
            archive.write(config.run / diff, patch)
            result.update(status="drift", added=added, removed=removed, diff=diff)
        else:
            result["status"] = "compliant"
    except AuditError as exc:
        result["error"] = str(exc)
    except OSError:
        result["error"] = "storage_error"
    return result


def run(args) -> dict:
    devices = inventory(args.inventory)
    start = datetime.now(UTC).isoformat(timespec="seconds")
    directory = archive.new_run(args.output)
    config = Settings(
        args.mode,
        args.offline,
        args.golden or args.inventory.parent / "golden",
        args.known_hosts.expanduser(),
        args.timeout,
        directory,
    )
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda device: _device(device, config), devices))
    counts = {
        status: sum(row["status"] == status for row in results)
        for status in ("compliant", "backed_up", "drift", "error")
    }
    summary = dict(
        schema_version=1,
        run_id=directory.name,
        started_at=start,
        source="offline" if args.offline else "live",
        mode=args.mode,
        directory=str(directory),
        counts=counts,
        devices=results,
    )
    summary["notifications"] = notify.send(summary, args.notify)
    failed = counts["error"] or "failed" in summary["notifications"].values()
    summary["exit_code"] = 2 if failed else int(counts["drift"] > 0)
    archive.write(directory / "report.json", json.dumps(summary, indent=2) + "\n")
    archive.write(directory / "report.html", report.html(summary))
    archive.seal(directory)
    return summary
