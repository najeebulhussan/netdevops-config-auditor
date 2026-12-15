"""Orchestrate one run. Collect in parallel, journal results in inventory order."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

from . import archive, history, notify, policy, report
from .collect import collect
from .compare import compare, lines
from .crypto import Vault, load_key
from .inventory import AuditError, Device, inventory

Source = Path | archive.Snapshot


@dataclass(frozen=True)
class Settings:
    mode: str
    offline: Source | None
    golden: Source
    known_hosts: Path
    timeout: int
    run: Path
    vault: Vault | None
    rules: list[policy.Rule]


def _read(source: Source, name: str, kind: str) -> str:
    try:
        if isinstance(source, archive.Snapshot):
            return source.read(f"backups/{name}.cfg").decode()
        path = source / f"{name}.cfg"
        if path.is_symlink() or not path.is_file():
            raise AuditError(f"missing_{kind}")
        return path.read_bytes().decode()
    except (OSError, UnicodeError) as exc:
        raise AuditError(f"unreadable_{kind}") from exc


def _device(device: Device, config: Settings) -> dict:
    started = monotonic()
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
        checks=0,
        violations=[],
    )
    patch = ""
    try:
        if config.offline is None:
            text = collect(device, config.known_hosts, config.timeout)
        else:
            text = _read(config.offline, name, "capture")
        current = lines(text, device.platform)
        result["backup"] = archive.store(config.run, f"backups/{name}.cfg", text, config.vault)
        if config.mode == "backup":
            result["status"] = "backed_up"
        else:
            result["checks"], result["violations"] = policy.evaluate(
                config.rules, device.platform, current
            )
            baseline = _read(config.golden, name, "baseline")
            result["baseline_sha256"] = hashlib.sha256(baseline.encode()).hexdigest()
            try:
                expected = lines(baseline, device.platform)
            except AuditError as exc:
                raise AuditError("invalid_baseline") from exc
            patch, added, removed = compare(name, expected, current)
            if patch:
                diff = archive.store(config.run, f"diffs/{name}.diff", patch, config.vault)
                result.update(status="drift", added=added, removed=removed, diff=diff)
            else:
                result["status"] = "violation" if result["violations"] else "compliant"
    except AuditError as exc:
        result["error"] = str(exc)
    except OSError:
        result["error"] = "storage_error"
    result["elapsed_ms"] = round((monotonic() - started) * 1000)
    result["_fingerprint"] = (
        history.digest(result["error"], patch, result["violations"])
        if result["status"] in history.ISSUES
        else None
    )
    return result


def select_devices(args) -> list[Device]:
    devices = inventory(args.inventory)
    if args.device:
        selected = set(args.device)
        devices = [d for d in devices if d.name in selected]
        if len(devices) != len(selected):
            raise AuditError("Unknown --device alias. Check the inventory.")
    return devices


def run(args, progress=None, *, approved_devices=None) -> dict:
    devices = select_devices(args)
    if approved_devices is not None and devices != approved_devices:
        raise AuditError("The inventory changed after review. Check the setup again.")
    key = load_key(args.key_file)
    if key and args.allow_plaintext:
        raise AuditError("Choose a key or --allow-plaintext, never both.")
    if args.live and not (key or args.allow_plaintext):
        raise AuditError("Live runs require --key-file or explicit --allow-plaintext.")
    if (args.replay_run or args.golden_run) and not key:
        raise AuditError("Archived replay and baseline selection require a key.")
    rules, policy_sha = policy.load(args.policy)
    offline = archive.verify(args.replay_run, key) if args.replay_run else args.offline
    golden = (
        archive.verify(args.golden_run, key)
        if args.golden_run
        else (args.golden or args.inventory.parent / "golden")
    )
    with history.transaction(args.output) as ledger:
        start = datetime.now(UTC).isoformat(timespec="seconds")
        directory = archive.new_run(args.output)
        vault = Vault(key, directory.name) if key else None
        config = Settings(
            args.mode,
            offline,
            golden,
            args.known_hosts.expanduser(),
            args.timeout,
            directory,
            vault,
            rules,
        )
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            jobs = {pool.submit(_device, device, config): device.name for device in devices}
            completed = {}
            for job in as_completed(jobs):
                name = jobs[job]
                completed[name] = job.result()
                if progress:
                    progress(len(completed), len(jobs), name)
            results = [completed[device.name] for device in devices]
        counts = {
            status: sum(row["status"] == status for row in results)
            for status in ("compliant", "backed_up", "drift", "violation", "error")
        }
        summary = dict(
            schema_version=2,
            run_id=directory.name,
            started_at=start,
            source="live" if args.live else "offline",
            mode=args.mode,
            directory=str(directory),
            counts=counts,
            devices=results,
            encrypted=bool(vault),
            policy_sha256=policy_sha,
            golden_run=args.golden_run.name if args.golden_run else None,
            replay_run=args.replay_run.name if args.replay_run else None,
            policy_checks=sum(row["checks"] for row in results),
            policy_failures=sum(len(row["violations"]) for row in results),
        )
        for device, row in zip(devices, results, strict=True):
            # A backup, replay or unrelated inventory must never resolve a live finding.
            scope = history.digest(
                str(args.inventory.resolve()),
                args.mode,
                summary["source"],
                device.platform,
                device.host,
                device.port,
                str(args.policy.resolve()) if args.policy else None,
            )
            ledger.observe(summary, row, scope)
        summary["notifications"] = notify.send(summary, args.notify, ledger, args.remind_hours)
        failed = counts["error"] or "failed" in summary["notifications"].values()
        summary["exit_code"] = 2 if failed else int(counts["drift"] + counts["violation"] > 0)
        archive.write(directory / "report.json", json.dumps(summary, indent=2) + "\n")
        archive.write(directory / "report.html", report.html(summary))
        archive.seal(directory, vault)
        return summary
