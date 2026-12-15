"""Local readiness checks. No device sessions, notification requests or test writes."""

import os
import re
from pathlib import Path

from . import archive, engine, notify, policy
from .compare import lines
from .crypto import Vault, load_key
from .inventory import AuditError


def check(args, *, devices=None) -> dict:
    results = []

    def record(item, message, status="ok"):
        results.append({"check": item, "status": status, "message": message})

    try:
        selected = engine.select_devices(args)
        if devices is not None and devices != selected:
            raise AuditError("The inventory changed. Check the setup again.")
    except AuditError as exc:
        record("Inventory", str(exc), "error")
        return _summary(results)
    record("Inventory", f"{len(selected)} devices selected")
    target = args.output.absolute()
    while not target.exists() and target != target.parent:
        target = target.parent
    metadata = args.output / ".nca"
    if not target.is_dir() or not os.access(target, os.W_OK | os.X_OK):
        record("Output", "Choose a writable local directory.", "error")
    elif (
        metadata.is_symlink()
        or (metadata / "history.sqlite3").is_symlink()
        or (
            metadata.exists()
            and (not metadata.is_dir() or (os.name == "posix" and metadata.stat().st_mode & 0o077))
        )
    ):
        record("Output", "The history directory must be private with no symbolic links.", "error")
    else:
        record("Output", "Directory or nearest parent appears writable.")

    key = None
    try:
        key = load_key(args.key_file)
        if key and args.allow_plaintext:
            raise AuditError("Choose key-based encryption or the plaintext override.")
        if key:
            Vault(key, "readiness")
            record("Storage", "Archive encryption available.")
        elif (args.live and not args.allow_plaintext) or args.replay_run or args.golden_run:
            raise AuditError("Select a valid archive key file.")
        else:
            record("Storage", "Backup and diff files will be plaintext.", "warning")
    except AuditError as exc:
        record("Storage", str(exc), "error")

    backup = args.mode == "backup" or getattr(args, "for_backup", False)
    rules = []
    if args.policy and not backup:
        try:
            rules, _ = policy.load(args.policy)
            record("Policy", f"{len(rules)} controls loaded.")
        except AuditError as exc:
            record("Policy", str(exc), "error")

    sources = []
    if not args.live:
        sources.append(("Capture", args.replay_run, args.offline))
    if not backup:
        sources.append(
            ("Baseline", args.golden_run, args.golden or args.inventory.parent / "golden")
        )
    for kind, run, path in sources:
        try:
            if run and not key:
                raise AuditError("A verified snapshot requires its key.")
            source = archive.verify(run, key) if run else path
        except (AuditError, OSError):
            record(kind, "Cannot verify archive. Check the key, files and run name.", "error")
            continue
        valid = 0
        for device in selected:
            try:
                data = engine._read(source, device.name, kind.lower())
                content = lines(data, device.platform)
            except (AuditError, OSError):
                record(device.name, f"{kind} is missing, unreadable or incomplete.", "error")
                continue
            valid += 1
            if kind == "Baseline" and rules:
                total, failed = policy.evaluate(rules, device.platform, content)
                if not total:
                    record(device.name, "No controls apply to this platform.", "warning")
                elif failed:
                    record(device.name, f"Approved file fails {len(failed)} controls.", "warning")
        record(
            kind,
            f"{valid} of {len(selected)} files passed format checks.",
            "ok" if valid == len(selected) else "error",
        )

    if args.live:
        _live(selected, args.known_hosts.expanduser(), record)
    for channel in set(args.notify):
        try:
            if channel == "webhook":
                notify.validate_endpoint(os.environ["NCA_WEBHOOK_URL"])
            elif not (
                os.environ["NCA_TELEGRAM_CHAT_ID"].strip()
                and re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", os.environ["NCA_TELEGRAM_TOKEN"])
            ):
                raise ValueError
        except (KeyError, ValueError):
            record(channel, "Check the destination environment variables.", "error")
        else:
            record(channel, "Settings present. Delivery was not attempted.")
    return _summary(results)


def _live(devices, known_hosts: Path, record):
    try:
        from paramiko import HostKeys

        if any(d.platform == "ios" for d in devices):
            from napalm import get_network_driver

            get_network_driver("ios")
        if any(d.platform == "vrp" for d in devices):
            from netmiko.huawei import HuaweiSSH

            if not HuaweiSSH:
                raise ImportError
        record("SSH drivers", "Selected drivers loaded.")
    except Exception:
        record("SSH drivers", "Install the live extra and check the selected drivers.", "error")
        return
    try:
        keys = HostKeys(str(known_hosts))
    except Exception:
        record("Host keys", "Cannot read the verified OpenSSH known_hosts file.", "error")
        keys = None
    ready = 0
    for device in devices:
        refs = [device.username_env, device.password_env, device.enable_env]
        missing = [ref for ref in refs if ref and not os.getenv(ref)]
        if missing:
            record(device.name, "Set environment variables " + ", ".join(missing), "error")
        host = device.host if device.port == 22 else f"[{device.host}]:{device.port}"
        try:
            trusted = keys is not None and bool(keys.lookup(host))
        except Exception:
            trusted = False
        if not trusted and keys is not None:
            record(device.name, "Missing host key for this host and port.", "error")
        if trusted and not missing:
            ready += 1
    record(
        "SSH inputs",
        f"{ready} of {len(devices)} have credentials and host key entries.",
        "ok" if ready == len(devices) else "error",
    )


def _summary(results):
    errors = sum(r["status"] == "error" for r in results)
    return {
        "checks": results,
        "errors": errors,
        "warnings": sum(r["status"] == "warning" for r in results),
        "exit_code": 2 if errors else 0,
    }


def format_checks(report):
    lines = [f"{r['status'].upper():7}  {r['check']}    {r['message']}" for r in report["checks"]]
    lines.append(f"{report['errors']} errors   {report['warnings']} warnings   Local checks only")
    return "\n".join(lines)
