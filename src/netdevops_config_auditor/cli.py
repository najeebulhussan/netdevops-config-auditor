"""CLI boundary. Neither exceptions from devices nor configuration text belong on stdout."""

import argparse
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path

from . import __version__, archive, crypto, demo, doctor, engine, history, report
from .inventory import AuditError


def _bounded(maximum: int):
    def parse(text: str) -> int:
        number = int(text)
        if not 1 <= number <= maximum:
            raise argparse.ArgumentTypeError(f"choose a value from 1 to {maximum}")
        return number

    return parse


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="net-audit", description="Cisco IOS and Huawei VRP configuration auditor"
    )
    root.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    key = argparse.ArgumentParser(add_help=False)
    key.add_argument(
        "--key-file",
        type=Path,
        default=os.environ.get("NCA_KEY_FILE"),
        help="Private archive key file (or NCA_KEY_FILE)",
    )
    subs = root.add_subparsers(dest="mode", required=True)
    for mode, help_text in (
        ("doctor", "Check local readiness without SSH, writes or alert delivery"),
        ("backup", "Collect without a baseline"),
        ("audit", "Back up and compare with golden files"),
    ):
        cmd = subs.add_parser(mode, help=help_text, parents=[key], allow_abbrev=False)
        cmd.add_argument("-i", "--inventory", required=True, type=Path, help="TOML inventory")
        source = cmd.add_mutually_exclusive_group(required=True)
        source.add_argument(
            "--offline", type=Path, metavar="DIR", help="Read <device>.cfg files instead of SSH"
        )
        source.add_argument(
            "--live", action="store_true", help="Connect to authorized devices over SSH"
        )
        source.add_argument("--replay-run", type=Path, help="Read a verified encrypted run")
        cmd.add_argument(
            "--allow-plaintext",
            action="store_true",
            help="Explicitly permit plaintext live backups",
        )
        cmd.add_argument(
            "--device", action="append", help="Limit to a device alias. Repeat to select more."
        )
        cmd.add_argument(
            "--remind-hours",
            type=_bounded(8760),
            default=24,
            help="Repeat unchanged alerts after this interval (default 24)",
        )
        if mode == "doctor":
            cmd.add_argument(
                "--for-backup", action="store_true", help="Skip golden baseline checks"
            )
        if mode != "backup":
            cmd.add_argument("--policy", type=Path, help="TOML policy controls")
            golden = cmd.add_mutually_exclusive_group()
            golden.add_argument("--golden-run", type=Path, help="Explicitly approved encrypted run")
            golden.add_argument(
                "--golden", type=Path, help="Baseline directory (default: golden next to inventory)"
            )
        else:
            cmd.set_defaults(golden=None, golden_run=None, policy=None)
        cmd.add_argument(
            "-o", "--output", type=Path, default=Path("runs"), help="Base directory for new runs"
        )
        cmd.add_argument(
            "--known-hosts",
            type=Path,
            default=Path("~/.ssh/known_hosts"),
            help="Verified OpenSSH host keys",
        )
        cmd.add_argument(
            "--workers", type=_bounded(32), default=4, help="Parallel devices (default 4, max 32)"
        )
        cmd.add_argument(
            "--timeout",
            type=_bounded(600),
            default=30,
            help="Per SSH operation in seconds (default 30)",
        )
        cmd.add_argument(
            "--notify",
            choices=("webhook", "telegram"),
            action="append",
            default=[],
            help="Notify on drift or error. Repeat for both.",
        )
        cmd.add_argument("--json", action="store_true", help="Write one summary object to stdout")
    preview = subs.add_parser(
        "demo", help="Generate a 12-device synthetic audit history with an interactive report"
    )
    preview.add_argument("-o", "--output", type=Path, default=Path("runs"))
    generate = subs.add_parser("keygen", help="Generate a new private archive key")
    generate.add_argument("path", type=Path)
    export = subs.add_parser(
        "export", parents=[key], help="Verify and export one file to a new local path"
    )
    export.add_argument("directory", type=Path)
    export.add_argument("--device", required=True)
    export.add_argument("--diff", action="store_true", help="Export the diff instead of the backup")
    export.add_argument("--to", type=Path, required=True)
    log = subs.add_parser("history", help="Read recent device observations from the local index")
    log.add_argument("-o", "--output", type=Path, default=Path("runs"))
    log.add_argument("--device")
    log.add_argument("--limit", type=_bounded(10000), default=20)
    log.add_argument("--json", action="store_true")
    verify = subs.add_parser(
        "verify", parents=[key], help="Verify checksums and optional manifest authentication"
    )
    verify.add_argument("directory", type=Path)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    # Avoid leaking driver diagnostics through logging's last-resort stderr handler.
    for name in ("paramiko", "netmiko", "napalm"):
        logger = logging.getLogger(name)
        if not logger.handlers:
            logger.addHandler(logging.NullHandler())
        logger.propagate = False
    try:
        if args.mode == "doctor":
            result = doctor.check(args)
            print(json.dumps(result) if args.json else doctor.format_checks(result))
            return result["exit_code"]
        if args.mode == "demo":
            print(demo.demonstrate(args.output))
            return 0
        if args.mode == "keygen":
            crypto.create_key(args.path)
            print("Key created. Store a protected recovery copy separately.")
            return 0
        if args.mode == "history":
            rows = history.recent(args.output, args.device, args.limit)
            if args.json:
                print(json.dumps(rows))
            else:
                for row in rows:
                    print(
                        row["observed"],
                        row["source"],
                        row["device"],
                        row["status"],
                        row["transition"],
                        row["run_id"],
                    )
            return 0
        if args.mode in ("verify", "export"):
            snapshot = archive.verify(args.directory, crypto.load_key(args.key_file))
            if args.mode == "export":
                archive.export(snapshot, args.device, args.to, args.diff)
                print("Exported one verified plaintext file. Keep it private.")
            else:
                print(
                    "Verified file list and SHA-256 checksums."
                    + (" Manifest authenticated." if snapshot.vault else " Unsigned archive.")
                )
            return 0
        summary = engine.run(args)
        print(json.dumps(summary) if args.json else report.console(summary))
        return summary["exit_code"]
    except AuditError as exc:
        print(f"net-audit: {exc}", file=sys.stderr)
    except sqlite3.Error:
        print(
            "net-audit: Cannot access history. Check for a concurrent job, disk space or database damage.",
            file=sys.stderr,
        )
    except (OSError, UnicodeError):
        print(
            "net-audit: Cannot access run files. Check space, paths and permissions.",
            file=sys.stderr,
        )
    except KeyboardInterrupt:
        print("net-audit: Interrupted. Treat the run as incomplete.", file=sys.stderr)
        return 130
    return 2
