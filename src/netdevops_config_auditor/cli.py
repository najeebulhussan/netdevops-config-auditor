"""CLI boundary. Neither exceptions from devices nor configuration text belong on stdout."""

import argparse
import json
import logging
import sys
from pathlib import Path

from . import archive, engine, report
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
    subs = root.add_subparsers(dest="mode", required=True)
    for mode, help_text in (
        ("backup", "Collect without a baseline"),
        ("audit", "Back up and compare with golden files"),
    ):
        cmd = subs.add_parser(mode, help=help_text, allow_abbrev=False)
        cmd.add_argument("-i", "--inventory", required=True, type=Path, help="TOML inventory")
        source = cmd.add_mutually_exclusive_group(required=True)
        source.add_argument(
            "--offline", type=Path, metavar="DIR", help="Read <device>.cfg files instead of SSH"
        )
        source.add_argument(
            "--live", action="store_true", help="Connect to authorized devices over SSH"
        )
        if mode == "audit":
            cmd.add_argument(
                "--golden", type=Path, help="Baseline directory (default: golden next to inventory)"
            )
        else:
            cmd.set_defaults(golden=None)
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
    verify = subs.add_parser("verify", help="Check a completed run against its SHA-256 manifest")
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
        if args.mode == "verify":
            archive.verify(args.directory)
            print("Verified file list and SHA-256 checksums.")
            return 0
        summary = engine.run(args)
        print(json.dumps(summary) if args.json else report.console(summary))
        return summary["exit_code"]
    except AuditError as exc:
        print(f"net-audit: {exc}", file=sys.stderr)
    except (OSError, UnicodeError):
        print(
            "net-audit: Cannot access run files. Check space, paths and permissions.",
            file=sys.stderr,
        )
    except KeyboardInterrupt:
        print("net-audit: Interrupted. Treat the run as incomplete.", file=sys.stderr)
        return 130
    return 2
