"""Explicitly selected, summary-only delivery. Channels are independent."""

import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .history import ISSUES, Ledger, digest


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_endpoint(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.port == 0
        or parsed.fragment
        or any(ch.isspace() for ch in url)
    ):
        raise ValueError("Invalid HTTPS endpoint")


def _post(url: str, body: dict, *, telegram: bool = False) -> None:
    validate_endpoint(url)
    request = Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    with build_opener(NoRedirects()).open(request, timeout=10) as response:
        if not 200 <= response.status < 300:
            raise ValueError("Unexpected HTTP status")
        if telegram and json.loads(response.read(65536)).get("ok") is not True:
            raise ValueError("Telegram rejected message")


def _destination(channel: str) -> str:
    if channel == "webhook":
        return digest(channel, os.getenv("NCA_WEBHOOK_URL"))
    return digest(channel, os.getenv("NCA_TELEGRAM_TOKEN"), os.getenv("NCA_TELEGRAM_CHAT_ID"))


def _deliver(report: dict, channel: str, findings: list[dict]) -> None:
    # Only aliases, status, severity and counts cross the controller boundary.
    rows = findings[:20]
    counts = report["counts"]
    summary = (
        f"NetDevOps {report['mode']} {report['run_id']}\n"
        f"{counts['drift']} drift, {report.get('policy_failures', 0)} failed checks, "
        f"{counts['error']} errors, {len(report['devices'])} devices"
    )
    for row in rows:
        summary += (
            f"\n{row['name']}  {row['event']}  {row['status']}  +{row['added']} -{row['removed']}"
        )
        if row["severity"]:
            summary += f"  {row['severity']}"
    if len(findings) > len(rows):
        summary += f"\n... and {len(findings) - len(rows)} more"
    if channel == "webhook":
        _post(
            os.environ["NCA_WEBHOOK_URL"],
            {
                "run_id": report["run_id"],
                "mode": report["mode"],
                "counts": counts,
                "policy_failures": report.get("policy_failures", 0),
                "findings": rows,
                "event_count": len(findings),
                "text": summary,
            },
        )
    elif channel == "telegram":
        token = os.environ["NCA_TELEGRAM_TOKEN"]
        chat = os.environ["NCA_TELEGRAM_CHAT_ID"]
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token) or not chat.strip():
            raise ValueError("Invalid Telegram settings")
        _post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            {"chat_id": chat, "text": summary},
            telegram=True,
        )
    else:
        raise ValueError("Unknown channel")


def send(
    report: dict, channels: list[str], ledger: Ledger | None = None, hours: int = 24
) -> dict[str, str]:
    results = {}
    for channel in dict.fromkeys(channels):
        destination = _destination(channel)
        findings = []
        for row in report["devices"]:
            if ledger:
                event = ledger.pending(row, destination, hours)
            else:
                event = "new" if row["status"] in ISSUES else None
            if event:
                item = {k: row[k] for k in ("name", "status", "added", "removed")}
                item["event"] = event
                item["severity"] = (
                    row["violations"][0]["severity"] if row.get("violations") else None
                )
                findings.append(item)
        if not findings:
            results[channel] = "skipped"
            continue
        # Batch stateful sends so no affected device gets silently acknowledged.
        batches = (
            [findings[i : i + 20] for i in range(0, len(findings), 20)] if ledger else [findings]
        )
        results[channel] = "sent"
        for batch in batches:
            try:
                _deliver(report, channel, batch)
            except Exception:
                # HTTP exceptions can contain the bot token or a private webhook URL.
                results[channel] = "failed"
                break
            if ledger:
                for item in batch:
                    ledger.delivered(item["name"], destination)
    return results
