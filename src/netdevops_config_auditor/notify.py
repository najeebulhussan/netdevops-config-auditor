"""Explicitly selected, summary-only delivery. Channels are independent."""

import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post(url: str, body: dict, *, telegram: bool = False) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or any(ch.isspace() for ch in url)
    ):
        raise ValueError("Invalid HTTPS endpoint")
    request = Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    with build_opener(NoRedirects()).open(request, timeout=10) as response:
        if not 200 <= response.status < 300:
            raise ValueError("Unexpected HTTP status")
        if telegram and json.loads(response.read(65536)).get("ok") is not True:
            raise ValueError("Telegram rejected message")


def send(report: dict, channels: list[str]) -> dict[str, str]:
    findings = [r for r in report["devices"] if r["status"] in ("drift", "error")]
    if not findings:
        return {channel: "skipped" for channel in channels}
    # Construct an allowlist, never serialize the full report into the alert.
    rows = [{k: r[k] for k in ("name", "status", "added", "removed")} for r in findings[:20]]
    counts = report["counts"]
    summary = (
        f"NetDevOps {report['mode']} {report['run_id']}\n"
        f"{counts['drift']} drift, {counts['error']} errors, {len(report['devices'])} devices"
    )
    for row in rows:
        summary += f"\n{row['name']}  {row['status']}  +{row['added']} -{row['removed']}"
    if len(findings) > len(rows):
        summary += f"\n... and {len(findings) - len(rows)} more"
    results = {}
    for channel in dict.fromkeys(channels):
        try:
            if channel == "webhook":
                _post(
                    os.environ["NCA_WEBHOOK_URL"],
                    {
                        "run_id": report["run_id"],
                        "mode": report["mode"],
                        "counts": counts,
                        "findings": rows,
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
        except Exception:
            # HTTP errors may carry secret URLs or response bodies.
            results[channel] = "failed"
        else:
            results[channel] = "sent"
    return results
