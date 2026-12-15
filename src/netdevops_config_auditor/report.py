"""Portable operator view. No raw configs, endpoints or network requests."""

import base64
import hashlib
from datetime import datetime
from html import escape
from importlib.resources import files

from .history import ISSUES
from .policy import SEVERITIES

HINTS = {
    "invalid_capture": "Check the capture for paging, truncation and the platform end marker.",
    "missing_capture": "Check the offline source and the filename for this alias.",
    "ssh_or_command_failed": "Verify the expected host key, account access, device privileges and timeout.",
    "missing_baseline": "Review the backup and locate the approved baseline for this device.",
    "invalid_baseline": "Check the approved configuration and its platform end marker.",
    "missing_credential": "Check the controller's credential environment for this device.",
    "missing_known_hosts": "Check the verified host key file on the controller.",
    "interactive_login": "Resolve the interactive prompt through the device administration process.",
    "drift": "Review the private diff against the approved configuration and change record.",
    "violation": "The capture matches its baseline. Review the failed controls against both files.",
    "compliant": "The capture matches the approved configuration and all applicable checks passed.",
    "backed_up": "The capture was archived. No baseline comparison was requested.",
}
LABELS = {
    "compliant": "Compliant",
    "drift": "Drift",
    "error": "Error",
    "violation": "Policy",
    "backed_up": "Backed up",
}


def _icon(path: str) -> str:
    return (
        f'<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        f'stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="{path}"/></svg>'
    )


def _device(row: dict, index: int) -> str:
    name, status, state = escape(row["name"]), row["status"], row["transition"]
    platform = "Cisco IOS" if row["platform"] == "ios" else "Huawei VRP"
    trail = "".join(f'<i class="{s}"></i>' for s in row["trail"])
    history = ", ".join(LABELS[s] for s in row["trail"])
    controls = ", ".join(f"{item['id']} ({item['severity']})" for item in row["violations"])
    detail = [
        ("Backup", row["backup"]),
        ("Diff", row["diff"]),
        ("Checks evaluated", str(row["checks"])),
        ("Failed controls", controls),
        ("Error", row["error"]),
        ("Current state since", row["since"]),
        ("Collection and checks", f"{row['elapsed_ms']} ms"),
    ]
    details = "".join(f"<div><dt>{k}</dt><dd>{escape(v)}</dd></div>" for k, v in detail if v)
    hint = HINTS.get(
        row["error"] or status, "Review the error and controller settings before retrying."
    )
    sev = row["violations"][0]["severity"] if controls else ""
    tag = f'<span class="sev {sev}">{sev.title()}</span>' if sev else "—"
    changes = (
        f'<span class="plus">+{row["added"]}</span> &nbsp; <span class="minus">−{row["removed"]}</span>'
        if row["diff"]
        else "—"
    )
    chevron = _icon("m9 6 6 6-6 6")
    return f"""<tbody data-status="{status}" data-os="{row["platform"]}" data-state="{state}"
      data-name="{name}" data-policy="{len(row["violations"])}" data-added="{row["added"]}"
      data-removed="{row["removed"]}" data-severity="{sev}">
    <tr class="device"><th scope="row"><button class="expand" aria-expanded="false"
      aria-controls="d{index}">{chevron}{name}</button></th>
    <td data-title="Platform">{platform}</td><td data-title="Result"><span class="badge {status}">{LABELS[status]}</span></td>
    <td data-title="Severity">{tag}</td><td data-title="Lines" class="mono">{changes}</td>
    <td data-title="Incident" class="state {state}">{state.title()}</td>
    <td data-title="Recent runs"><span role="img" title="{history}" aria-label="{history}" class="track">{trail}</span></td></tr>
    <tr class="detail" id="d{index}" hidden><td colspan="7"><p>{hint}</p><dl>{details}</dl></td></tr>
    </tbody>"""


def html(report: dict) -> str:
    css = files(__package__).joinpath("report.css").read_text(encoding="utf8")
    script = files(__package__).joinpath("report.js").read_text(encoding="utf8")
    sha = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    counts, devices = report["counts"], report["devices"]
    backup = report["mode"] == "backup"
    ok = counts["backed_up" if backup else "compliant"]
    total = len(devices)
    needs = total - ok
    pct = 100 if ok == total else min(99, round(100 * ok / total))
    title = "Fleet backup" if backup else "Fleet audit"
    policy_count = sum(bool(r["violations"]) for r in devices)
    resolved = sum(r["transition"] == "resolved" for r in devices)
    saved = sum(bool(r["backup"]) for r in devices)
    display = datetime.fromisoformat(report["started_at"]).strftime("%d %b %Y &nbsp; %H:%M:%S UTC")
    source = "Offline replay" if report["source"] == "offline" else "Live SSH"
    security = "Encrypted files" if report["encrypted"] else "Plaintext files"
    steps = [
        ("all", "All devices", total),
        ("issue", "Needs review", needs),
        ("policy", "Policy", policy_count),
        ("resolved", "Resolved", resolved),
    ]
    tabs = "".join(
        f'<button data-view="{v}" aria-pressed="{str(v == "all").lower()}">{label} <b>{n}</b></button>'
        for v, label, n in steps
    )
    ordered = sorted(
        devices,
        key=lambda d: (
            d["status"] not in ISSUES,
            d["status"] != "error",
            SEVERITIES.index(d["violations"][0]["severity"])
            if d["violations"]
            else len(SEVERITIES),
            d["name"].casefold(),
        ),
    )
    body = "".join(_device(r, i) for i, r in enumerate(ordered))
    alerts = (
        " · ".join(f"{k.title()} {v}" for k, v in report["notifications"].items()) or "Alerts off"
    )
    metrics = [
        (
            "Config drift",
            counts["drift"],
            "No baseline check"
            if backup
            else f"+{sum(r['added'] for r in devices)} added / −{sum(r['removed'] for r in devices)} removed",
        ),
        (
            "Policy failures",
            report["policy_failures"],
            f"{report['policy_checks']} checks evaluated"
            if report["policy_sha256"]
            else "No policy selected",
        ),
        ("Device errors", counts["error"], f"{saved} of {total} backed up"),
    ]
    stats = "".join(
        f'<div class="metric"><span>{k}</span><strong>{v}</strong><small>{label}</small></div>'
        for k, v, label in metrics
    )
    mark = _icon("m3 7 9-5 9 5-9 5z M3 12l9 5 9-5 M3 17l9 5 9-5")
    download = _icon("M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5")
    search = _icon("M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{sha}'; base-uri 'none'; form-action 'none'">
<title>{title} · {report["run_id"]}</title><style>{css}</style></head>
<body><header><div class="wrap"><div class="brand">{mark} NetDevOps <span>Config Auditor</span></div>
<div class="meta">{source} <span>{security}</span></div></div></header>
<main class="wrap"><div class="heading"><div><h1>{title}</h1><p>{display}</p></div>
<button id="csv">{download} Export CSV</button></div>
<section class="metrics" aria-label="Fleet totals">
<div class="pass"><div class="ring" style="--pct:{pct}%"><b>{pct}%</b></div>
<div><strong>{ok} <span>/ {total}</span></strong><small>{"Backed up" if backup else "Compliant devices"}</small></div></div>
{stats}</section>
<div class="heading results"><h2>Device results</h2>
<div class="tools"><label>{search}<input type="search" placeholder="Find device" aria-label="Find device"></label>
<select aria-label="Platform"><option value="">All platforms</option><option value="ios">Cisco IOS</option><option value="vrp">Huawei VRP</option></select></div></div>
<section class="panel"><nav aria-label="Filter results">{tabs}</nav>
<table><thead><tr><th>Device</th><th>Platform</th><th>Result</th><th>Severity</th>
<th>Lines</th><th>Incident</th><th>Recent runs</th></tr></thead>{body}</table>
<div id="empty" hidden>No matching devices. <button id="reset">Clear filters</button></div>
<div class="bottom"><span id="shown" aria-live="polite">{total} devices</span>
<span>Recent runs &nbsp; · &nbsp; Oldest to newest</span></div></section>
<footer><span>{alerts}</span><code>{report["run_id"]}</code></footer></main>
<script>{script}</script></body></html>"""


def console(report: dict) -> str:
    rows = report["devices"]
    width = max(8, max(len(row["name"]) for row in rows))
    output = [f"{'DEVICE':<{width}}  OS   RESULT       INCIDENT   DETAIL"]
    for row in rows:
        result = row["status"].upper()
        details = []
        if row["error"]:
            details.append(row["error"])
        if row["diff"]:
            details.append(f"+{row['added']} -{row['removed']}")
        details.extend(issue["id"] for issue in row["violations"])
        detail = "  ".join(details) or "-"
        output.append(
            f"{row['name']:<{width}}  {row['platform'].upper()}  {result:<11}  {row['transition']:<9}  {detail}"
        )
    for channel, state in report["notifications"].items():
        output.append(f"{channel} {state}")
    output.append(
        "Encrypted backups and diffs" if report["encrypted"] else "Plaintext backups and diffs"
    )
    output.append(f"Run directory  {report['directory']}")
    return "\n".join(output)
