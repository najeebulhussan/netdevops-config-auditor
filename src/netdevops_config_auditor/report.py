"""Offline, script-free summary reports. Configuration text stays in separate files."""

from html import escape

STYLES = """
:root {color-scheme:dark;--ink:#edf4fb;--muted:#aab9ca;--line:#2b3d50;--accent:#60e2c2}
* {box-sizing:border-box}
body {margin:0;background:#09121e;color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main {margin:auto;max-width:1060px;padding:6vh 5vw}
header,footer {display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px}
header {align-items:center;padding-bottom:18px;border-bottom:1px solid var(--line)}
strong {color:var(--accent);letter-spacing:.13em;font-size:.78rem}
code,td:first-child,.num {font-family:ui-monospace,monospace}
code,footer,th,small {color:var(--muted);font-size:.88rem}
h1 {font-size:clamp(2rem,5vw,3.3rem);margin:36px 0 0;letter-spacing:-.045em}
section {display:flex;border-block:1px solid var(--line);margin:28px 0 42px}
section div {flex:1;padding:18px 0}
b {display:block;font-size:2rem;line-height:1.2;font-variant-numeric:tabular-nums}
.drift,.minus {color:#ffc76a}
.error {color:#ff928e}
.compliant,.backed_up,.plus {color:var(--accent)}
article {overflow-x:auto}
table {width:100%;border-collapse:collapse;text-align:left;white-space:nowrap}
th,td {padding:15px 14px;border-bottom:1px solid var(--line)}
th {background:#132234;font-weight:500}
td:first-child {font-weight:bold}
footer {margin-top:30px}
@media(max-width:520px){section{display:grid;grid-template-columns:1fr 1fr}}
"""


def html(report: dict) -> str:
    counts = report["counts"]
    success = "backed_up" if report["mode"] == "backup" else "compliant"
    metrics = [
        ("devices", len(report["devices"])),
        (success, counts[success]),
        ("drift", counts["drift"]),
        ("error", counts["error"]),
    ]
    cards = "".join(
        f'<div><b class="{key}">{value}</b><small>{key.replace("_", " ").title()}</small></div>'
        for key, value in metrics
    )
    rows = []
    for row in report["devices"]:
        status = row["status"]
        note = row["error"] or row["diff"] or row["backup"] or "—"
        rows.append(
            f"<tr><td>{escape(row['name'])}</td><td>{row['platform'].upper()}</td>"
            f'<td class="{status}">{status.replace("_", " ").title()}</td>'
            f'<td class="num"><span class="plus">+{row["added"]}</span> &nbsp;'
            f'<span class="minus">−{row["removed"]}</span></td><td><code>{escape(note)}</code></td></tr>'
        )
    alerts = ", ".join(f"{k} {v}" for k, v in report["notifications"].items()) or "off"
    title = "Configuration backup" if success == "backed_up" else "Configuration audit"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{title} · {report["run_id"]}</title><style>{STYLES}</style></head>
<body><main><header><strong>NETDEVOPS / CONFIG AUDITOR</strong><code>{report["run_id"]}</code></header>
<h1>{title}</h1><small>{report["source"].upper()} &nbsp; / &nbsp; {report["started_at"]}</small>
<section>{cards}</section>
<article><table><thead><tr><th>Device</th><th>OS</th><th>Result</th><th>Lines</th><th>File or error</th>
</tr></thead><tbody>{"".join(rows)}</tbody></table></article>
<footer><span>Alerts &middot; {escape(alerts)}</span><span>Keep backups and diffs private</span></footer>
</main></body></html>
"""


def console(report: dict) -> str:
    rows = report["devices"]
    width = max(8, max(len(row["name"]) for row in rows))
    output = [f"{'DEVICE':<{width}}  OS   RESULT       CHANGES"]
    for row in rows:
        result = row["status"].upper()
        changes = f"+{row['added']} -{row['removed']}" if result == "DRIFT" else row["error"] or "-"
        output.append(f"{row['name']:<{width}}  {row['platform'].upper()}  {result:<11}  {changes}")
    for channel, state in report["notifications"].items():
        output.append(f"{channel} {state}")
    output.append(f"Run directory  {report['directory']}")
    return "\n".join(output)
