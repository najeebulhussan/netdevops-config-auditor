# NetDevOps Config Auditor

[![CI](https://github.com/najeebulhussan/netdevops-config-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/najeebulhussan/netdevops-config-auditor/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-306998)
[![License MIT](https://img.shields.io/badge/license-MIT-23896c)](LICENSE)

**Which devices changed since the last approved configuration?** Back up running configs from Cisco IOS and Huawei VRP, compare each device with its golden file, check independent policy rules, and track new, changed and resolved incidents.

[Download Windows x64](https://github.com/najeebulhussan/netdevops-config-auditor/releases/latest/download/NetAudit-Windows-x64.zip) · [Desktop guide](docs/desktop.md) · [Offline HTML demo](https://github.com/najeebulhussan/netdevops-config-auditor/releases/latest/download/fleet-demo.html) · [Mobile view](docs/mobile.png) · [Operator guide](docs/operations.md) · [Upgrade notes](CHANGELOG.md)

![Synthetic audit of 12 devices, with two configuration changes, three failed checks and one capture error](docs/desktop.png)

**Windows** · Verify the unsigned portable ZIP against [SHA256SUMS](https://github.com/najeebulhussan/netdevops-config-auditor/releases/latest/download/SHA256SUMS), extract the entire folder and open `NetAudit.exe`. It starts with synthetic data. Select **core-01** and click **Review diff**. The [desktop guide](docs/desktop.md) walks through an encrypted two-device audit using the included files.

**Python desktop** · In a virtual environment inside the checkout, run `python -m pip install ".[desktop,live]"` and launch `net-audit-desktop`. The [CLI](#try-it-offline) remains available without Qt.

### What needs attention?

- **A changed setting.** A Huawei switch points to a different time server. The private diff shows the exact replacement.
- **A bad baseline.** An approved Cisco file still enables debug logging. The independent policy flags it even when nothing changed.
- **A failed capture.** A truncated response becomes an error. It cannot silently count as compliant or replace a good backup.

The first case produces this diff.

```diff
-ntp-service unicast-server 192.0.2.123
+ntp-service unicast-server 192.0.2.124
```

## Try it offline

Python 3.11 or newer is enough for the demo. No credentials, SSH sessions or notification destinations are needed. If you only want the report, download the HTML demo above and open it locally.

```sh
git clone https://github.com/najeebulhussan/netdevops-config-auditor.git
cd netdevops-config-auditor
python -m venv .venv
source .venv/bin/activate
python -m pip install .
net-audit demo
```

Open the printed HTML file for a [12-device interactive report](docs/fleet-audit.png) with search, platform filters, recent runs, failed controls and filtered CSV export. The demo is isolated from live runs.

On Windows PowerShell, use `.\.venv\Scripts\Activate.ps1` for activation.

Run this smaller example to reproduce a drift finding with a policy violation.

```sh
net-audit doctor -i examples/inventory.toml --offline examples/running --policy examples/policy.toml
net-audit audit -i examples/inventory.toml --offline examples/running --policy examples/policy.toml
```

```text
DEVICE    OS   RESULT       INCIDENT   DETAIL
edge-01   IOS  COMPLIANT    clear      -
core-02   VRP  DRIFT        new        +1 -1  VRP-TIME-SOURCE
```

**Exit code 1 is expected.** The example changes the Huawei NTP server and leaves the Cisco configuration intact. Open `report.html` in the printed run directory. To try a clean comparison, replace `examples/running` with `examples/golden`.

## Collect from the network

Install the drivers on a trusted controller. Store your inventory, approved baselines and backups outside this checkout. Follow the [setup and first backup guide](docs/operations.md) to configure credentials, host keys and device permissions.

```sh
python -m pip install ".[live,ansible]"
net-audit keygen /srv/nca/archive.key
export NCA_KEY_FILE=/srv/nca/archive.key
net-audit doctor -i /srv/nca/inventory.toml --live --for-backup -o /srv/nca/runs
net-audit backup -i /srv/nca/inventory.toml --live -o /srv/nca/runs
```

Protect a separate recovery copy of the key. Verify a run with `net-audit verify "$RUN"`. Select an explicitly approved encrypted baseline with `--golden-run "$RUN"` or place reviewed plaintext files in `/srv/nca/golden/` on an encrypted volume. The auditor never creates or updates a golden file. Once you have configured the two alert destinations, run a full audit.

```sh
net-audit audit -i /srv/nca/inventory.toml --live -o /srv/nca/runs \
  --golden-run "$RUN" --notify webhook --notify telegram --json
```

| Component | Responsibility |
| --- | --- |
| Cisco IOS · NAPALM | Read `get_config(retrieve="running")` over SSH with optional enable mode |
| Huawei VRP · Netmiko | Run `display current-configuration` in user view and decline interactive login prompts |
| Python CLI | Validate captures, preserve line order, compare baselines, archive results and send alerts |
| [Ansible playbook](ansible/audit.yml) | Run a fleet audit on the controller, verify files and enforce a drift policy |

No remediation commands are included. Test the account and firmware on a lab device first. The test suite uses simulated SSH sessions.

## Read the results

Every `backup` or `audit` run uses a unique UTC-stamped directory. `--offline DIR` reads saved files. `--replay-run DIR` verifies and replays an encrypted run. `--live` enables SSH. You must choose one source.

| File | Contents |
| --- | --- |
| `backups/<device>.cfg[.enc]` | Validated text returned by the driver or replayed from disk |
| `diffs/<device>.diff[.enc]` | Unified diff from the golden file to the current config, only for changed devices |
| `report.html` | Standalone fleet summary for operators |
| `report.json` | Device status, counts, baseline hashes, alert outcomes and exit code |
| `checksums.json` | File hashes and, for encrypted runs, an HMAC for `net-audit verify <run-directory>` |

> [!WARNING]
> Live backups and diffs require a key unless you explicitly opt into plaintext. File replay is plaintext by default. Reports and history contain device aliases and operational metadata. Keep the controller private. Alerts and summary reports omit configuration lines. See [Security](SECURITY.md).

| Exit code | Meaning |
| --- | --- |
| `0` | All devices matched, backups completed, or verification passed |
| `1` | Drift or policy violations with no operational errors |
| `2` | Invalid input, device failure, missing baseline, storage failure, verification failure or unsuccessful alert delivery |

Run `net-audit history --device core-02` to see recent changes. An unchanged finding generates a reminder after 24 hours by default. When the device passes again, each previously notified destination gets a resolution. Failed deliveries stay eligible for the next run.

Errors take priority over drift. A device can have a successful backup and a missing baseline. Other devices still finish.

## Automate the check

The [Ansible playbook](ansible/audit.yml) defaults to the offline demo and fails on drift. For a rehearsal that accepts the example change, use the following on a Linux controller.

```sh
ansible-playbook -i localhost, ansible/audit.yml -e nca_fail_on_drift=false
```

[Live operation and scheduling](docs/operations.md) · [Alert payloads](docs/operations.md#notifications) · [Tests and contributions](CONTRIBUTING.md) · [MIT license](LICENSE)
