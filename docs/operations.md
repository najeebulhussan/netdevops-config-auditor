# Operator guide

## First backup

1. On a trusted controller, install Python 3.11+ and follow the [README](../README.md) to create and activate a virtual environment. Install `python -m pip install ".[live,ansible]"` from the checkout. Use Linux for Ansible.
2. Choose a private, encrypted directory outside the Git checkout. The examples below assume `/srv/nca` already exists and is writable by the service account.
3. Copy [the sample inventory](../examples/inventory.toml) to `/srv/nca/inventory.toml`. Replace documentation addresses with authorized devices and use non-sensitive aliases.
4. Supply verified OpenSSH host keys via `~/.ssh/known_hosts` or `--known-hosts /srv/nca/known_hosts`. For a nonstandard port, the known-hosts entry uses `[host]:port`. Check the fingerprint through an independent management channel. Unknown and changed keys fail closed.
5. Inject credentials into the controller environment from your secret store. The example references `IOS_USERNAME`, `IOS_PASSWORD`, `VRP_USERNAME` and `VRP_PASSWORD`. No dotenv file is loaded. Keep the account restricted to the necessary session setup and show/display commands.
6. Test one device per OS build. Check the backup for completeness, unexpected filtering, masking and privilege-related omissions before adding other devices.

```toml
[[devices]]
name = "edge-01"
platform = "ios"
host = "192.0.2.10"
port = 22
username_env = "IOS_USERNAME"
password_env = "IOS_PASSWORD"
# enable_env = "IOS_ENABLE"
```

Use `ios` or `vrp` for `platform`. Device names must start with an ASCII letter or digit. Only letters, digits, hyphens and underscores are accepted, with a 63-character limit. Names are unique ignoring case. The default credential references are `NCA_USERNAME` and `NCA_PASSWORD`. Set `enable_env` only when the IOS account needs an enable secret. Each device uses password authentication with strict host-key checking.

```sh
umask 077
net-audit backup --live -i /srv/nca/inventory.toml -o /srv/nca/runs
```

The command prints the new run directory. For the rest of this example, set `RUN` to that specific directory. Review every file and verify the run before approving any configuration. For an approved first capture of `edge-01` on Linux, create the golden directory and copy the reviewed file without overwriting existing approvals.

```sh
net-audit verify "$RUN"
mkdir -p /srv/nca/golden
cp -n "$RUN/backups/edge-01.cfg" /srv/nca/golden/edge-01.cfg
```

Repeat only for independently approved files. Keep golden files under separate change control, ideally read-only for the audit account. Never promote a new capture automatically. A missing or invalid baseline produces an error and preserves a valid backup.

## Daily operation

```sh
net-audit audit --live -i /srv/nca/inventory.toml -o /srv/nca/runs \
  --workers 4 --timeout 30 --json
```

The CLI reads `golden/<name>.cfg` next to the inventory unless you pass `--golden DIR`. Start with four parallel sessions or lower. The maximum is 32. `--timeout` sets SSH connection, authentication, banner and command read timeouts, from 1 to 600 seconds. It is not a wall-clock limit for an entire job.

To investigate a past run, run `net-audit verify "$RUN"`, then compare its saved captures against your current approved files without opening a session.

```sh
net-audit audit --offline "$RUN/backups" -i /srv/nca/inventory.toml -o /srv/nca/runs
```

The report records the SHA-256 of each baseline used. Archive approved revisions separately to reproduce historical results. A successful verification checks the local file list and hashes against the supplied manifest. It cannot prove who produced the files.

## Comparison rules

- Inputs are UTF-8. A valid capture needs body content and a final `end` on IOS or `return` on VRP. Pagination markers, NUL bytes and replacement characters cause an error. This check catches common incomplete captures. A device can still hide commands or secrets from the account.
- Comparison normalizes line endings, strips empty leading and final lines and ignores a small set of volatile preamble lines. These include IOS configuration size and last-change headers and VRP saved/updated timestamps. See [the exact patterns](../src/netdevops_config_auditor/compare.py).
- Indentation, duplicates, order, banner text and credential changes count. Additions and removals refer to normalized lines. This is a textual baseline comparison. It cannot prove effective network policy or restore a device.
- The backup contains the driver-returned text before comparison. Drivers can strip metadata or alter formatting. Verify actual recovery procedures independently.

## Notifications

Select `--notify webhook`, `--notify telegram`, or both. Both `backup` and `audit` support alerts. Even offline replay will send alerts if explicitly selected. For unattended runs set only the variables needed by the job.

| Channel | Environment | Expected response |
| --- | --- | --- |
| Webhook | `NCA_WEBHOOK_URL` containing a trusted HTTPS URL | HTTP 2xx |
| Telegram | `NCA_TELEGRAM_TOKEN` and `NCA_TELEGRAM_CHAT_ID` | HTTP 2xx and JSON with `ok` set to `true` |

The generic webhook receives one JSON POST. Telegram receives the same text via [sendMessage](https://core.telegram.org/bots/api#sendmessage). No redirect is followed. Each channel gets one attempt with a 10-second socket timeout. A failed channel is reported independently. The demo produces a webhook body like this one.

```json
{
  "run_id": "20260101T090000Z-0123456789",
  "mode": "audit",
  "counts": {"compliant": 1, "backed_up": 0, "drift": 1, "error": 0},
  "findings": [{"name": "core-02", "status": "drift", "added": 1, "removed": 1}],
  "text": "NetDevOps audit 20260101T090000Z-0123456789\n1 drift, 0 errors, 2 devices\ncore-02  drift  +1 -1"
}
```

A summary includes totals for the whole fleet and at most 20 affected device aliases. Clean runs skip delivery. Repeated drift triggers a fresh alert each run. Device-level errors trigger an alert, but failures before the run starts or during final report writing may only be visible via the process exit status. Monitor the scheduler as well.

## Ansible and scheduling

The controller playbook uses the same Python interpreter as `ansible-playbook`. Install the CLI in that environment. Ansible's host inventory contains only localhost. The TOML file controls which network devices are collected. Use absolute paths for controller files.

```sh
ansible-playbook -i localhost, ansible/audit.yml \
  -e nca_live=true -e nca_inventory=/srv/nca/inventory.toml \
  -e nca_output=/srv/nca/runs -e nca_known_hosts=/srv/nca/known_hosts \
  -e nca_telegram=true -e nca_webhook=true
```

`nca_captures` changes the offline source. `nca_golden` overrides the baseline directory. `nca_workers` and `nca_timeout` tune collection. `nca_fail_on_drift=false` still fails on errors. Check mode skips the collection block.

For example, run the CLI every morning at 03:15 in the scheduler's timezone using a private Linux crontab. Adapt the absolute paths, provision credentials for the job and ensure `flock` is available. Enable job failure monitoring. This example runs only after you install it.

```cron
15 3 * * * /usr/bin/flock -n /srv/nca/audit.lock /opt/net-audit/.venv/bin/net-audit audit --live -i /srv/nca/inventory.toml -o /srv/nca/runs --notify webhook
```

## Troubleshooting

| Error | Check |
| --- | --- |
| `missing_live_dependency` | Install the live extra in the interpreter running the CLI. |
| `missing_credential` | Check the named environment variables for that device, including optional enable. |
| `missing_known_hosts` | Check the file location and the account running the scheduler. |
| `ssh_or_command_failed` | Verify the expected host key, SSH access, authentication, session privileges and timeout. Driver exceptions are suppressed to protect secrets. |
| `interactive_login` | Resolve the device prompt through your approved administration process. |
| `missing_capture` or `missing_baseline` | Check exact filenames and directories. Symlinks to configuration files are rejected. |
| `invalid_capture` or `invalid_baseline` | Check end markers, truncation, paging and platform selection. |
| `unreadable_capture` or `unreadable_baseline` | Check file access and UTF-8 encoding. |
| `storage_error` | Inspect free space, permissions and incomplete runs before retrying. |
| Alert `failed` | Check the destination, TLS trust, token and recipient permissions. Keep URLs and tokens out of shared logs. |
