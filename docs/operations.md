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

## Encrypt and recover

Install `.[secure]` for offline encryption only, or `.[live]` for both encryption and SSH. Generate the key once on the controller, back it up in a separate secret store and restrict it to the service account. Losing the key prevents recovery.

```sh
umask 077
net-audit keygen /srv/nca/archive.key
export NCA_KEY_FILE=/srv/nca/archive.key
net-audit backup --live -i /srv/nca/inventory.toml -o /srv/nca/runs
```

Use `--key-file PATH` to override the environment. Live collection fails before SSH if no key is configured, unless you explicitly choose `--allow-plaintext`. Offline captures remain plaintext if no key is configured. The isolated demo always uses fictional data and plaintext.

Set `RUN` to the printed run directory. Preserve the original directory basename when moving an archive. Authentication uses the run name and file path. Verify the archive before opening its report.

```sh
net-audit verify "$RUN"
net-audit export "$RUN" --device edge-01 --to /srv/nca/review-edge-01.cfg
```

Export writes one plaintext file and refuses to overwrite an existing destination. Add `--diff` to export a diff from a changed device. Inspect exports only on a protected workstation and follow your retention policy. No command writes the result to a device.

Review each capture against the approved change record. After explicit review, choose an encrypted snapshot as your reference by setting `APPROVED` to its full run directory. Alternatively place reviewed plaintext copies in `/srv/nca/golden/<name>.cfg` on an encrypted volume, then omit `--golden-run`. Give the audit account read-only access to approved files. Missing or invalid baselines cause errors while preserving valid backups.

## Local readiness checks

Use **Check setup** in the [desktop app](desktop.md) or the equivalent `doctor` command before a job. Supply the same trusted input paths, device selectors, notification flags and environment as the planned run. Add `--for-backup` to skip comparison checks.

```sh
net-audit doctor --live --for-backup -i /srv/nca/inventory.toml -o /srv/nca/runs
net-audit doctor --live -i /srv/nca/inventory.toml -o /srv/nca/runs \
  --golden-run "$APPROVED" --policy /srv/nca/policy.toml --notify webhook --json
```

The command reads local files and settings, checks for SSH host entries and driver availability when live input is selected, and reports missing credential references by name. It does not open SSH sessions, create a run or send test alerts. Use local paths. Network-mounted filesystems can still access their servers.

The JSON fields are `checks`, `errors`, `warnings` and `exit_code`. Errors return 2. Warnings alone return 0, including plaintext replay and approved files that fail policy checks. Review warnings before proceeding. A successful check cannot prove host identity, reachability, permissions on a remote device, free space or alert delivery. Regular CLI jobs can still retain successful backups from the rest of the fleet if a comparison fails.

## Daily operation

```sh
net-audit audit --live -i /srv/nca/inventory.toml -o /srv/nca/runs \
  --golden-run "$APPROVED" --policy /srv/nca/policy.toml \
  --workers 4 --timeout 30 --json
net-audit history -o /srv/nca/runs --device edge-01 --limit 10
```

Use `--device NAME` repeatedly to select a subset. Unknown aliases fail before SSH. Four workers are standard, with a maximum of 32. The SSH timeout is per operation (1–600 seconds). Give the scheduler a separate overall deadline. A backup-only run never clears audit findings.

For an investigation, compare two encrypted snapshots in memory. Both must use the supplied key. The output run is also encrypted.

```sh
net-audit audit --replay-run "$RUN" --golden-run "$APPROVED" \
  -i /srv/nca/inventory.toml -o /srv/nca/replays
```

For plaintext replay, use `--offline DIR`. For a directory of plaintext references, use `--golden DIR` or the default `golden` alongside the inventory. The JSON report records baseline and policy hashes so you can match the files used for a run. Keep approved revisions separately.

### Migration from 0.1

- Add `NCA_KEY_FILE` to live jobs before upgrading. Run `net-audit keygen` only for a new key. Never replace an old key until all retained archives have been tested with the correct key.
- Verify legacy unsigned runs with the key setting unset. To archive them again, verify and review first, then use `net-audit backup --offline "$OLD_RUN/backups" --key-file "$NEW_KEY" -i "$INVENTORY"`. Original files remain untouched.
- Reports now use `schema_version=2`. The new `violation` result means a policy failed with no baseline difference. A device with both kinds of failure has status `drift` and entries in `violations`. An operational error takes precedence over either.
- When rotating keys, retain old keys under controlled access. For a cross-key baseline migration, verify and export approved captures with the old key on a private encrypted volume, then use offline backup with the new key and re-approve the resulting run.

## Independent controls

Start with [the example policy](../examples/policy.toml). Copy and adapt it to your environment before using the daily command, or omit `--policy` for baseline-only checks. Each `[[rules]]` entry must define six fields.

| Field | Allowed values |
| --- | --- |
| `id` | Unique short alias for the report, with no secrets |
| `platform` | `ios`, `vrp` or `all` |
| `severity` | `critical`, `high`, `medium` or `low` |
| `action` | `require` or `forbid` |
| `match` | `exact` or `prefix` |
| `value` | Literal single line, without leading or trailing spaces |

Each control checks all normalized lines after trimming surrounding whitespace. Prefix matches a complete line or its initial text followed by a space. Case and internal spacing matter. Every failed control contributes to exit 1. Check `checks` per device for coverage. A device with zero applicable controls is evaluated only against its baseline. Rules are line-based and do not interpret interface scope, banners, comments, command overrides or effective runtime state.

## Report and history

Open `report.html` locally in a modern browser. Search by device alias, filter by platform, select **Needs review** or **Resolved**, and open a device to see artifact paths and failed rule IDs. CSV export includes only the visible rows. The 12 marks show recent observations in order, with the newest at right. The report contains a self-contained script and makes no network requests.

The controller serializes runs under one output root with a SQLite transaction. Keep `.nca/history.sqlite3` on a private local filesystem. Back up this index separately when the scheduler is idle. It stores observations and successful delivery fingerprints. It never stores raw command text, URLs or credentials. Moving the inventory or policy path, changing device identity, or changing live versus offline mode starts a separate history. Keep unrelated offline investigations in separate output roots. The index grows until you archive it. Archiving the index resets alert memory. The program never automatically deletes run directories.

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

The generic webhook receives one JSON POST per batch. Telegram receives the same text via [sendMessage](https://core.telegram.org/bots/api#sendmessage). No redirect is followed. Each batch gets one attempt per channel with a 10-second socket timeout. A failed channel is reported independently. A two-device audit produces a webhook body like this one when delivery is enabled.

```json
{
  "run_id": "20260101T090000Z-0123456789",
  "mode": "audit",
  "counts": {"compliant": 1, "backed_up": 0, "drift": 1, "violation": 0, "error": 0},
  "policy_failures": 1,
  "event_count": 1,
  "findings": [{"name": "core-02", "status": "drift", "added": 1, "removed": 1, "event": "new", "severity": "high"}],
  "text": "NetDevOps audit 20260101T090000Z-0123456789\n1 drift, 1 failed checks, 0 errors, 2 devices\ncore-02  new  drift  +1 -1  high"
}
```

Each batch carries totals for the audited selection and up to 20 affected aliases. Each destination receives new or changed findings, a reminder after 24 hours by default (`--remind-hours 1` to `8760`), and a resolution after the device next passes. Successful batches are remembered independently. A failed batch and unsent rows remain eligible on the next selected run if still relevant. The retry uses the current state. No background queue runs between audits. A crash after delivery and before the transaction commits may cause a duplicate.

Device-level errors trigger an alert, but failures before the run starts or during final report writing may only be visible via the process exit status. Monitor the scheduler as well.

## Ansible and scheduling

The controller playbook uses the same Python interpreter as `ansible-playbook`. Install the CLI in that environment. Ansible's host inventory contains only localhost. The TOML file controls which network devices are collected. Use absolute paths for controller files.

```sh
ansible-playbook -i localhost, ansible/audit.yml \
  -e nca_live=true -e nca_inventory=/srv/nca/inventory.toml \
  -e nca_output=/srv/nca/runs -e nca_known_hosts=/srv/nca/known_hosts \
  -e nca_key_file=/srv/nca/archive.key -e nca_policy=/srv/nca/policy.toml \
  -e nca_golden_run="$APPROVED" -e nca_remind_hours=24 \
  -e nca_telegram=true -e nca_webhook=true
```

`nca_captures` changes the offline source. `nca_golden` overrides the baseline directory. `nca_workers` and `nca_timeout` tune collection. `nca_fail_on_drift=false` still fails on errors. Check mode skips the collection block.

For example, run the CLI every morning at 03:15 in the scheduler's timezone using a private Linux crontab. Adapt the absolute paths, provision NCA_KEY_FILE and credentials for the job, provide approved files in the default golden directory and ensure `flock` is available. Enable job failure monitoring. This example runs only after you install it.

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
