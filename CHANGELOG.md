# Changelog

## 0.3.0 · 15 December 2026

### Desktop and local readiness checks

- Added a [native desktop](docs/desktop.md) with an isolated 12-device demo, inventory editor, job progress, encrypted replay, private diff review, filtered CSV export and recent run history.
- Added an unsigned Windows x64 ZIP with SSH drivers and synthetic examples. The Windows job extracts and launches the packaged executable offscreen before publishing.
- Added `net-audit doctor` with structured JSON output, local file checks, driver imports, SSH host entry lookup and notification environment validation.
- Desktop runs check for inventory changes after operator review. Live desktop collection requires an archive key. SSH and notification jobs prompt for confirmation.
- CLI-only installs retain the existing command syntax, report schema and archive format. The desktop extra is optional. No migration from 0.2 is required.

## 0.2.0 · 15 December 2026

### Upgrade notes

- Live collection now requires a private key file or an explicit plaintext override. Follow the [migration guide](docs/operations.md#migration-from-01) before upgrading scheduled jobs.
- Report schema 2 adds policy violations, incident state and recent observations. Legacy plaintext runs remain verifiable without a key.
- A run now holds a single writer lock per output root. Use separate roots for independent concurrent jobs.

### Added

- Encrypted captures and diffs, authenticated manifests, single-file local recovery and verified in-memory replay.
- Required and forbidden lines with severity levels and device platform selectors. A matching baseline can still fail a control.
- Per-destination incident tracking, reminders, recovery messages and independent retry on the next audit.
- Searchable offline report with CSV export, a 12-observation device history, and an isolated demo.
- Ansible support for key files, encrypted baselines, policy checks and reminder intervals.

### Validation

The regression suite uses synthetic files, loopback SSH simulators and intercepted notification requests. Validate device firmware, privileges and alert endpoints in a lab before a live rollout.

## 0.1.0 · 15 December 2026

Initial CLI with Cisco IOS and Huawei VRP collection, offline replay, golden diffs, summaries, optional alerts, Ansible orchestration and file verification.
