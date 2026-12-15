# Desktop guide

NetDevOps Config Auditor runs locally. Opening it builds an isolated synthetic fleet and makes no device connections. It uses the same audit engine, archive format and history index as the CLI and Ansible playbook.

![Desktop view of a synthetic network with drift, a policy violation and a collection error](desktop.png)

## Start on Windows x64

1. From the [release page](https://github.com/najeebulhussan/netdevops-config-auditor/releases/latest), download `NetAudit-Windows-x64.zip` and `SHA256SUMS` into the same folder. This is an **unsigned** portable build. Use the source installation below if your organization requires a signed executable.
2. Open PowerShell in the download folder. Verify the checksum against the published value. Stop if it differs.
3. Extract the complete ZIP and keep the `_internal` directory beside `NetAudit.exe`. Run as a normal user. No Python installation is needed for this build.

```powershell
$zip = 'NetAudit-Windows-x64.zip'
$actual = (Get-FileHash -Algorithm SHA256 $zip).Hash
$entry = @(Get-Content .\SHA256SUMS | Where-Object { $_ -match '  NetAudit-Windows-x64\.zip$' })
if ($entry.Count -ne 1 -or ($entry[0] -split '\s+')[0] -ne $actual) {
    throw 'Missing or mismatched release checksum'
}
Expand-Archive -LiteralPath $zip -DestinationPath .\NetAudit-0.3.0
& .\NetAudit-0.3.0\NetAudit\NetAudit.exe
```

A checksum detects a mismatched download. It cannot establish the identity of a publisher if the release page itself is compromised.

### Install with Python

From the checkout in an activated Python 3.11+ environment, install the GUI and SSH drivers together. For offline use, install only `.[desktop]`. Qt requires a supported graphical desktop and its platform libraries. If a minimal Ubuntu environment reports missing graphics libraries, install `libegl1`, `libgl1` and `libxkbcommon0` through its package manager. Use the [CLI](operations.md) on a headless controller.

```sh
python -m pip install ".[desktop,live]"
net-audit-desktop
```

## Rehearse an audit

Select **core-01** on the sample fleet and choose **Review diff**. The removed line is the approved time source. The added line is the observed one. Filter by **Policy** and select **dist-02** to see why a device can match an approved file and still fail a control.

To exercise a complete job, select **New audit**. Use the included `examples` folder beside the Windows executable or in the source checkout.

| Run setup field | Rehearsal value |
| --- | --- |
| Job, source | Audit against baseline, Offline files |
| Inventory | `examples/inventory.toml` |
| Devices | Leave blank for both devices |
| Captures | `examples/running` |
| Reference | Golden files |
| Baseline | Leave blank to use the inventory's sibling `golden` directory |
| Policy | `examples/policy.toml` |
| Save runs in | A private, writable local folder |
| Archive key | Choose **Generate key** in a separate protected folder to exercise encryption |
| Notifications | Leave both boxes clear |

Choose **Check setup**, inspect the results and click **Run audit**. Expect `edge-01` to pass and `core-02` to show one line added, one removed and a failed time-source check. Select **Run history** to reopen the result. To see the incident resolve, switch **Captures** to `examples/golden` and rerun with the same inventory, policy and output paths.

**Save paths** remembers locations in the current user's Qt settings, including the location of the archive key. It does not store key contents or credentials. On each launch the app defaults to offline input, golden files and notifications off. The device filter is temporary. Recheck the scope and file roles after switching modes or restarting. The sample fleet is temporary. User runs remain in the configured output directory.

## Collect from an authorized lab

1. Create an access-controlled folder outside the installation. Use a separate restricted folder for the archive key and keep a protected recovery copy. On Windows, check the NTFS permissions on both directories.
2. In **Inventory**, add one authorized device per firmware family. Use stable aliases. Enter only environment variable **names** in the credential fields. Saving creates a new TOML file and selects it in Run setup. Open a trusted existing inventory in Run setup directly to keep its original path and incident history.
3. Follow the [controller requirements](operations.md#first-backup) to arrange read-only privileges and independently verify SSH host keys. Inject credentials into the parent environment through your secret manager before starting the app. For a device on a nonstandard SSH port, use the matching `[host]:port` entry.
4. Choose **Backup only**, then **Live SSH**. Enter a single alias in **Devices** for a pilot, or specify several separated by commas. A blank field selects every inventory entry. Select the verified known-hosts file, output directory and an archive key. The desktop requires encryption for live jobs. Run **Check setup**. Local checks cannot establish network reachability, device privileges or successful authentication.
5. Select **Run backup**, expand the confirmation details and review every device and port before continuing. If any item is wrong, cancel and correct the trusted inventory. Let the job finish before closing the app.
6. Review the captures under your change-control process. Once approved, choose **Audit against baseline** and **Encrypted run** under **Reference**, then select the approved run directory. The application never promotes a backup automatically. To compare two saved runs without SSH, also select **Encrypted run** under **Source**. Both runs must use the same key.
7. Enable [webhook or Telegram notifications](operations.md#notifications) only for intended recipients. This applies even to offline jobs. Confirm delivery with a lab destination first. Alerts contain aliases, states and counts. Read the channel result at the bottom of Fleet overview.

For recurring checks use the [Ansible and scheduling guide](operations.md#ansible-and-scheduling). The desktop does not need to remain open.

## Review evidence and recover a file

- **Fleet overview** puts devices with findings first. Platform, free-text and result filters combine. **Export CSV** includes the visible rows only. It contains aliases and check counts, with no configuration lines.
- **Review diff** shows private text and can expose credentials. Avoid screen sharing. **Export backup** writes one plaintext configuration to a new file. Protect that file and limit its retention.
- **Run history** lists the latest 100 jobs for the chosen output root. Select a job and click **Open selected**, or use **Open run** to browse without the index. Choose the *expected* protection type and supply the trusted archive key when applicable. Keep original run folder names. The app verifies the archive and reads JSON. It never runs scripts from the saved HTML report.
- **Encrypted** indicates authenticated captures and diffs. Reports, history and exported CSV remain readable. Plaintext runs have unsigned checksums. Read the [security policy](../SECURITY.md) before handling real data.

## Common issues

| Symptom | Action |
| --- | --- |
| Missing environment variable | Launch from a process with the expected variables injected. Restart after changing the environment. |
| Archive fails verification | Check the original run name, complete file set and correct key. Preserve the failed copy for investigation. |
| Missing baseline for an initial collection | Choose **Backup only** and approve a reference separately. |
| Check setup passed, SSH failed | Verify reachability, fingerprint, privileges and session prompts in a controlled lab. |
| History appears empty | Check the output root and its private `.nca` index. Open a known run directly to verify the archive. |
| Windows cannot load a component | Confirm the entire ZIP is extracted, verify the checksum and follow your endpoint policy. |
