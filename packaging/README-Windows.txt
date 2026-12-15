NetDevOps Config Auditor  |  Windows x64

Verify the SHA-256 against SHA256SUMS on the official release page. This build
is unsigned. Extract the entire ZIP to a local folder before starting NetAudit.exe.
Keep the _internal folder alongside the executable. No installer is required.

Start offline
  1. Select core-01 in Fleet overview and click Review diff.
  2. In Run setup, keep Offline files and Audit against baseline selected.
  3. Choose examples\inventory.toml, examples\running for Captures, and
     examples\policy.toml for Policy. Baseline defaults to examples\golden.
  4. Click Check setup, then Run audit. Expect one Huawei change.
     These examples are synthetic. Leave notifications off.

Before live collection
  Use a private Windows account and NTFS folders accessible only to authorized
  operators. Generate an archive key in a separate protected folder and keep
  a recovery copy. Configure credentials before launch and verify SSH host keys.
  Use only approved inventories. See the desktop guide for a complete walkthrough.

Guide    https://github.com/najeebulhussan/netdevops-config-auditor/blob/main/docs/desktop.md
Source   https://github.com/najeebulhussan/netdevops-config-auditor
Notices  See LICENSE and notices\Third-party.txt for component licenses.
