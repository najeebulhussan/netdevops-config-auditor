# Security policy

Use this tool only on devices you are authorized to audit. Restrict the service account to the minimum commands needed for collection and session setup. Pilot each OS build in a lab.

## Protect the controller

- Treat inventories, baseline directories, SSH trust files, output paths and the controller environment as trusted inputs. Anyone able to change the inventory can redirect connection attempts or select other environment variables. Keep only the intended credentials in the process environment.
- Obtain SSH host keys from an independently verified source. Never accept a new or changed fingerprint without verification.
- Place raw backups and diffs on encrypted storage outside the checkout. Live collection requires an encryption key unless explicitly overridden. Plaintext offline files, exports, reports and local history need access controls. The program requests owner-only permissions on POSIX. On Windows, configure the directory ACL yourself. Use an appropriate retention policy and protect exports and secondary copies.
- A keyed run encrypts each backup and diff with AES-256-GCM and a fresh 96-bit nonce. HKDF-SHA256 derives separate per-run encryption and manifest keys from the random 32-byte master key. The authenticated data binds the run and relative path. The HMAC-SHA256 manifest covers the file hashes, including both readable reports. Use the expected key for verification. Anyone holding the key can create valid runs. Protect against replay or deletion by keeping independent records of expected run IDs.
- Plaintext archives have unsigned hashes. Anyone with write access can recalculate those hashes. Keep independent trusted manifests for legacy data. Keep keys outside run directories, separate from shared backups, and preserve a protected recovery copy. The history index contains aliases, timestamps and issue fingerprints. A compromised index can affect notifications.
- Alert recipients receive device aliases, statuses and line counts. Use opaque aliases and trusted HTTPS destinations. A webhook URL and Telegram token are secrets.
- Use synthetic captures in automated tests. Never run untrusted pull request code with network access to production devices, private configurations, or live credentials.

## Reporting problems

Use GitHub private vulnerability reporting if available. Otherwise open a minimal issue requesting a private contact channel. Do not post credentials, live device names, full captures, raw diffs, connection logs or sensitive reproduction details. Rotate exposed credentials immediately.
