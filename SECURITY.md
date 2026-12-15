# Security policy

Use this tool only on devices you are authorized to audit. Restrict the service account to the minimum commands needed for collection and session setup. Pilot each OS build in a lab.

## Protect the controller

- Treat inventories, baseline directories, SSH trust files, output paths and the controller environment as trusted inputs. Anyone able to change the inventory can redirect connection attempts or select other environment variables. Keep only the intended credentials in the process environment.
- Obtain SSH host keys from an independently verified source. Never accept a new or changed fingerprint without verification.
- Place raw backups and diffs on encrypted storage outside the checkout. The program writes plaintext and requests owner-only permissions on POSIX. On Windows, configure the directory ACL yourself. Use an appropriate retention policy and protect exports and secondary copies.
- Store the checksum manifest independently if you need to detect deliberate modification. An attacker who can rewrite both data and manifest can recompute the hashes.
- Alert recipients receive device aliases, statuses and line counts. Use opaque aliases and trusted HTTPS destinations. A webhook URL and Telegram token are secrets.
- Use synthetic captures in automated tests. Never run untrusted pull request code with network access to production devices, private configurations, or live credentials.

## Reporting problems

Use GitHub private vulnerability reporting if available. Otherwise open a minimal issue requesting a private contact channel. Do not post credentials, live device names, full captures, raw diffs, connection logs or sensitive reproduction details. Rotate exposed credentials immediately.
