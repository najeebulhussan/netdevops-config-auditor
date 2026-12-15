# Contributing

Use Python 3.11 or newer. Run these commands inside an activated virtual environment on a Linux controller.

```sh
python -m pip install -e ".[live,ansible,dev]"
ruff format src tests
ruff check src tests
python -m unittest discover -s tests -v
ansible-playbook -i localhost, ansible/audit.yml -e nca_fail_on_drift=false
```

The SSH tests open ephemeral listeners on IPv4 loopback. They generate fresh host keys for synthetic devices and check which commands each driver sends. The alert tests intercept the HTTP client. Without the live extra, SSH tests are skipped.

Before proposing a new platform, add a minimal synthetic capture, a recognized end marker, and a loopback test of the command allowlist and host-key rejection. Keep configuration changes and interactive confirmations out of collectors. For a normalization rule, demonstrate both the ignored metadata and a real change that must still produce drift.

Use documentation addresses and fictional names in all fixtures. Check the staged file list before committing. Avoid production data even if you think the secrets are masked.
