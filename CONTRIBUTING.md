# Contributing

Use Python 3.11 or newer. Run these commands inside an activated virtual environment on a Linux controller.

```sh
python -m pip install -e ".[live,ansible,desktop,dev]"
ruff format src tests packaging
ruff check src tests packaging
python -m unittest discover -s tests -v
ansible-playbook -i localhost, ansible/audit.yml -e nca_fail_on_drift=false
```

The SSH tests open ephemeral listeners on IPv4 loopback. They generate fresh host keys for synthetic devices and check which commands each driver sends. The alert tests intercept the HTTP client. Without the live extra, SSH tests are skipped.

Before proposing a new platform, add a minimal synthetic capture, a recognized end marker, and a loopback test of the command allowlist and host-key rejection. Keep configuration changes and interactive confirmations out of collectors. For a normalization rule, demonstrate both the ignored metadata and a real change that must still produce drift.

Use documentation addresses and fictional names in all fixtures. Check the staged file list before committing. Avoid production data even if you think the secrets are masked.

## Browser and release checks

Install Playwright with `python -m pip install playwright` in the test environment to enable the report regression test.

```sh
python -m playwright install --only-shell chromium
NCA_BROWSER_TEST=1 python -m unittest discover -s tests -p test_dashboard.py
```

The test uses a generated offline fixture and exercises filters, expansion, keyboard input, mobile widths and CSV download. CI runs it on Python 3.12. The package job builds a wheel and source distribution, validates both with Twine and runs the demo from a clean wheel-only environment.

## Desktop and Windows packaging

Desktop tests run using the offscreen Qt platform. Install the desktop extra to exercise the actual widgets, including private review, confirmation and history. On a clean Windows x64 Python 3.12 environment, run the following from the checkout.

```powershell
python -m pip install ".[desktop,live]" "pyinstaller>=6.12,<7"
python packaging/build_windows.py
```

The build script creates an unsigned folder distribution with replaceable shared libraries, third-party notices and synthetic data. It extracts the ZIP to a temporary location and launches the bundled executable with `--self-test`. This loads both SSH drivers, builds the demo, runs an encrypted offline audit and reopens history. The manual release job waits for the Windows and Linux jobs to succeed.
