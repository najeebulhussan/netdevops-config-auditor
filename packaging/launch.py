"""Entry point for the portable desktop and its offline release check."""

import os
import sys
import tempfile
import traceback
from pathlib import Path


def smoke_test():
    from napalm import get_network_driver
    from netmiko.huawei import HuaweiSSH

    from netdevops_config_auditor import crypto, engine
    from netdevops_config_auditor.desktop.window import Window, application

    if not (get_network_driver("ios") and HuaweiSSH):
        raise RuntimeError("SSH driver load failed")
    app = application()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        window = Window(root)
        window.show_demo()
        window.show()
        app.processEvents()
        if window.overview.grid.rowCount() != 12:
            raise RuntimeError("Demo did not render")
        sample = Path(sys.executable).parent / "examples"
        key = root / "key"
        crypto.create_key(key)
        form = window.setup
        form.inventory.edit.setText(str(sample / "inventory.toml"))
        form.captures.edit.setText(str(sample / "running"))
        form.policy.edit.setText(str(sample / "policy.toml"))
        form.key.edit.setText(str(key))
        result = engine.run(form.options())
        window.display(window.read(Path(result["directory"]), key))
        if result["counts"]["drift"] != 1 or not window.overview.snapshot.vault:
            raise RuntimeError("Encrypted audit failed")
        window.navigate(3)
        if window.history.grid.rowCount() != 1:
            raise RuntimeError("History missing")
        window.close()


def run():
    # Windowed executables have no console streams. Some drivers expect file objects.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")
    if sys.argv[1:] == ["--self-test"]:
        try:
            smoke_test()
        except Exception:
            traceback.print_exc()
            if os.environ.get("NCA_BUILD_TEST") == "1":
                with Path("test-failure.log").open("x", encoding="utf8") as log:
                    traceback.print_exc(file=log)
            return 1
        return 0
    from netdevops_config_auditor.desktop import main

    return main()


if __name__ == "__main__":
    from multiprocessing import freeze_support

    freeze_support()
    raise SystemExit(run())
