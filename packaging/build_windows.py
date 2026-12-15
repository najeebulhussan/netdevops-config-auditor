"""Build in a clean x64 environment. Test the actual extracted archive before release."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from importlib.metadata import distributions, version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "dist/NetAudit"


def make_icon():
    from PySide6.QtWidgets import QApplication

    from netdevops_config_auditor.desktop.widgets import icon

    app = QApplication([])
    path = ROOT / "build/NetAudit.ico"
    path.parent.mkdir(exist_ok=True)
    if not icon("mark", "#008879", 128).pixmap(256, 256).save(str(path), "ICO"):
        raise RuntimeError("Icon generation failed")
    app.quit()
    return str(path)


def notices():
    folder = BUNDLE / "notices"
    shutil.copytree("packaging/notices", folder)
    shutil.copy(Path(sys.base_prefix) / "LICENSE.txt", folder / "Python.txt")
    qt = version("PySide6-Essentials")
    base = f"https://download.qt.io/archive/qt/{qt.rsplit('.', 1)[0]}/{qt}"
    index = [
        "Build environment and third-party notices",
        f"Qt and Qt for Python (PySide6 and Shiboken) {qt} are included under LGPLv3.",
        "Copyright The Qt Company Ltd. and other contributors. See LGPL-3 and GPL-3.",
        "The unmodified shared libraries in _internal can be replaced. Modification",
        "and reverse engineering for debugging modifications are permitted.",
        "Upstream source archives for the included Qt libraries and Python bindings",
        f"{base}/single/",
        f"{base}/submodules/",
        f"https://code.qt.io/cgit/pyside/pyside-setup.git/tree/?h=v{qt}",
        "NAPALM and ntc-templates use Apache License 2.0. See Apache-2.0.",
        "The following list includes build tools as well as runtime components.",
        "",
    ]
    for dist in sorted(distributions(), key=lambda d: d.name.lower()):
        index.append(
            f"{dist.name} {dist.version}   https://pypi.org/project/{dist.name}/{dist.version}/"
        )
        for part in dist.files or []:
            if ".dist-info/" not in str(part) or not part.name.lower().startswith(
                ("license", "notice", "copying", "copyright")
            ):
                continue
            dst = folder / dist.name / part
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(part.locate(), dst)
    (folder / "Third-party.txt").write_text("\n".join(index), encoding="utf-8")


def build():
    if sys.platform != "win32" or sys.maxsize <= 2**32:
        raise RuntimeError("Use 64-bit Windows Python.")
    os.chdir(ROOT)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--windowed",
        "--onedir",
        "--noupx",
        "--name",
        "NetAudit",
        "--icon",
        make_icon(),
        "--log-level",
        "WARN",
        "--collect-data",
        "netdevops_config_auditor",
        "--collect-data",
        "netmiko",
        "--collect-data",
        "napalm",
        "--collect-data",
        "jnpr.junos",
        "--collect-submodules",
        "napalm",
        "--collect-data",
        "netutils",
        "--collect-submodules",
        "ncclient",
        "--recursive-copy-metadata",
        "napalm",
        "--copy-metadata",
        "netutils",
        "packaging/launch.py",
    ]
    subprocess.run(command, check=True)
    shutil.copy("LICENSE", BUNDLE)
    shutil.copy("packaging/README-Windows.txt", BUNDLE)
    shutil.copytree("examples", BUNDLE / "examples")
    notices()
    output = ROOT / "windows"
    output.mkdir(exist_ok=True)
    package = Path(
        shutil.make_archive(str(output / "NetAudit-Windows-x64"), "zip", "dist", "NetAudit")
    )
    with tempfile.TemporaryDirectory() as tmp:
        shutil.unpack_archive(package, tmp)
        program = Path(tmp) / "NetAudit/NetAudit.exe"
        result = subprocess.run(
            [str(program), "--self-test"],
            env={**os.environ, "NCA_BUILD_TEST": "1"},
            timeout=150,
            cwd=tmp,
            stdout=sys.stdout,
            stderr=sys.stderr,
        )
        log = Path(tmp) / "test-failure.log"
        if log.exists():
            print(log.read_text(encoding="utf8"))
        result.check_returncode()
    with package.open("rb") as source:
        print("Windows self-test passed. SHA256", hashlib.file_digest(source, "sha256").hexdigest())


if __name__ == "__main__":
    build()
