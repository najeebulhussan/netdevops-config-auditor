"""Local desktop entry point. Never starts a listener or contacts devices on launch."""

import logging
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from PySide6.QtCore import QSettings, QStandardPaths, Qt, QThread, Signal
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QWidget,
)

from .. import __version__, demo, history
from ..inventory import AuditError
from .model import read_run
from .overview import Overview
from .setup import Inventory, Setup
from .widgets import STYLE, Picker, button, card, icon, label, layout, populate, row, table


def message(exc):
    if isinstance(exc, AuditError):
        return str(exc)
    if isinstance(exc, sqlite3.Error):
        return "The history index is busy or unavailable. Check the output folder and active jobs."
    if isinstance(exc, FileExistsError):
        return "The file already exists. Select a new filename to preserve it."
    if isinstance(exc, OSError):
        return "Cannot access a local file. Check paths, permissions and disk space."
    return "The operation failed. Check the input format and installed drivers."


class Job(QThread):
    progress = Signal(int, int, str)

    def __init__(self, task, done):
        super().__init__()
        self.task = task
        self.done = done
        self.failure = None
        self.result = None

    def run(self):
        try:
            self.result = self.task(self.progress.emit)
        except Exception as exc:
            self.failure = message(exc)


class History(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        box = layout(self, margin=25, gap=16)
        box.addLayout(
            row(label("Run history", "h1"), None, button("Open run", app.open_run, "folder"))
        )
        box.addWidget(
            label(
                "Select an output directory to view its last 100 runs. Opening a run verifies the archive.",
                "muted",
                True,
            )
        )
        panel = card(box, 16, 14, 1)
        self.folder = Picker("Output directory", True)
        panel.addLayout(row(self.folder, button("Refresh", self.refresh, "clock")))
        self.grid = table(["Started (UTC)", "Source", "Job", "Devices", "Needs review", "Run ID"])
        self.grid.cellDoubleClicked.connect(lambda *_: self.open_selected())
        panel.addWidget(self.grid)
        self.note = label("", "muted", True)
        panel.addLayout(
            row(self.note, None, button("Open selected", self.open_selected, "folder", True))
        )
        self.folder.edit.textChanged.connect(self.invalidate)

    def invalidate(self):
        self.grid.setRowCount(0)
        self.note.setText("Refresh to read this output directory.")

    def refresh(self):
        self.invalidate()
        try:
            root = self.folder.path()
            if not root:
                raise AuditError("Choose an output directory first.")
            for r in history.runs(root):
                populate(
                    self.grid,
                    [
                        r["observed"][:19].replace("T", " "),
                        r["source"],
                        r["mode"],
                        r["devices"],
                        r["issues"],
                        r["run_id"],
                    ],
                )
            self.note.setText(f"{self.grid.rowCount()} recent runs")
            if self.grid.rowCount():
                self.grid.selectRow(0)
        except (AuditError, sqlite3.Error, OSError, RuntimeError) as exc:
            self.note.setText(message(exc))

    def open_selected(self):
        i = self.grid.currentRow()
        if i >= 0:
            self.app.open_path(self.folder.path() / self.grid.item(i, 5).text())


class Window(QMainWindow):
    def __init__(self, workspace: Path, *, remember=False):
        super().__init__()
        self.workspace = workspace
        self.job = None
        self.sample = None
        self.setWindowTitle("NetDevOps Config Auditor")
        self.setWindowIcon(icon("mark", "#009c87", 48))
        self.setMinimumSize(1090, 720)
        screen = self.screen().availableGeometry()
        self.resize(min(1360, screen.width() - 24), min(875, screen.height() - 48))
        holder = QWidget()
        holder.setObjectName("page")
        self.setCentralWidget(holder)
        frame = layout(holder, True, 0)
        side = QFrame()
        side.setObjectName("side")
        side.setFixedWidth(207)
        frame.addWidget(side)
        nav = layout(side, margin=15, gap=6)
        nav.addSpacing(14)
        logo = label()
        logo.setPixmap(icon("mark", "#68e8cf", 31).pixmap(31, 31))
        nav.addLayout(row(logo, label("NetDevOps", "brand"), None, gap=7))
        nav.addWidget(label("CONFIG AUDITOR", "tag"))
        nav.addSpacing(34)
        self.links = []
        for i, (name, glyph) in enumerate(
            [
                ("Fleet overview", "grid"),
                ("Run setup", "run"),
                ("Inventory", "device"),
                ("Run history", "clock"),
            ]
        ):
            w = button("  " + name, lambda checked=False, n=i: self.navigate(n), glyph, nav=True)
            w.setCheckable(True)
            nav.addWidget(w)
            self.links.append(w)
        nav.addStretch()
        nav.addWidget(button("  Load demo", self.show_demo, "mark", nav=True))
        nav.addWidget(button("  Quick guide", self.help, "help", nav=True))
        nav.addSpacing(18)
        nav.addWidget(label(f"Desktop   /   v{__version__}"))
        self.stack = QStackedWidget()
        frame.addWidget(self.stack, 1)
        self.overview = Overview(self)
        self.setup = Setup(
            self, workspace, QSettings("NetDevOps", "ConfigAuditor") if remember else None
        )
        self.inventory = Inventory(self)
        self.history = History(self)
        for w in (self.overview, self.setup, self.inventory, self.history):
            self.stack.addWidget(w)
        self.navigate(0)

    def navigate(self, index):
        self.stack.setCurrentIndex(index)
        for i, link in enumerate(self.links):
            link.setChecked(i == index)
        if index == 3:
            self.history.folder.edit.setText(self.setup.output.edit.text())
            self.history.refresh()

    def safe(self, task):
        try:
            return task()
        except Exception as exc:
            QMessageBox.warning(self, "Cannot complete operation", message(exc))

    def output_path(self, path):
        return Path(path)

    def create_text(self, path, text):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(text.encode("utf8"))

    def submit(self, task, done):
        if self.job:
            return
        self.centralWidget().setEnabled(False)
        self.setCursor(Qt.WaitCursor)
        self.job = Job(task, done)
        self.job.progress.connect(self.setup.update_progress)
        self.job.finished.connect(self.finish)
        self.job.start()

    def finish(self):
        job, self.job = self.job, None
        self.centralWidget().setEnabled(True)
        self.unsetCursor()
        self.setWindowTitle("NetDevOps Config Auditor")
        job.deleteLater()
        if job.failure:
            self.setup.state.setText("Job failed.")
            QMessageBox.warning(self, "Job failed", job.failure)
        else:
            self.safe(lambda: job.done(job.result))
        job.task = None
        job.result = None

    @staticmethod
    def read(path, key):
        return read_run(path, key)

    def show_demo(self):
        if not self.sample:
            self.sample = demo.demonstrate(self.workspace).parent
        self.display(self.read(self.sample, None), True)

    def display(self, pair, synthetic=False):
        snapshot, data = pair
        self.overview.show_run(snapshot, data, synthetic)
        if not synthetic:
            self.setup.state.setText("Run verified. See Fleet overview.")
        self.navigate(0)

    def open_run(self):
        path = QFileDialog.getExistingDirectory(self, "Open a verified run directory")
        if path:
            self.open_path(Path(path))

    def open_path(self, path):
        def choose():
            if not path.is_dir() or path.is_symlink():
                raise AuditError("Choose a local run directory.")
            choice = QMessageBox(self)
            choice.setWindowTitle("Verify run")
            choice.setText("Select the protection you expect for this run.")
            encrypted = choice.addButton("Use archive key", QMessageBox.AcceptRole)
            plain = choice.addButton("Unsigned plaintext", QMessageBox.ActionRole)
            choice.addButton(QMessageBox.Cancel)
            choice.setDefaultButton(encrypted)
            choice.exec()
            if choice.clickedButton() == encrypted:
                origin = self.setup.key.path()
                key = QFileDialog.getOpenFileName(
                    self, "Choose the trusted archive key", str(origin or "")
                )[0]
                if not key:
                    return
                key = Path(key)
            elif choice.clickedButton() == plain:
                key = None
            else:
                return
            self.submit(lambda _: self.read(path, key), self.display)

        self.safe(choose)

    def closeEvent(self, event):
        if self.job:
            event.ignore()
            self.setWindowTitle("Job in progress — close after completion")
        else:
            event.accept()

    def help(self):
        QMessageBox.information(
            self,
            "Quick guide",
            "1. Inventory   Add authorized Cisco IOS and Huawei VRP devices, then save a new TOML file.\n\n"
            "2. Run setup   Choose offline .cfg files, a verified encrypted run or live SSH. Use Backup only for first collection. Live SSH requires an archive encryption key, verified OpenSSH host keys and environment credentials set before launch.\n\n"
            "3. Check setup   Fix missing files or variables. Review the exact device list before connecting.\n\n"
            "4. Fleet overview   Filter findings and select a device. Review diff can display private lines. Export backup creates a plaintext file.\n\n"
            "5. Run history   Reopen completed jobs from the original output directory. Keep the original run folder name and key.",
        )


def application():
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("NetDevOps Config Auditor")
    app.setStyle("Fusion")
    fonts = set(QFontDatabase.families())
    app.setFont(
        QFont(next((f for f in ("Segoe UI", "Inter", "Noto Sans") if f in fonts), "Arial"), 10)
    )
    app.setStyleSheet(STYLE)
    for name in ("napalm", "netmiko", "paramiko"):
        logger = logging.getLogger(name)
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
    return app


def launch():
    app = application()
    with tempfile.TemporaryDirectory(prefix="net-audit-sample-") as work:
        win = Window(Path(work), remember=True)
        win.setup.output.edit.setText(
            win.setup.settings.value(
                "output",
                str(
                    Path(QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation))
                    / "runs"
                ),
            )
        )
        win.show_demo()
        win.show()
        return app.exec()
