"""Local setup and inventory views. No credential values are stored or entered here."""

import os
from argparse import Namespace
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QWidget,
)

from .. import crypto, doctor, engine
from ..inventory import AuditError, inventory
from .model import COLUMNS, serialize
from .widgets import Number, Picker, button, card, combo, label, layout, line, populate, row, table


class Setup(QWidget):
    def __init__(self, app, output, settings: QSettings | None):
        super().__init__()
        self.app = app
        self.settings = settings
        base = layout(self, margin=25, gap=16)
        base.addLayout(
            row(label("Run setup", "h1"), None, button("Save paths", self.save_paths, "check"))
        )
        base.addWidget(
            label("Review trusted local inputs before running a read-only job.", "muted")
        )
        area = layout(horizontal=True, gap=16)
        base.addLayout(area, 1)
        config = card(area, 15, 12, 1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        panel = QWidget()
        panel.setStyleSheet("QWidget#inputs {background:white;}")
        panel.setObjectName("inputs")
        fields = layout(panel, gap=12)
        scroll.setWidget(panel)
        config.addWidget(scroll)
        fields.addWidget(label("Collection", "h2"))
        self.form = QFormLayout()
        self.form.setVerticalSpacing(11)
        self.form.setHorizontalSpacing(14)
        fields.addLayout(self.form)
        self.mode = combo(["Audit against baseline", "Backup only"])
        self.source = combo(["Offline files", "Encrypted run", "Live SSH"])
        self.inventory = Picker("Inventory TOML")
        self.scope = QLineEdit()
        self.scope.setAccessibleName("Device aliases")
        self.scope.setPlaceholderText("All devices, or enter comma-separated aliases")
        self.scope.textChanged.connect(self.reset)
        self.captures = Picker("Directory of device .cfg files", True)
        self.reference = combo(["Golden files", "Encrypted run"])
        self.golden = Picker("Default: golden beside inventory", True)
        self.policy = Picker("Optional policy TOML")
        self.output = Picker("Local output directory", True)
        self.output.edit.setText(str(output))
        self.known = Picker("Verified OpenSSH file")
        self.known.edit.setText(str(Path.home() / ".ssh" / "known_hosts"))
        self.key = Picker("Optional for offline files")
        self.key.edit.setText(os.environ.get("NCA_KEY_FILE", ""))
        self.paths = {
            "inventory": self.inventory,
            "captures": self.captures,
            "golden": self.golden,
            "policy": self.policy,
            "output": self.output,
            "known": self.known,
            "key": self.key,
        }
        if settings:
            for name, control in self.paths.items():
                if settings.contains(name):
                    control.edit.setText(str(settings.value(name)))
        self.workers = Number()
        self.workers.setRange(1, 32)
        self.workers.setValue(4)
        self.timeout = Number()
        self.timeout.setRange(1, 600)
        self.timeout.setValue(30)
        self.timeout.setSuffix(" s")
        for title, control in [
            ("Job", self.mode),
            ("Source", self.source),
            ("Inventory", self.inventory),
            ("Devices", self.scope),
            ("Captures", self.captures),
            ("Known hosts", self.known),
            ("Reference", self.reference),
            ("Baseline", self.golden),
            ("Policy", self.policy),
            ("Save runs in", self.output),
            ("Archive key", self.key),
        ]:
            self.form.addRow(title, control)
        self.webhook = QCheckBox("Webhook")
        self.telegram = QCheckBox("Telegram")
        fields.addLayout(
            row(
                button("Generate key", self.generate_key, "lock"),
                None,
                label("Workers", "muted"),
                self.workers,
                label("Timeout", "muted"),
                self.timeout,
            )
        )
        fields.addWidget(line())
        fields.addLayout(row(label("Notifications"), self.webhook, self.telegram, None))
        fields.addWidget(
            label(
                "Credentials and alert settings come from environment variables. No password is saved in the inventory.",
                "muted",
                True,
            )
        )
        fields.addStretch()
        right = card(area, 16, 12)
        right.parentWidget().setFixedWidth(312)
        right.addWidget(label("Readiness checks", "h2"))
        right.addWidget(
            label("Checks stay local. No SSH connection or message delivery.", "muted", True)
        )
        self.feedback = QPlainTextEdit()
        self.feedback.setReadOnly(True)
        self.feedback.setPlaceholderText(
            "Select your inventory and source, then check setup. Live jobs require a private archive key."
        )
        right.addWidget(self.feedback, 1)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        right.addWidget(self.progress)
        self.state = label("Ready to configure", "muted", True)
        right.addWidget(self.state)
        self.check = button("Check setup", lambda: self.start(False), "shield")
        self.run = button("Run audit", lambda: self.start(True), "run", True)
        right.addWidget(self.check)
        right.addWidget(self.run)
        for item in [self.mode, self.source, self.reference]:
            item.currentIndexChanged.connect(self.adjust)
        for picker in self.paths.values():
            picker.edit.textChanged.connect(self.reset)
        for check in [self.webhook, self.telegram]:
            check.toggled.connect(self.reset)
        self.adjust()

    def reset(self):
        self.feedback.clear()
        self.progress.setValue(0)
        self.state.setText("Ready to check")

    def adjust(self):
        backup = self.mode.currentIndex() == 1
        live = self.source.currentIndex() == 2
        self.form.setRowVisible(self.known, live)
        self.form.setRowVisible(self.captures, not live)
        for item in (self.reference, self.golden, self.policy):
            self.form.setRowVisible(item, not backup)
        self.captures.edit.setPlaceholderText(
            "Encrypted run directory"
            if self.source.currentIndex() == 1
            else "Directory of device .cfg files"
        )
        self.golden.edit.setPlaceholderText(
            "Approved run directory"
            if self.reference.currentIndex()
            else "Default: golden beside inventory"
        )
        self.timeout.setEnabled(live)
        self.run.setText("Run backup" if backup else "Run audit")
        self.reset()

    def save_paths(self):
        if self.settings is None:
            return
        for name, control in self.paths.items():
            self.settings.setValue(name, control.edit.text())
        self.settings.sync()
        self.state.setText(
            "Paths saved for this user."
            if self.settings.status() == QSettings.NoError
            else "Could not save paths."
        )

    def generate_key(self):
        path = QFileDialog.getSaveFileName(
            self, "Create a new key outside your backups", "archive.key", "Archive key (*.key)"
        )[0]
        if path:

            def create():
                crypto.create_key(Path(path))
                self.key.edit.setText(path)
                self.state.setText("Key created. Keep a separate recovery copy.")

            self.app.safe(create)

    def options(self):
        inventory_path = self.inventory.path()
        source = self.source.currentIndex()
        audit = self.mode.currentIndex() == 0
        captures = self.captures.path()
        golden = self.golden.path()
        approved = self.reference.currentIndex() == 1
        if not inventory_path or not self.output.path():
            raise AuditError("Choose an inventory file and an output directory.")
        if source != 2 and not captures:
            raise AuditError("Select the capture or run directory.")
        if approved and audit and not golden:
            raise AuditError("Choose an approved encrypted run.")
        scope = self.scope.text().strip()
        aliases = [a.strip() for a in scope.split(",")] if scope else None
        if aliases and (not all(aliases) or len(set(aliases)) != len(aliases)):
            raise AuditError("Enter distinct aliases separated by commas, with no empty items.")
        return Namespace(
            mode="audit" if audit else "backup",
            inventory=inventory_path,
            device=aliases,
            live=source == 2,
            offline=captures if source == 0 else None,
            replay_run=captures if source == 1 else None,
            golden=golden if audit and not approved else None,
            golden_run=golden if audit and approved else None,
            policy=self.policy.path() if audit else None,
            output=self.output.path(),
            key_file=self.key.path(),
            allow_plaintext=False,
            known_hosts=self.known.path() or Path.home() / ".ssh" / "known_hosts",
            workers=self.workers.value(),
            timeout=self.timeout.value(),
            remind_hours=24,
            notify=[
                k
                for k, w in [("webhook", self.webhook), ("telegram", self.telegram)]
                if w.isChecked()
            ],
        )

    def start(self, run):
        self.reset()
        try:
            args = self.options()
            devices = engine.select_devices(args)
        except (AuditError, OSError, RuntimeError) as exc:
            self.feedback.setPlainText(
                str(exc) if isinstance(exc, AuditError) else "Check local paths."
            )
            self.state.setText("Setup needs attention")
            return
        self.state.setText("Checking local inputs…")
        self.app.submit(
            lambda _: doctor.check(args, devices=devices),
            lambda info: self.checked(info, args, devices, run),
        )

    def checked(self, info, args, devices, run):
        self.feedback.setPlainText(
            "\n\n".join(
                f"{r['status'].upper()}   {r['check']}\n{r['message']}" for r in info["checks"]
            )
        )
        self.state.setText(f"{info['errors']} errors   /   {info['warnings']} warnings")
        if info["errors"] or not run:
            return
        if args.live or args.notify:
            lines = [f"{len(devices)} devices via SSH" if args.live else "Local input files"]
            if args.notify:
                lines.append(
                    "Incident summaries may be sent via " + " and ".join(args.notify) + "."
                )
            if args.live:
                lines.append("Use only trusted inventories and authorized devices.")
            dialog = QMessageBox(
                QMessageBox.Question,
                "Confirm collection",
                "\n".join(lines),
                QMessageBox.Yes | QMessageBox.No,
                self,
            )
            dialog.setDefaultButton(QMessageBox.No)
            dialog.setDetailedText(
                "\n".join(f"{d.name}   {d.host}:{d.port}   {d.platform}" for d in devices)
            )
            if dialog.exec() != QMessageBox.Yes:
                self.state.setText("Cancelled before collection.")
                return
        self.state.setText("Collecting…")

        def perform(progress):
            data = engine.run(args, progress=progress, approved_devices=devices)
            return self.app.read(Path(data["directory"]), args.key_file)

        self.app.submit(perform, self.app.display)

    def update_progress(self, n, total, name):
        self.progress.setValue(round(100 * n / total))
        self.state.setText(f"{n} of {total} processed   /   {name}")


class Inventory(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        base = layout(self, margin=25, gap=18)
        base.addLayout(
            row(
                label("Device inventory", "h1"),
                None,
                button("Open inventory", self.load, "folder"),
                button("Add device", lambda: self.edit(True), "plus", True),
            )
        )
        base.addWidget(
            label(
                "Use aliases and environment variable names. Store actual credentials outside the inventory.",
                "muted",
                True,
            )
        )
        panel = card(base, 18, 14, 1)
        self.table = table(
            ["Alias", "OS", "Host", "Port", "User variable", "Password variable", "Enable variable"]
        )
        self.table.cellDoubleClicked.connect(lambda *_: self.edit(False))
        panel.addWidget(self.table, 1)
        self.status = label("Add the first device or open a TOML inventory.", "muted", True)
        panel.addWidget(self.status)
        panel.addLayout(
            row(
                button("Edit device", lambda: self.edit(False)),
                button("Remove row", self.remove),
                None,
                button("Save and use inventory", self.save, "check", True),
            )
        )

    def rows(self):
        return [
            [self.table.item(i, j).text() for j in range(len(COLUMNS))]
            for i in range(self.table.rowCount())
        ]

    def load(self):
        path = QFileDialog.getOpenFileName(
            self, "Open an inventory", "", "Inventory (*.toml);;All files (*)"
        )[0]
        if not path:
            return

        def work():
            devices = inventory(Path(path))
            if (
                self.table.rowCount()
                and QMessageBox.question(
                    self,
                    "Replace editor rows",
                    "Replace the current inventory in the editor?",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                != QMessageBox.Yes
            ):
                return
            self.table.setRowCount(0)
            for d in devices:
                populate(self.table, [getattr(d, name) or "" for name in COLUMNS])
            self.status.setText(
                f"{len(devices)} devices loaded. Save a copy to use this inventory."
            )

        self.app.safe(work)

    def remove(self):
        i = self.table.currentRow()
        if i >= 0:
            self.table.removeRow(i)
            self.status.setText("Row removed from the editor. The original file is unchanged.")

    def edit(self, add):
        rows = self.rows()
        i = self.table.currentRow()
        if not add and i < 0:
            self.status.setText("Select a device first.")
            return
        initial = ["", "ios", "", "22", "NCA_USERNAME", "NCA_PASSWORD", ""] if add else rows[i]
        dialog = QDialog(self)
        dialog.setWindowTitle("Add device" if add else "Edit device")
        dialog.setMinimumWidth(475)
        content = layout(dialog, gap=14, margin=20)
        form = QFormLayout()
        content.addLayout(form)
        inputs = []
        for j, title in enumerate(
            [
                "Alias",
                "Platform",
                "Hostname or IP",
                "Port",
                "Username variable",
                "Password variable",
                "Enable variable (IOS)",
            ]
        ):
            if j == 1:
                field = combo(["ios", "vrp"])
                field.setCurrentText(initial[j])
            else:
                field = QLineEdit(initial[j])
            form.addRow(title, field)
            inputs.append(field)
        message = label(
            "Enter environment names only. Leave enable blank unless needed.", "muted", True
        )
        content.addWidget(message)

        def accept():
            values = [
                field.currentText() if j == 1 else field.text().strip()
                for j, field in enumerate(inputs)
            ]
            new = rows + [values] if add else rows[:i] + [values] + rows[i + 1 :]
            try:
                serialize(new)
            except AuditError as exc:
                message.setText(str(exc))
                return
            if add:
                populate(self.table, values)
            else:
                for j, value in enumerate(values):
                    self.table.item(i, j).setText(value)
            self.status.setText(f"{len(new)} devices in this draft. Save to use the inventory.")
            dialog.accept()

        content.addLayout(
            row(None, button("Cancel", dialog.reject), button("Apply", accept, "check", True))
        )
        dialog.exec()
        dialog.deleteLater()

    def save(self):
        def go():
            text = serialize(self.rows())
            path = QFileDialog.getSaveFileName(
                self, "Save a new inventory", "inventory.toml", "Inventory (*.toml)"
            )[0]
            if path:
                self.app.create_text(Path(path), text)
                self.app.setup.inventory.edit.setText(path)
                self.status.setText("Inventory saved and selected.")
                self.app.navigate(1)

        self.app.safe(go)
