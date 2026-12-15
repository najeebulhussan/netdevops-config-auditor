import csv
import io
import os
import tempfile
import time
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from netdevops_config_auditor import crypto
from netdevops_config_auditor.desktop.model import csv_report, read_run, serialize
from netdevops_config_auditor.inventory import AuditError, inventory

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class EditorTests(unittest.TestCase):
    def test_inventory_round_trip_and_validation(self):
        row = ["edge-03", "ios", "192.0.2.32", "2222", "OPS_USER", "OPS_PASSWORD", ""]
        with tempfile.TemporaryDirectory() as tmp:
            name = Path(tmp) / "inventory.toml"
            name.write_text(serialize([row]))
            device = inventory(name)[0]
            self.assertEqual(device.password_env, "OPS_PASSWORD")
            self.assertEqual(device.port, 2222)
            self.assertIsNone(device.enable_env)
        with self.assertRaises(AuditError):
            serialize([row, row])
        with self.assertRaises(AuditError):
            serialize([["=A1", *row[1:]]])
        with self.assertRaises(AuditError):
            serialize([[*row[:3], "port", *row[4:]]])


@unittest.skipUnless(find_spec("PySide6"), "install the desktop extra")
class DesktopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from netdevops_config_auditor.desktop.window import application

        cls.app = application()

    def setUp(self):
        from PySide6.QtWidgets import QMessageBox

        from netdevops_config_auditor.desktop.window import Window

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / "runs"
        self.window = Window(self.root)
        self.addCleanup(self.window.close)
        self.form = self.window.setup
        self.form.key.edit.clear()
        self.form.inventory.edit.setText(str(EXAMPLES / "inventory.toml"))
        self.form.captures.edit.setText(str(EXAMPLES / "running"))
        self.form.policy.edit.setText(str(EXAMPLES / "policy.toml"))
        self.form.output.edit.setText(str(self.output))
        self.window.show()
        self.app.processEvents()
        warnings = patch.object(QMessageBox, "warning")
        self.warning = warnings.start()
        self.addCleanup(warnings.stop)

    def complete(self):
        deadline = time.monotonic() + 25
        while self.window.job and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.assertIsNone(self.window.job)
        self.warning.assert_not_called()
        self.assertTrue(self.window.centralWidget().isEnabled())

    def test_sample_filters_csv_and_diff(self):
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QPlainTextEdit

        self.window.show_demo()
        fleet = self.window.overview
        self.assertEqual(fleet.grid.rowCount(), 12)
        fleet.filters.setCurrentIndex(1)
        self.assertEqual(fleet.grid.rowCount(), 4)
        fleet.vendor.setCurrentIndex(2)
        self.assertEqual(fleet.grid.rowCount(), 2)
        fleet.search.setText("CORE-01")
        data = list(csv.reader(io.StringIO(csv_report(fleet.visible))))
        self.assertEqual(len(data), 2)
        self.assertEqual(data[1][0], "core-01")
        self.assertNotIn("ntp-service", str(data))
        seen = []

        def inspect():
            dialog = self.app.activeModalWidget()
            seen.append(dialog.findChild(QPlainTextEdit).toPlainText())
            dialog.accept()

        QTimer.singleShot(0, inspect)
        fleet.inspect()
        self.assertIn("+ntp-service", seen[0])
        fleet.search.setText("none")
        self.assertFalse(fleet.review.isEnabled())
        self.assertFalse(fleet.csv.isEnabled())
        self.assertFalse(fleet.export.isEnabled())

    def test_encrypted_audit_history_and_tamper(self):
        key = self.root / "audit.key"
        crypto.create_key(key)
        self.form.key.edit.setText(str(key))
        self.window.navigate(1)
        self.form.check.click()
        self.complete()
        self.assertFalse(self.output.exists())
        self.assertIn("0 errors", self.form.state.text())
        self.form.run.click()
        self.complete()
        self.assertEqual(self.form.progress.value(), 100)
        self.assertEqual(self.window.stack.currentIndex(), 0)
        self.assertTrue(self.window.overview.snapshot.vault)
        self.assertEqual(self.window.overview.selected["name"], "core-02")
        self.window.navigate(3)
        grid = self.window.history.grid
        self.assertEqual(grid.rowCount(), 1, self.window.history.note.text())
        self.assertEqual(grid.item(0, 4).text(), "1")
        directory = self.output / grid.item(0, 5).text()
        self.assertEqual(len(read_run(directory, key)[1]["devices"]), 2)
        (directory / "report.json").write_text("{}")
        with self.assertRaises(AuditError):
            read_run(directory, key)

    def test_explicit_scope_rejects_invalid_alias_and_limits_job(self):
        self.form.scope.setText("edge-01,")
        with self.assertRaises(AuditError):
            self.form.options()
        self.form.scope.setText("unknown")
        self.form.run.click()
        self.assertFalse(self.output.exists())
        self.form.scope.setText("edge-01")
        self.form.run.click()
        self.complete()
        self.assertEqual([r["name"] for r in self.window.overview.items], ["edge-01"])

    def test_invalid_setup_does_not_collect(self):
        self.form.captures.edit.setText(str(self.root))
        self.form.run.click()
        self.complete()
        self.assertIn("missing", self.form.feedback.toPlainText())
        self.assertFalse(self.output.exists())

    def test_notification_requires_explicit_confirmation(self):
        from PySide6.QtWidgets import QMessageBox

        self.form.webhook.setChecked(True)
        with (
            patch.dict(os.environ, {"NCA_WEBHOOK_URL": "https://example.org/alerts"}),
            patch.object(QMessageBox, "exec", return_value=QMessageBox.No) as dialog,
            patch("netdevops_config_auditor.engine.run") as run,
        ):
            self.form.run.click()
            self.complete()
            dialog.assert_called_once()
            run.assert_not_called()
            self.assertIn("Cancelled", self.form.state.text())

    def test_backup_only_and_non_overwriting_files(self):
        self.form.mode.setCurrentIndex(1)
        self.form.golden.edit.setText(str(self.root / "no-golden"))
        self.form.run.click()
        self.complete()
        self.assertTrue(all(r["status"] == "backed_up" for r in self.window.overview.visible))
        path = self.root / "operator.csv"
        self.window.create_text(path, "original")
        with self.assertRaises(FileExistsError):
            self.window.create_text(path, "replacement")
        self.assertEqual(path.read_text(), "original")
