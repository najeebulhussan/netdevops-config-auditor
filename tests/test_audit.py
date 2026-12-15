import contextlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netdevops_config_auditor.archive import verify
from netdevops_config_auditor.cli import main
from netdevops_config_auditor.compare import lines
from netdevops_config_auditor.inventory import AuditError, inventory

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = shutil.copytree(EXAMPLES, self.root / "input")
        self.inv = self.data / "inventory.toml"
        self.running = self.data / "running"
        self.golden = self.data / "golden"
        self.output = self.root / "out"

    def invoke(self, mode="audit", *options, source=None):
        source = source or ["--offline", str(self.running)]
        argv = [mode, "-i", str(self.inv), "--json", "-o", str(self.output), *source, *options]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        self.assertEqual(stderr.getvalue(), "")
        report = json.loads(stdout.getvalue())
        directory = Path(report["directory"])
        self.assertEqual(code, report["exit_code"])
        self.assertEqual(report, json.loads((directory / "report.json").read_text()))
        verify(directory)
        return report, directory

    def test_demo_detects_drift_and_preserves_backups(self):
        with patch("netdevops_config_auditor.engine.collect") as ssh:
            report, run = self.invoke()
        ssh.assert_not_called()
        self.assertEqual(report["exit_code"], 1)
        ios, vrp = report["devices"]
        self.assertEqual(ios["status"], "compliant")
        self.assertEqual((vrp["status"], vrp["added"], vrp["removed"]), ("drift", 1, 1))
        self.assertIn("+ntp-service unicast-server 192.0.2.124", (run / vrp["diff"]).read_text())
        for row in (ios, vrp):
            cfg = self.running / f"{row['name']}.cfg"
            self.assertEqual((run / row["backup"]).read_bytes(), cfg.read_bytes())
        self.assertEqual(report["counts"]["error"], 0)
        self.assertEqual(len(ios["baseline_sha256"]), 64)

    def test_clean_fleet_no_alert(self):
        with patch("netdevops_config_auditor.notify._post") as post:
            report, _ = self.invoke(
                "audit", "--notify", "webhook", source=["--offline", str(self.golden)]
            )
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["notifications"], {"webhook": "skipped"})
        post.assert_not_called()

    def test_backup_then_replay_without_baseline_writes(self):
        shutil.rmtree(self.golden)
        report, run = self.invoke("backup")
        self.assertEqual(report["counts"]["backed_up"], 2)
        self.assertEqual(report["exit_code"], 0)
        self.assertFalse(self.golden.exists())
        replay, second = self.invoke("audit", "--golden", str(run / "backups"))
        self.assertNotEqual(run, second)
        self.assertEqual(replay["counts"]["compliant"], 2)

    def test_missing_baseline_retains_backup_and_takes_precedence_over_drift(self):
        (self.golden / "edge-01.cfg").unlink()
        report, run = self.invoke()
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["devices"][0]["error"], "missing_baseline")
        self.assertEqual(report["devices"][1]["status"], "drift")
        self.assertTrue((run / "backups" / "edge-01.cfg").is_file())
        self.assertFalse((self.golden / "edge-01.cfg").exists())

    def test_bad_baseline_never_passes(self):
        (self.golden / "edge-01.cfg").write_text("hostname edge-01")
        report, _ = self.invoke()
        self.assertEqual(report["devices"][0]["error"], "invalid_baseline")

    def test_truncated_input_is_not_backed_up(self):
        (self.running / "core-02.cfg").write_text("sysname core-02\n#")
        report, run = self.invoke()
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["devices"][1]["error"], "invalid_capture")
        self.assertFalse((run / "backups" / "core-02.cfg").exists())

    def test_secret_change_is_detected_and_confined_to_private_files(self):
        for folder, secret in (
            (self.golden, "SYNTHETIC-BEFORE"),
            (self.running, "SYNTHETIC-AFTER"),
        ):
            (folder / "edge-01.cfg").write_text(f"hostname edge-01\nexample value {secret}\nend\n")
        with (
            patch("netdevops_config_auditor.notify._post") as post,
            patch.dict(os.environ, NCA_WEBHOOK_URL="https://alert.invalid/endpoint"),
        ):
            report, run = self.invoke("audit", "--notify", "webhook")
        self.assertEqual(report["counts"]["drift"], 2)
        for text in (str(report), (run / "report.html").read_text(), str(post.call_args)):
            self.assertNotIn("SYNTHETIC-", text)
        self.assertIn("SYNTHETIC-AFTER", (run / "diffs" / "edge-01.diff").read_text())

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_archive_modes(self):
        _, run = self.invoke()
        for path in [run, *run.rglob("*")]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)

    def test_manifest_detects_file_changes_deletions_and_untracked_files(self):
        for change in ("modify", "delete", "extra", "broken_manifest"):
            with self.subTest(change=change):
                _, run = self.invoke()
                path = run / "backups" / "edge-01.cfg"
                if change == "modify":
                    path.write_bytes(b"x")
                elif change == "delete":
                    path.unlink()
                elif change == "extra":
                    (run / "diffs" / "unlisted.diff").touch()
                else:
                    (run / "checksums.json").write_text("not-json")
                with self.assertRaises(AuditError):
                    verify(run)

    def test_no_credentials_or_keys_never_contact_a_device(self):
        keyfile = self.root / "known"
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("netdevops_config_auditor.collect._ios") as ios,
            patch("netdevops_config_auditor.collect._vrp") as vrp,
        ):
            for reason in ["missing_known_hosts", "missing_credential"]:
                report, _ = self.invoke(
                    source=["--live", "--allow-plaintext", "--known-hosts", str(keyfile)]
                )
                self.assertEqual([row["error"] for row in report["devices"]], [reason] * 2)
                keyfile.touch()
            ios.assert_not_called()
            vrp.assert_not_called()

    def test_both_alert_failures_are_recorded_without_exposing_urls(self):
        with patch.dict(
            os.environ,
            NCA_WEBHOOK_URL="http://private.invalid/secret-url",
            NCA_TELEGRAM_TOKEN="bad",
        ):
            report, _ = self.invoke("audit", "--notify", "telegram", "--notify", "webhook")
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["notifications"], {"telegram": "failed", "webhook": "failed"})
        self.assertNotIn("secret-url", str(report))

    def test_inventory_rejects_unsafe_or_ambiguous_inputs(self):
        template = self.inv.read_text()
        for bad in ("../evil", "CORE-02", "CON", "name with spaces", "", "a" * 64):
            self.inv.write_text(template.replace("edge-01", bad))
            with self.assertRaises(AuditError):
                inventory(self.inv)
        for bad in (
            "port = true",
            "port = 0",
            "port = 65536",
            'password = "do-not-log"',
            'enable_env = "UNSUPPORTED"',
        ):
            self.inv.write_text(template + "\n" + bad)
            with self.assertRaises(AuditError) as error:
                inventory(self.inv)
            self.assertNotIn("do-not-log", str(error.exception))

    def test_live_is_explicit_and_concurrency_bounded(self):
        for args in (
            [],
            ["--offline", "here", "--live"],
            ["--live", "--workers", "33"],
            ["--live", "--timeout", "0"],
        ):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(["audit", "-i", str(self.inv), *args])
            self.assertEqual(error.exception.code, 2)

    def test_normalization_keeps_order_duplicates_and_indentation(self):
        text = "hostname lab\r\n a\r\n a\r\n b\r\nend\r\n"
        normalized = lines(text, "ios")
        self.assertEqual(normalized, ["hostname lab", " a", " a", " b", "end"])
        for edit in (" a\n b", " b\n a\n a", "a\n a\n b"):
            self.assertNotEqual(normalized, lines("hostname lab\n" + edit + "\nend", "ios"))
        self.assertEqual(
            lines("!Last configuration was saved at 12:30\nsysname lab\nreturn", "vrp"),
            ["sysname lab", "return"],
        )

    def test_invalid_output_is_rejected(self):
        for text in (
            "",
            "end",
            "% Invalid input\nend",
            "name lab\n--More--\nend",
            "hostname x\nreturn",
            "name\x00bad\nend",
            "name \ufffd\nend",
        ):
            with self.assertRaises(AuditError):
                lines(text, "ios")
