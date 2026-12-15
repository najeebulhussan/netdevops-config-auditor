"""Operator scenarios across multiple CLI invocations and process restarts."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netdevops_config_auditor import archive, crypto, history
from netdevops_config_auditor.cli import main
from netdevops_config_auditor.inventory import AuditError

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class Scenario(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.data = shutil.copytree(EXAMPLES, self.root / "input")
        self.out = self.root / "runs"
        self.base = ["-i", self.data / "inventory.toml", "-o", self.out, "--json"]
        self.capture = self.data / "running"
        self.vrp = self.capture / "core-02.cfg"
        self.policy = self.data / "policy.toml"

    def cli(self, *words, code=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main([str(w) for w in words])
        self.assertEqual(status, code, (err.getvalue(), out.getvalue()[:100]))
        return out.getvalue()

    def audit(self, *opts, code=1):
        return json.loads(
            self.cli("audit", *self.base, "--offline", self.capture, *opts, code=code)
        )


class Operations(Scenario):
    def test_policy_catches_a_bad_baseline(self):
        shutil.copyfile(self.vrp, self.data / "golden" / "core-02.cfg")
        report = self.audit("--policy", self.policy)
        self.assertEqual(report["counts"]["drift"], 0)
        self.assertEqual(report["counts"]["violation"], 1)
        self.assertEqual((report["policy_checks"], report["policy_failures"]), (3, 1))
        row = report["devices"][1]
        self.assertIsNone(row["diff"])
        self.assertEqual(row["violations"], [{"id": "VRP-TIME-SOURCE", "severity": "high"}])
        html = (Path(report["directory"]) / "report.html").read_text()
        self.assertIn("VRP-TIME-SOURCE", html)
        self.assertNotIn("192.0.2.123", html)

    def test_drift_and_controls_can_both_fail(self):
        report = self.audit("--policy", self.policy, "--device", "core-02")
        self.assertEqual(len(report["devices"]), 1)
        self.assertEqual(report["counts"]["drift"], 1)
        self.assertEqual(report["policy_failures"], 1)
        self.assertEqual(report["policy_checks"], 1)
        self.assertTrue(report["policy_sha256"])

    def test_prefix_matches_only_complete_tokens(self):
        ios = self.capture / "edge-01.cfg"
        original = ios.read_text()
        for value, failures in [("debugging-more", 0), ("debugging extra", 1)]:
            ios.write_text(original.replace("\nend", f"\n logging console {value}\nend"))
            report = self.audit("--policy", self.policy, "--device", "edge-01")
            self.assertEqual(report["policy_failures"], failures)

    def test_invalid_policy_and_selection_fail_before_collection(self):
        self.policy.write_text(self.policy.read_text() * 2)
        for args in [("--device", "absent"), ("--policy", self.policy)]:
            self.cli("audit", *self.base, "--offline", self.capture, *args, code=2)
            self.assertFalse(self.out.exists())

    def test_live_capture_requires_explicit_storage_choice(self):
        with patch("netdevops_config_auditor.engine.collect") as ssh:
            self.cli("backup", *self.base, "--live", code=2)
            ssh.assert_not_called()

    def test_alert_lifecycle_and_destination_isolation(self):
        os.environ["NCA_WEBHOOK_URL"] = "https://alerts.invalid/a-secret"
        opts = ["--notify", "webhook"]
        with patch("netdevops_config_auditor.notify._post") as post:
            first = self.audit(*opts)
            second = self.audit(*opts)
            self.assertEqual(post.call_count, 1)
            self.assertEqual(second["notifications"]["webhook"], "skipped")
            self.assertEqual(first["devices"][1]["transition"], "new")
            self.assertEqual(second["devices"][1]["transition"], "ongoing")
            self.assertEqual(second["devices"][1]["trail"], ["drift", "drift"])
            self.vrp.write_text(self.vrp.read_text().replace(".124", ".125"))
            self.audit(*opts)
            self.assertEqual(post.call_args.args[1]["findings"][0]["event"], "changed")
            os.environ["NCA_WEBHOOK_URL"] = "https://alerts.invalid/another"
            self.audit(*opts)
            self.assertEqual(post.call_args.args[1]["findings"][0]["event"], "new")
            shutil.copyfile(self.data / "golden" / self.vrp.name, self.vrp)
            report = self.audit(*opts, code=0)
            self.assertEqual(report["devices"][1]["transition"], "resolved")
            self.assertEqual(post.call_args.args[1]["findings"][0]["event"], "resolved")
            self.audit(*opts, code=0)
            self.assertEqual(post.call_count, 4)
        for secret in (b"a-secret", b"192.0.2.124", b"ntp-service", b"alerts.invalid"):
            self.assertNotIn(secret, history.location(self.out).read_bytes())

    def test_repeat_alert_after_elapsed_time(self):
        os.environ["NCA_WEBHOOK_URL"] = "https://alerts.invalid/a"
        opts = ["--notify", "webhook", "--remind-hours", "1"]
        with (
            patch("netdevops_config_auditor.notify._post") as post,
            patch("netdevops_config_auditor.history.time.time") as clock,
        ):
            clock.return_value = 5000
            self.audit(*opts)
            clock.return_value = 8599
            self.audit(*opts)
            self.assertEqual(post.call_count, 1)
            clock.return_value = 8600
            self.audit(*opts)
            self.assertEqual(post.call_args.args[1]["findings"][0]["event"], "reminder")

    def test_partial_channel_failure_retries_only_failed_destination(self):
        os.environ.update(
            NCA_WEBHOOK_URL="https://alerts.invalid/a",
            NCA_TELEGRAM_TOKEN="123:fixture",
            NCA_TELEGRAM_CHAT_ID="123",
        )
        with patch(
            "netdevops_config_auditor.notify._post", side_effect=[None, OSError(), None]
        ) as post:
            opts = ["--notify", "webhook", "--notify", "telegram"]
            self.assertEqual(
                self.audit(*opts, code=2)["notifications"],
                {"webhook": "sent", "telegram": "failed"},
            )
            self.assertEqual(
                self.audit(*opts)["notifications"], {"webhook": "skipped", "telegram": "sent"}
            )
            self.assertEqual(post.call_count, 3)

    def test_alert_batch_failure_never_acknowledges_unsent_rows(self):
        os.environ["NCA_WEBHOOK_URL"] = "https://alerts.invalid/a"
        (self.data / "inventory.toml").write_text(
            "".join(
                f'[[devices]]\nname="lab-{i}"\nhost="192.0.2.{i}"\nplatform="ios"\n'
                for i in range(1, 44)
            )
        )
        with patch(
            "netdevops_config_auditor.notify._post", side_effect=[None, OSError(), None, None]
        ) as post:
            for _ in range(2):
                self.audit("--notify", "webhook", code=2)
            batches = [c.args[1]["findings"] for c in post.call_args_list]
            self.assertEqual(list(map(len, batches)), [20, 20, 20, 3])
            self.assertEqual(batches[1], batches[2])

    def test_history_filters_and_separate_backup_scope(self):
        self.audit()
        self.cli("backup", *self.base, "--offline", self.capture)
        history_rows = json.loads(
            self.cli("history", "-o", self.out, "--json", "--device", "core-02", "--limit", "2")
        )
        self.assertEqual([r["transition"] for r in history_rows], ["clear", "new"])
        self.assertEqual([r["mode"] for r in history_rows], ["backup", "audit"])

    def test_unsealed_run_cannot_suppress_next_alert(self):
        os.environ["NCA_WEBHOOK_URL"] = "https://alerts.invalid/a"
        with patch("netdevops_config_auditor.notify._post") as post:
            with patch("netdevops_config_auditor.archive.seal", side_effect=OSError()):
                self.cli(
                    "audit", *self.base, "--offline", self.capture, "--notify", "webhook", code=2
                )
            self.assertEqual(history.recent(self.out, None, 10), [])
            self.audit("--notify", "webhook")
            self.assertEqual(post.call_count, 2)


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "Requires secure extra")
class Encryption(Scenario):
    def setUp(self):
        super().setUp()
        self.path = self.root / "archive.key"
        self.cli("keygen", self.path)
        self.key = crypto.load_key(self.path)
        self.opts = ["--key-file", self.path]

    def test_recovery_and_protected_diff_round_trip(self):
        run = Path(self.audit(*self.opts)["directory"])
        self.cli("verify", run, *self.opts)
        self.assertFalse(list(run.rglob("*.cfg")))
        self.assertFalse(list(run.rglob("*.diff")))
        for artifact in run.rglob("*"):
            if artifact.is_file():
                self.assertNotIn(b"ntp-service", artifact.read_bytes())
        backup = self.root / "restore.cfg"
        self.cli("export", run, *self.opts, "--device", "core-02", "--to", backup)
        self.assertEqual(backup.read_bytes(), self.vrp.read_bytes())
        diff = self.root / "review.diff"
        self.cli("export", run, *self.opts, "--device", "core-02", "--diff", "--to", diff)
        self.assertIn("+ntp-service", diff.read_text())
        self.cli("export", run, *self.opts, "--device", "core-02", "--diff", "--to", backup, code=2)
        self.assertEqual(backup.read_bytes(), self.vrp.read_bytes())

    def test_wrong_missing_and_overwritten_keys(self):
        run = Path(self.audit(*self.opts)["directory"])
        self.cli("keygen", self.path, code=2)
        self.assertEqual(crypto.load_key(self.path), self.key)
        self.cli("verify", run, code=2)
        with self.assertRaises(AuditError):
            archive.verify(run, os.urandom(32))
        os.environ["NCA_KEY_FILE"] = str(self.path)
        self.assertIn("authenticated", self.cli("verify", run))

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_key_file_must_be_private(self):
        self.path.chmod(0o644)
        with self.assertRaises(AuditError):
            crypto.load_key(self.path)

    def test_modified_files_and_recomputed_checksum_are_rejected(self):
        run = Path(self.audit(*self.opts)["directory"])
        file = run / "report.html"
        file.write_text("modified")
        path = run / "checksums.json"
        manifest = json.loads(path.read_text())
        manifest["files"]["report.html"] = hashlib.sha256(file.read_bytes()).hexdigest()
        path.write_text(json.dumps(manifest))
        with self.assertRaises(AuditError):
            archive.verify(run, self.key)
        path.write_text(json.dumps(manifest["files"]))
        for key in [None, self.key]:
            with self.assertRaises(AuditError):
                archive.verify(run, key)

    def test_authenticated_file_bound_to_path_and_run(self):
        vault = crypto.Vault(self.key, "one")
        blob = vault.encrypt("file.cfg", b"sample")
        for target, name in [(vault, "other.cfg"), (crypto.Vault(self.key, "two"), "file.cfg")]:
            with self.assertRaises(AuditError):
                target.decrypt(name, blob)

    def test_encrypted_replay_and_approved_snapshot(self):
        base = json.loads(
            self.cli("backup", *self.base, "--offline", self.data / "golden", *self.opts)
        )
        current = self.audit(*self.opts)
        self.cli(
            "audit",
            *self.base,
            "--replay-run",
            current["directory"],
            "--golden-run",
            base["directory"],
            *self.opts,
            code=1,
        )
        self.cli(
            "audit",
            *self.base,
            "--replay-run",
            base["directory"],
            "--golden-run",
            base["directory"],
            *self.opts,
        )
        self.assertFalse(list(self.out.rglob("*.cfg")))
