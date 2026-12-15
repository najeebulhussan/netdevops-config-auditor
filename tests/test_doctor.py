import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from netdevops_config_auditor import cli, crypto, doctor, engine
from netdevops_config_auditor.inventory import AuditError

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / "runs"
        self.inventory = self.root / "inventory.toml"
        self.inventory.write_bytes((EXAMPLES / "inventory.toml").read_bytes())
        self.base = ["-i", str(self.inventory), "-o", str(self.output)]
        self.offline = [
            "--offline",
            str(EXAMPLES / "running"),
            "--golden",
            str(EXAMPLES / "golden"),
        ]
        env = patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("NCA_KEY_FILE", None)

    def read(self, *options):
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = cli.main(["doctor", *self.base, "--json", *options])
        data = json.loads(stream.getvalue())
        self.assertEqual(code, data["exit_code"])
        self.assertFalse(self.output.exists())
        return data

    def test_valid_offline_does_not_create_output(self):
        data = self.read(*self.offline, "--policy", str(EXAMPLES / "policy.toml"))
        self.assertEqual(data["errors"], 0)
        self.assertEqual(data["warnings"], 1)
        self.assertIn("plaintext", doctor.format_checks(data))

    def test_missing_or_partial_and_backup_only(self):
        options = ["--offline", str(EXAMPLES / "running")]
        self.assertGreater(self.read(*options)["errors"], 0)
        self.assertEqual(self.read(*options, "--for-backup")["errors"], 0)
        (self.root / "edge-01.cfg").write_text("hostname truncated\n")
        data = self.read("--offline", str(self.root), "--for-backup", "--device", "edge-01")
        self.assertEqual(data["exit_code"], 2)
        self.assertNotIn("truncated", str(data))

    def test_destinations_are_checked_without_delivery(self):
        os.environ.update(
            NCA_WEBHOOK_URL="http://example.org/private",
            NCA_TELEGRAM_TOKEN="private",
            NCA_TELEGRAM_CHAT_ID="test",
        )
        options = [*self.offline, "--notify", "webhook", "--notify", "telegram"]
        with patch("netdevops_config_auditor.notify._post") as post:
            data = self.read(*options)
            self.assertEqual(data["errors"], 2)
            self.assertNotIn("private", str(data))
            os.environ.update(
                NCA_WEBHOOK_URL="https://example.org/private", NCA_TELEGRAM_TOKEN="1234:sample"
            )
            self.assertEqual(self.read(*options)["exit_code"], 0)
            post.assert_not_called()

    def test_inventory_change_stops_previously_approved_run(self):
        args = cli.parser().parse_args(["audit", *self.base, *self.offline])
        selected = engine.select_devices(args)
        self.inventory.write_text(self.inventory.read_text().replace("192.0.2.10", "192.0.2.11"))
        self.assertGreater(doctor.check(args, devices=selected)["errors"], 0)
        with self.assertRaisesRegex(AuditError, "changed"):
            engine.run(args, approved_devices=selected)
        self.assertFalse(self.output.exists())

    def test_invalid_key_policy_and_replay(self):
        bad = self.root / "bad"
        bad.write_text("invalid")
        data = self.read(
            "--replay-run",
            str(self.root),
            "--key-file",
            str(bad),
            "--golden-run",
            str(self.root),
            "--policy",
            str(bad),
        )
        self.assertGreaterEqual(data["errors"], 4)

    @unittest.skipUnless(find_spec("napalm") and find_spec("netmiko"), "live extra")
    def test_local_ssh_inputs_include_host_and_port(self):
        import paramiko

        self.inventory.write_text(
            '[[devices]]\nname="router"\nplatform="ios"\nhost="192.0.2.1"\nport=2222\n'
        )
        key = self.root / "key"
        crypto.create_key(key)
        hosts = self.root / "hosts"
        hostkey = paramiko.RSAKey.generate(2048).get_base64()
        hosts.write_text(f"192.0.2.1 ssh-rsa {hostkey}\n")
        options = ["--live", "--for-backup", "--known-hosts", str(hosts), "--key-file", str(key)]
        os.environ.update(NCA_USERNAME="operator", NCA_PASSWORD="")
        with patch("netdevops_config_auditor.engine.collect") as collect:
            data = self.read(*options)
            self.assertIn("Missing host key", str(data))
            self.assertIn("NCA_PASSWORD", str(data))
            os.environ["NCA_PASSWORD"] = "private fixture"
            hosts.write_text(f"[192.0.2.1]:2222 ssh-rsa {hostkey}\n")
            data = self.read(*options)
            self.assertEqual(data["errors"], 0, data)
            self.assertNotIn("private fixture", str(data))
            collect.assert_not_called()
