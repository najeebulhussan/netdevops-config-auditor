"""Use the real drivers on ephemeral loopback SSH servers, never on a real device."""

import importlib.util
import os
import socket
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from netdevops_config_auditor.collect import collect
from netdevops_config_auditor.inventory import AuditError, Device

LIVE = all(importlib.util.find_spec(lib) for lib in ("paramiko", "netmiko", "napalm"))
if LIVE:
    import paramiko

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@contextmanager
def simulator(platform, directory, *, interactive=False, untrusted=False):
    """An echoing shell with a fixed command allowlist. Discard all other input."""
    ready = threading.Event()
    commands = []
    name, command, prompt = (
        ("edge-01", "show running-config", "edge-01#")
        if platform == "ios"
        else ("core-02", "display current-configuration", "<core-02>")
    )
    config = (EXAMPLES / "golden" / f"{name}.cfg").read_text().replace("\n", "\r\n")

    class Server(paramiko.ServerInterface):
        def check_auth_password(self, username, password):
            if (username, password) == ("lab", "fixture"):
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            return (
                paramiko.OPEN_SUCCEEDED
                if kind == "session"
                else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            )

        def check_channel_pty_request(self, *args):
            return True

        def check_channel_shell_request(self, channel):
            ready.set()
            return True

    key = paramiko.RSAKey.generate(2048)
    host = "127.0.0.1"
    listener = socket.socket()
    listener.bind((host, 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]
    known = directory / f"known-{port}"
    known.write_text("" if untrusted else f"[{host}]:{port} {key.get_name()} {key.get_base64()}\n")

    def serve():
        transport = None
        try:
            conn, _ = listener.accept()
            transport = paramiko.Transport(conn)
            transport.add_server_key(key)
            transport.start_server(server=Server())
            channel = transport.accept(8)
            if not channel or not ready.wait(5):
                return
            channel.settimeout(10)
            channel.sendall(
                "Security risks in the configuration file. Save? [Y/N]" if interactive else prompt
            )
            buf = b""
            while data := channel.recv(4096):
                buf += data
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    cmd = raw.decode().strip()
                    if cmd:
                        commands.append(cmd)
                    if cmd in ("quit", "exit"):
                        return
                    response = config if cmd == command else ""
                    channel.sendall(f"{cmd}\r\n{response}{prompt}")
        except (EOFError, OSError, paramiko.SSHException):
            # Host-key rejection and interactive-login refusal close the socket early.
            pass
        finally:
            if transport:
                transport.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield Device(name, platform, host, port), known, commands
    finally:
        listener.close()
        thread.join(timeout=2)


@unittest.skipUnless(LIVE, "install the live extra to test loopback SSH")
class TestSSH(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, NCA_USERNAME="lab", NCA_PASSWORD="fixture"))

    def test_ios_and_vrp_read_only_commands(self):
        for platform, show, allowed in (
            ("ios", "show running-config", {"terminal width 511", "terminal length 0", "exit"}),
            ("vrp", "display current-configuration", {"screen-length 0 temporary", "quit"}),
        ):
            with self.subTest(platform=platform):
                with simulator(platform, self.folder) as (device, known, commands):
                    text = collect(device, known, 5)
                self.assertEqual(
                    text.strip(), (EXAMPLES / "golden" / f"{device.name}.cfg").read_text().strip()
                )
                self.assertEqual(commands.count(show), 1)
                self.assertLessEqual(set(commands), allowed | {show})

    def test_unknown_host_key_stops_both_drivers(self):
        for platform in ("ios", "vrp"):
            with (
                self.subTest(platform=platform),
                simulator(platform, self.folder, untrusted=True) as (device, known, commands),
            ):
                with self.assertRaisesRegex(AuditError, "ssh_or_command_failed"):
                    collect(device, known, 5)
                self.assertFalse(commands)

    def test_vrp_save_prompt_aborts_without_agreeing(self):
        with simulator("vrp", self.folder, interactive=True) as (device, known, commands):
            with self.assertRaisesRegex(AuditError, "interactive_login"):
                collect(device, known, 5)
        self.assertFalse(commands)
