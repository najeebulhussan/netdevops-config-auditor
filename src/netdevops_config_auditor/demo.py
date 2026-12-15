"""Create isolated synthetic observations through the normal offline audit path."""

import tempfile
from argparse import Namespace
from pathlib import Path

from .engine import run

FLEET = [
    ("access-04", "ios"),
    ("edge-west", "vrp"),
    ("dist-02", "ios"),
    ("core-01", "vrp"),
    ("access-01", "ios"),
    ("access-02", "vrp"),
    ("branch-east", "ios"),
    ("core-02", "vrp"),
    ("dist-01", "ios"),
    ("edge-north", "vrp"),
    ("edge-south", "ios"),
    ("lab-01", "vrp"),
]


def demonstrate(output: Path) -> Path:
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    session = Path(tempfile.mkdtemp(dir=output, prefix="demo-"))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        golden = root / "golden"
        captures = root / "captures"
        golden.mkdir()
        captures.mkdir()
        inventory = root / "devices.toml"
        inventory.write_text(
            "".join(
                f'[[devices]]\nname="{name}"\nplatform="{platform}"\nhost="192.0.2.{i}"\n'
                for i, (name, platform) in enumerate(FLEET, 1)
            )
        )
        policy = root / "controls.toml"
        policy.write_text("""[[rules]]
id = "VRP-TIME-SOURCE"
platform = "vrp"
severity = "high"
action = "require"
match = "exact"
value = "ntp-service unicast-server 192.0.2.123"
[[rules]]
id = "IOS-NO-DEBUG-CONSOLE"
platform = "ios"
severity = "medium"
action = "forbid"
match = "prefix"
value = "logging console debugging"
""")
        args = Namespace(
            inventory=inventory,
            mode="audit",
            policy=policy,
            output=session,
            offline=captures,
            device=None,
            live=False,
            key_file=None,
            allow_plaintext=False,
            replay_run=None,
            golden_run=None,
            golden=golden,
            known_hosts=Path("unused"),
            workers=4,
            timeout=10,
            notify=[],
            remind_hours=24,
        )
        for tick in range(12):
            for index, (name, platform) in enumerate(FLEET):
                text = (
                    f"hostname {name}\nntp server 192.0.2.123\nend\n"
                    if platform == "ios"
                    else f"sysname {name}\nntp-service unicast-server 192.0.2.123\nreturn\n"
                )
                if index == 2 and tick >= 9:
                    text = text.replace("end\n", "logging console debugging\nend\n")
                (golden / f"{name}.cfg").write_text(text)
                if (
                    (index == 1 and tick >= 8)
                    or (index == 3 and tick == 11)
                    or (index == 4 and 8 <= tick <= 10)
                    or (index + tick) % 9 == 0
                    and tick < 7
                ):
                    text = text.replace("192.0.2.123", "192.0.2.124")
                if index == 0 and tick == 11:
                    text = "incomplete capture"
                (captures / f"{name}.cfg").write_text(text)
            result = run(args)
    return Path(result["directory"]) / "report.html"
