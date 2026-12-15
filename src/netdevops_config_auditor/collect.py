"""Device access is isolated here. File replay never imports the SSH drivers."""

import os
from pathlib import Path

from .inventory import AuditError, Device


def _credential(ref: str) -> str:
    value = os.getenv(ref)
    if not value:
        raise AuditError("missing_credential")
    return value


def _ios(host: str, user: str, password: str, timeout: int, options: dict) -> str:
    from napalm import get_network_driver

    driver = get_network_driver("ios")(
        hostname=host, username=user, password=password, timeout=timeout, optional_args=options
    )
    try:
        driver.open()
        return driver.get_config(retrieve="running")["running"]
    finally:
        driver.close()


def _vrp(host: str, user: str, password: str, timeout: int, options: dict) -> str:
    from netmiko.huawei import HuaweiSSH

    class ReadOnlyHuawei(HuaweiSSH):
        def special_login_handler(self, delay_factor: float = 1.0) -> None:
            # Do not allow the default login handler to acknowledge a save prompt.
            try:
                output = self.read_until_pattern(
                    pattern=r"(?im:^<[^<>\r\n]+>\s*$|\[y/n\]|\(y/n\))",
                    read_timeout=timeout,
                )
                if not output.rstrip().endswith(">"):
                    raise AuditError("interactive_login")
            except Exception:
                self.paramiko_cleanup()
                raise

    with ReadOnlyHuawei(
        device_type="huawei", host=host, username=user, password=password, **options
    ) as session:
        return session.send_command("display current-configuration", read_timeout=timeout)


def collect(device: Device, known_hosts: Path, timeout: int) -> str:
    if not known_hosts.is_file():
        raise AuditError("missing_known_hosts")
    user = _credential(device.username_env)
    password = _credential(device.password_env)
    options = dict(
        port=device.port,
        ssh_strict=True,
        system_host_keys=False,
        alt_host_keys=True,
        alt_key_file=str(known_hosts),
        use_keys=False,
        allow_agent=False,
        conn_timeout=timeout,
        auth_timeout=timeout,
        banner_timeout=timeout,
        read_timeout_override=timeout,
        encoding="utf-8",
    )
    try:
        if device.platform == "ios":
            options.update(auto_file_prompt=False, force_no_enable=device.enable_env is None)
            if device.enable_env:
                options["secret"] = _credential(device.enable_env)
            return _ios(device.host, user, password, timeout, options)
        return _vrp(device.host, user, password, timeout, options)
    except ImportError as exc:
        raise AuditError("missing_live_dependency") from exc
    except AuditError:
        raise
    except Exception as exc:
        # Driver errors can contain prompts, commands, hosts, and config excerpts.
        raise AuditError("ssh_or_command_failed") from exc
