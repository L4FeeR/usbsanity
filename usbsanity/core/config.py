"""Configuration loading.

Defaults live here in code so USBSanity runs correctly with no config file at
all; `/etc/usbsanity/config.toml` only overrides what it names.
"""

import tomllib
from dataclasses import dataclass, field, asdict, fields
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATHS = (
    Path("/etc/usbsanity/config.toml"),
    Path.home() / ".config/usbsanity/config.toml",
)

STATE_DIR = Path("/var/lib/usbsanity")
RUN_DIR = Path("/run/usbsanity")
LOG_DIR = Path("/var/log/usbsanity")


@dataclass(slots=True)
class InterceptorConfig:
    # Master switch for the kernel-level gate. When False, USBSanity observes
    # and reports but never blocks -- the mode you want while developing.
    enforce: bool = False
    # Trust every device already plugged in when the daemon starts. Keeping
    # this on is what stops us deauthorizing the user's own keyboard.
    trust_preexisting: bool = True
    # Never touch these, whatever the policy says. Root hubs are here because
    # deauthorizing one takes down an entire bus.
    never_block_classes: list[int] = field(default_factory=lambda: [0x09])
    # Buses to guard. Empty = every bus found in /sys/bus/usb/devices.
    buses: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SandboxConfig:
    # How long to hold a HID device in the keystroke cage before deciding.
    hid_capture_seconds: float = 12.0
    # Stop early once the device has been quiet for this long, so a genuine
    # keyboard is not held hostage for the full window.
    hid_idle_timeout: float = 3.0
    # A human cannot sustain this. Anything faster is injection, not typing.
    injection_wpm_threshold: float = 400.0


@dataclass(slots=True)
class Config:
    interceptor: InterceptorConfig = field(default_factory=InterceptorConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    log_level: str = "INFO"
    socket_path: str = str(RUN_DIR / "usbsanity.sock")

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        candidates = [path] if path else list(DEFAULT_CONFIG_PATHS)
        data: dict[str, Any] = {}
        for p in candidates:
            if p and p.is_file():
                data = tomllib.loads(p.read_text())
                break
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        cfg = cls()
        for f in fields(cls):
            if f.name not in data:
                continue
            value = data[f.name]
            current = getattr(cfg, f.name)
            # Nested section: patch field by field so a partial table in the
            # TOML does not wipe out the other defaults.
            if hasattr(current, "__dataclass_fields__") and isinstance(value, dict):
                for k, v in value.items():
                    if hasattr(current, k):
                        setattr(current, k, v)
            else:
                setattr(cfg, f.name, value)
        return cfg

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
