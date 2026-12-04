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
    # Always let through devices on a port the platform marks as built in
    # (sysfs `removable` = "fixed"): the laptop's own keyboard, webcam and
    # radios. Without this, a built-in keyboard that re-enumerates after
    # suspend would arrive on a guarded bus as a stranger and be held -- and
    # it may be the only keyboard you have to answer with. A device cannot
    # fake this; it describes the port, not the device.
    trust_internal: bool = True


@dataclass(slots=True)
class SandboxConfig:
    # Master switch for the keystroke cage. Off = a device that can type is
    # held unauthorized instead of being tested.
    enabled: bool = True
    # How long to hold a HID device in the keystroke cage before deciding.
    hid_capture_seconds: float = 12.0
    # Stop early once the device has been quiet for this long, so a genuine
    # keyboard is not held hostage for the full window.
    hid_idle_timeout: float = 3.0
    # A human cannot sustain this. Anything faster is injection, not typing.
    injection_wpm_threshold: float = 400.0
    # How long to wait after authorizing for the kernel to create the input
    # node. Past this the device does not really have a keyboard on it.
    node_wait_seconds: float = 3.0
    # Deauthorize a device the cage catches injecting. The only reason to
    # turn this off is to watch a payload run to completion on a lab machine.
    block_on_injection: bool = True
    # Cage a device the analyzer has ALREADY condemned, to record what it
    # would have typed before cutting it off. The device stays blocked either
    # way -- this only decides whether you find out what it was going to do.
    # Off by default: it authorizes a known-bad device for a few hundred
    # milliseconds, and the keystrokes are contained but the device is briefly
    # powered and bound. Turn it on to capture evidence, or to demonstrate an
    # attack safely.
    cage_blocked_hid: bool = False

    # -- M6, the storage sandbox ------------------------------------------
    # Mount a drive read-only and read what is on it. OFF by default, and
    # deliberately so: mounting runs kernel filesystem code over bytes an
    # attacker chose, which is a real attack surface no amount of care here
    # removes. Not mounting is the only way to avoid it entirely, so the
    # decision is yours to make explicitly.
    inspect_storage: bool = False
    # How long to wait after authorizing for /dev/sdX to appear.
    storage_wait_seconds: float = 8.0
    # Hard ceiling on one partition's scan. A filesystem can be built to make
    # the walk never finish; when this expires the worker is killed and its
    # mount namespace dies with it.
    storage_scan_seconds: float = 45.0
    # Scan a drive's files once the desktop has mounted it -- in observe-only
    # mode, and for drives let through without `inspect_storage`. This adds
    # no kernel exposure: the desktop's mount already ran the filesystem
    # driver over the drive, and this only reads files through it. It is how
    # a USB shortcut virus on an "ordinary" flash drive gets noticed at all.
    scan_mounted: bool = True
    # How long to wait for the desktop to mount a newly plugged drive. 0 means
    # for as long as it stays plugged in: many desktops (KDE by default) only
    # mount a drive when you open it, and that is exactly when to read it.
    mounted_wait_seconds: float = 0.0
    # In observe-only mode the device is already bound to the session, so
    # capturing means reading a keyboard the user is really typing on and
    # grabbing means taking it away from them. Off by default for that
    # reason; turn it on deliberately, to demo the cage without arming the
    # bus. `usbsanity cage <devpath>` overrides it for one named device.
    observe_capture: bool = False


@dataclass(slots=True)
class NotifyConfig:
    # Desktop alerts via the session's notification daemon (mako, dunst, ...).
    enabled: bool = True
    # Which verdicts are worth interrupting someone for. "allow" is absent on
    # purpose: a clean device behaving normally is not news, and announcing it
    # is how a user learns to dismiss our popups without reading them.
    verdicts: list[str] = field(
        default_factory=lambda: ["block", "inspect", "prompt"]
    )
    # Floor applied on top of `verdicts`, for anyone who wants it quieter.
    min_score: int = 0
    # Say the same thing about the same device at most this often.
    cooldown_seconds: float = 300.0
    # Hard ceiling. A port that is flapping, or a hub arriving with six
    # devices behind it, must not become a wall of bubbles.
    max_per_minute: int = 5
    # Who to notify. Empty = detect the logged-in user (needed because the
    # daemon is root and root has no notification daemon of its own).
    user: str = ""
    # 0 = stays on screen until dismissed. A blocked device deserves that.
    critical_timeout_ms: int = 0
    normal_timeout_ms: int = 10000


@dataclass(slots=True)
class PolicyConfig:
    # The user's standing decisions: pinned devices and blocked models.
    # Written by `usbsanity allow/block --remember`, re-read by the daemon
    # whenever it changes, so no restart is needed to apply a new rule.
    rules_path: str = str(STATE_DIR / "policy.json")
    # Devices currently held waiting for someone to decide. Runtime state,
    # so it lives under /run and is gone after a reboot -- along with every
    # device it described.
    pending_path: str = str(RUN_DIR / "pending.json")
    # A pin is a serial number, and a serial is the easiest thing for an
    # injector to copy: a Rubber Ducky imitating your keyboard is the attack.
    # So by default a pinned device that can type still goes through the
    # cage, which costs a real keyboard about `hid_idle_timeout` seconds.
    # Turn this on to trade that check away for convenience.
    pin_skips_cage: bool = False


@dataclass(slots=True)
class IpcConfig:
    # The socket the on-screen UI (M8) reads events from and sends allow/block
    # commands back on. Off = no UI bridge; the daemon still runs, and the CLI
    # and desktop notifications are unaffected.
    enabled: bool = True
    # Who, besides root, may send commands through the socket and own the
    # socket file. Empty = autodetect the logged-in user, the same way the
    # notifier finds who to alert. Set a username to pin it on a multi-user
    # machine. The socket can authorize hardware, so this is a trust boundary,
    # not a convenience: anyone else can watch the stream but not command it.
    owner: str = ""


@dataclass(slots=True)
class Config:
    interceptor: InterceptorConfig = field(default_factory=InterceptorConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    ipc: IpcConfig = field(default_factory=IpcConfig)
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
