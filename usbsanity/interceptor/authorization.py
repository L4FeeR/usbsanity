"""Kernel-level USB authorization control.

This is the mechanism the whole project rests on. Linux lets us set
`authorized_default = 0` on a root hub, after which the kernel still fully
enumerates any new device on that bus -- it reads the descriptors, so we can
inspect it -- but refuses to bind a single driver to it. A keyboard cannot
type, a flash drive cannot mount, an ethernet adapter cannot route. The device
sits inert until we write `1` to its `authorized` attribute.

That is what makes analysis-before-access possible rather than a race.

Safety
------
Two failure modes would make this tool worse than useless, and both are
guarded against here:

1. Locking the user out. If the only keyboard is USB and we deauthorize it,
   the machine is unusable. Devices present at startup are recorded and can
   never be deauthorized (see `trust_preexisting`), and root hubs are never
   touched at all.
2. Leaving the bus dead after a crash. `engage()` records the previous
   `authorized_default` of every hub so `release()` can put it back, and
   `usbsanity unlock` restores it by hand if the daemon died badly.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from ..core.log import audit, get_logger
from ..core.models import UsbDevice

log = get_logger("interceptor.auth")

SYSFS_USB = Path("/sys/bus/usb/devices")


class AuthorizationError(RuntimeError):
    """Raised when a sysfs write fails or is refused by a safety guard."""


def _write(path: Path, value: str) -> None:
    try:
        path.write_text(value)
    except OSError as exc:
        raise AuthorizationError(f"cannot write {value!r} to {path}: {exc}") from exc


def _read_int(path: Path, default: int = -1) -> int:
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return default


def root_hubs() -> list[Path]:
    """Every root hub, i.e. `/sys/bus/usb/devices/usbN`. One per controller."""
    if not SYSFS_USB.is_dir():
        return []
    return sorted(p for p in SYSFS_USB.iterdir() if p.name.startswith("usb"))


def is_root_hub(syspath: str | Path) -> bool:
    return Path(syspath).name.startswith("usb")


def _controller_of(hub: Path) -> str:
    """The physical controller a root hub belongs to.

    One USB controller exposes two root hubs -- a USB 2.x hub and a USB 3.x
    hub -- and in sysfs they share a single parent PCI device. Two root hubs
    with the same parent are therefore the two halves of one controller.
    """
    return os.path.dirname(os.path.realpath(hub))


def companion_hubs(names: list[str]) -> list[str]:
    """Root hubs that share a controller with one of `names` but are not in it.

    A device picks which half of a controller it lands on by speed, so gating
    only one half leaves the other wide open -- and a keystroke injector, being
    a full/low-speed USB 2 device, arrives on exactly the half most likely to
    be the one left out. This is what turns `buses = ["usb7"]` into a gate over
    half a controller.
    """
    guarded = set(names)
    controllers = {_controller_of(h) for h in root_hubs() if h.name in guarded}
    return sorted(h.name for h in root_hubs()
                  if h.name not in guarded and _controller_of(h) in controllers)


def connected_devices() -> list[Path]:
    """Real devices currently on the bus, excluding root hubs and interfaces.

    Interface nodes are named `1-1:1.0` -- the colon is what distinguishes
    them from device nodes like `1-1` or `1-1.2`.
    """
    if not SYSFS_USB.is_dir():
        return []
    return sorted(
        p for p in SYSFS_USB.iterdir()
        if ":" not in p.name and not p.name.startswith("usb")
    )


def is_authorized(syspath: str | Path) -> bool:
    return _read_int(Path(syspath) / "authorized", 1) == 1


@dataclass(slots=True)
class HubState:
    """What a hub's authorization defaults were before we touched them."""

    path: Path
    authorized_default: int
    interface_authorized_default: int | None


class Authorizer:
    """Owns the authorization state of every USB bus on the machine."""

    def __init__(self, *, enforce: bool = True, buses: list[str] | None = None) -> None:
        # In observe-only mode every state-changing call is logged and skipped.
        # This is the mode to develop and demo in before you trust the gate.
        self.enforce = enforce
        self.buses = buses or []
        self._saved: dict[str, HubState] = {}
        self._trusted: set[str] = set()

    # -- trust ------------------------------------------------------------
    def trust_preexisting(self) -> list[str]:
        """Mark everything currently plugged in as untouchable.

        Called once at startup, before `engage()`. Whatever is already in the
        machine is by definition something the user chose to plug in while not
        under USBSanity's protection, and may well be the keyboard they need
        to answer our own prompt with.
        """
        paths = [os.path.realpath(p) for p in connected_devices()]
        self._trusted.update(paths)
        log.info("trusting %d pre-existing device(s)", len(paths))
        for p in paths:
            log.debug("  trusted: %s", p)
        return paths

    def trust(self, syspath: str) -> None:
        self._trusted.add(os.path.realpath(syspath))

    def forget(self, syspath: str) -> None:
        """Drop startup trust once the device leaves its port.

        `_trusted` is keyed by port, which is only sound while the device it
        was granted to is still in it. Without this, anything plugged into a
        port that once held a pre-existing device could never be blocked.
        """
        key = os.path.realpath(syspath)
        if key in self._trusted:
            self._trusted.discard(key)
            log.info("forgot startup trust for %s (device removed)", syspath)

    def is_trusted(self, syspath: str) -> bool:
        # Startup devices are listed via /sys/bus/usb/devices symlinks, udev
        # events via /sys/devices; resolving both keeps them comparable.
        return os.path.realpath(syspath) in self._trusted

    def guards(self, device: UsbDevice) -> bool:
        """Is this device on a bus the gate controls? One that is not
        arrived authorized and is only being watched."""
        return not self.buses or f"usb{device.busnum}" in self.buses

    # -- the gate ---------------------------------------------------------
    def _hubs(self) -> list[Path]:
        hubs = root_hubs()
        if self.buses:
            hubs = [h for h in hubs if h.name in self.buses]
        return hubs

    @property
    def engaged(self) -> bool:
        return bool(self._saved)

    def engage(self) -> None:
        """Close the gate: new devices on every guarded bus arrive unauthorized."""
        if self.engaged:
            return
        if self.buses:
            # Guarding one half of a controller and not the other is a silent
            # hole: the Rubber Ducky simply arrives on the half we left open.
            # We do not widen the gate on our own -- gating a bus the user did
            # not name is how we would lock them out of their own keyboard --
            # but we refuse to let the gap go unnoticed.
            stragglers = companion_hubs(self.buses)
            if stragglers:
                log.warning(
                    "guarding %s but NOT its companion hub(s) %s on the same "
                    "controller; a full/low-speed device (a keystroke injector "
                    "is one) can arrive there unguarded -- add %s to "
                    "interceptor.buses",
                    ", ".join(self.buses), ", ".join(stragglers),
                    ", ".join(stragglers))
        for hub in self._hubs():
            ad = hub / "authorized_default"
            iad = hub / "interface_authorized_default"
            state = HubState(
                path=hub,
                authorized_default=_read_int(ad, 1),
                interface_authorized_default=_read_int(iad) if iad.exists() else None,
            )
            if not self.enforce:
                log.info("[observe] would close gate on %s", hub.name)
                self._saved[hub.name] = state
                continue
            _write(ad, "0")
            self._saved[hub.name] = state
            log.info("gate closed on %s (was authorized_default=%d)",
                     hub.name, state.authorized_default)
        audit("gate.engaged", hubs=list(self._saved), enforce=self.enforce)

    def release(self) -> None:
        """Re-open the gate, restoring each hub's original default.

        Must run on every exit path, including signals. A daemon that dies
        with the gate closed leaves the user unable to plug anything in.
        """
        for name, state in list(self._saved.items()):
            if self.enforce:
                try:
                    _write(state.path / "authorized_default",
                           str(state.authorized_default))
                except AuthorizationError as exc:
                    log.error("could not restore %s: %s", name, exc)
                    continue
            log.info("gate released on %s", name)
        self._saved.clear()
        audit("gate.released")

    # -- per-device decisions ---------------------------------------------
    def authorize(self, device: UsbDevice) -> bool:
        """Let the kernel bind drivers to this device. The point of no return."""
        if not self.enforce:
            log.info("[observe] would authorize %s (%s)", device.label, device.devpath)
            return True
        path = Path(device.syspath) / "authorized"
        try:
            _write(path, "1")
        except AuthorizationError as exc:
            log.error("authorize failed for %s: %s", device.label, exc)
            return False
        device.authorized = True
        log.info("authorized %s (%s)", device.label, device.vid_pid)
        audit("device.authorized", uid=device.uid, label=device.label,
              devpath=device.devpath)
        return True

    def deauthorize(self, device: UsbDevice) -> bool:
        """Cut the device off. Unbinds any driver already attached to it."""
        if is_root_hub(device.syspath):
            log.warning("refusing to deauthorize root hub %s", device.devpath)
            return False
        if self.is_trusted(device.syspath):
            log.warning("refusing to deauthorize trusted device %s", device.label)
            return False
        if not self.enforce:
            log.info("[observe] would BLOCK %s (%s)", device.label, device.devpath)
            return True
        path = Path(device.syspath) / "authorized"
        if not path.exists():
            # Unplugged already: nothing left to cut off, and not an error.
            log.info("%s is already disconnected", device.label)
            return True
        try:
            _write(path, "0")
        except AuthorizationError as exc:
            log.error("deauthorize failed for %s: %s", device.label, exc)
            return False
        device.authorized = False
        log.warning("BLOCKED %s (%s)", device.label, device.vid_pid)
        audit("device.blocked", uid=device.uid, label=device.label,
              devpath=device.devpath)
        return True


def unlock_all() -> int:
    """Emergency restore: re-enable default authorization on every bus.

    Backs `usbsanity unlock`, for when the daemon was killed with the gate
    still closed.
    """
    restored = 0
    for hub in root_hubs():
        try:
            _write(hub / "authorized_default", "1")
            restored += 1
        except AuthorizationError as exc:
            log.error("%s: %s", hub.name, exc)
    # Anything left sitting deauthorized gets let through too.
    for dev in connected_devices():
        if not is_authorized(dev):
            try:
                _write(dev / "authorized", "1")
            except AuthorizationError:
                pass
    audit("gate.unlocked", controllers=restored)
    return restored


def require_root() -> None:
    if os.geteuid() != 0:
        raise AuthorizationError(
            "USBSanity needs root to control USB authorization (try: sudo)"
        )
