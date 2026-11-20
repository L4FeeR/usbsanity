"""The user's standing decisions, on disk.

Two kinds of rule, and the asymmetry between them is the point:

- a **device** rule pins one exact device by its fingerprint -- what it
  declares itself to be, never which port it is in. It can allow or block.
- a **model** rule covers every device with a given vendor:product id. It
  can only block. "Every keyboard of this model is fine" is a statement no
  one can make about hardware an attacker can buy, or flash to claim the
  same ids.

The file is security-relevant -- an entry in it is a device that skips the
user's prompt -- so it is only believed when root owns it and nobody else can
write it.
"""

import json
import os
import secrets
import stat
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ..core.log import get_logger
from ..core.models import UsbDevice

log = get_logger("policy.store")

ALLOW = "allow"
BLOCK = "block"
DEVICE = "device"
MODEL = "model"


class PolicyError(ValueError):
    """A rule that would be unsafe or meaningless, refused before it is saved."""


@dataclass(slots=True)
class Rule:
    id: str
    action: str                  # "allow" | "block"
    scope: str                   # "device" | "model"
    vid_pid: str
    fingerprint: str = ""        # device rules only
    serial: str = ""             # shown to the user; the fingerprint covers it
    label: str = ""
    created: float = 0.0
    note: str = ""

    def matches(self, device: UsbDevice) -> bool:
        if self.scope == DEVICE:
            return device.fingerprint == self.fingerprint
        return device.vid_pid == self.vid_pid

    def describe(self) -> str:
        what = (f"{self.label or self.vid_pid} [{self.vid_pid}"
                + (f" serial {self.serial}" if self.serial else "")
                + f", fp {self.fingerprint}]"
                if self.scope == DEVICE
                else f"every {self.vid_pid} device ({self.label or 'any'})")
        return f"{self.action} {what}"

    @classmethod
    def for_device(cls, device: UsbDevice, action: str, note: str = "") -> "Rule":
        if action not in (ALLOW, BLOCK):
            raise PolicyError(f"unknown action {action!r}")
        if not device.profiled or device.profile_error:
            # An unprofiled device has no interfaces in its fingerprint, so
            # the pin would describe a device with no capabilities at all.
            raise PolicyError(f"{device.label} has not been profiled; "
                              f"its fingerprint would not cover what it can do")
        return cls(id=secrets.token_hex(4), action=action, scope=DEVICE,
                   vid_pid=device.vid_pid, fingerprint=device.fingerprint,
                   serial=device.serial or "", label=device.label,
                   created=time.time(), note=note)

    @classmethod
    def for_model(cls, vid_pid: str, action: str, label: str = "",
                  note: str = "") -> "Rule":
        if action != BLOCK:
            raise PolicyError(
                "a model-wide rule can only block: allowing every device that "
                "claims a vendor:product id would trust anything that copies it")
        return cls(id=secrets.token_hex(4), action=BLOCK, scope=MODEL,
                   vid_pid=vid_pid.lower(), label=label, created=time.time(),
                   note=note)


def _trusted_file(path: Path) -> bool:
    """Only believe a rules file the daemon's own user could have written.

    If anyone else can write it, anyone else can pin a BadUSB.
    """
    st = path.stat()
    if st.st_uid not in (0, os.geteuid()):
        log.error("ignoring %s: owned by uid %d, not root", path, st.st_uid)
        return False
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        log.error("ignoring %s: writable by group or others (mode %o)",
                  path, stat.S_IMODE(st.st_mode))
        return False
    return True


class PolicyStore:
    """Rules in a JSON file, re-read whenever the file changes underneath us.

    The daemon and the CLI are separate processes; the file is how a rule the
    user adds with `usbsanity allow --remember` reaches a running daemon,
    without a socket and without a restart.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.rules: list[Rule] = []
        self._stamp: tuple[int, int] | None = None
        self._loaded = False
        self._lock = threading.RLock()
        self.reload()

    # -- reading -----------------------------------------------------------
    def _current_stamp(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def reload(self) -> bool:
        """Re-read the file if it changed. Returns True when it did."""
        with self._lock:
            stamp = self._current_stamp()
            if self._loaded and stamp == self._stamp:
                return False
            self._loaded = True
            self._stamp = stamp
            self.rules = self._read() if stamp is not None else []
            return True

    def _read(self) -> list[Rule]:
        try:
            if not _trusted_file(self.path):
                return []
            raw = json.loads(self.path.read_text())
            rules = [Rule(**r) for r in raw.get("rules", [])]
        except (OSError, ValueError, TypeError) as exc:
            # Not fatal and not silent. Losing the rules means falling back to
            # the analyzer alone, which still holds anything suspicious; a
            # daemon that refused to start would leave the bus unguarded.
            log.error("could not read policy %s (%s); running with no rules",
                      self.path, exc)
            return []
        return [r for r in rules if self._valid(r)]

    @staticmethod
    def _valid(rule: Rule) -> bool:
        ok = (rule.action in (ALLOW, BLOCK)
              and (rule.scope == DEVICE and bool(rule.fingerprint)
                   or rule.scope == MODEL and rule.action == BLOCK))
        if not ok:
            # A hand-edited file could contain a model-wide allow. Refuse it
            # here as well as at creation, since this is where it would bite.
            log.error("ignoring invalid policy rule %s: %s", rule.id, rule.describe())
        return ok

    # -- matching ----------------------------------------------------------
    def match(self, device: UsbDevice) -> Rule | None:
        """The rule that governs this device, if any. Block beats allow.

        If one rule pins a device and another blocks its whole model, the
        block wins: the later, broader statement is the one more likely made
        in response to trouble.
        """
        with self._lock:
            hits = [r for r in self.rules if r.matches(device)]
        if not hits:
            return None
        blocks = [r for r in hits if r.action == BLOCK]
        return (blocks or hits)[0]

    # -- writing -----------------------------------------------------------
    def add(self, rule: Rule) -> Rule:
        """Save a rule, replacing any earlier rule for the same target."""
        with self._lock:
            self.reload()
            self.rules = [r for r in self.rules if not self._same_target(r, rule)]
            self.rules.append(rule)
            self._write()
        return rule

    def remove(self, rule_id: str) -> Rule | None:
        """Remove one rule by id, or by an unambiguous id prefix."""
        with self._lock:
            self.reload()
            hits = [r for r in self.rules if r.id.startswith(rule_id)]
            if len(hits) != 1:
                return None
            self.rules.remove(hits[0])
            self._write()
            return hits[0]

    @staticmethod
    def _same_target(a: Rule, b: Rule) -> bool:
        if a.scope != b.scope:
            return False
        if a.scope == DEVICE:
            return a.fingerprint == b.fingerprint
        return a.vid_pid == b.vid_pid

    def _write(self) -> None:
        """Atomic: a crash mid-write leaves the old file, never half a file."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        body = json.dumps({"version": 1, "rules": [asdict(r) for r in self.rules]},
                          indent=2) + "\n"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.fchmod(fd, 0o644)   # an old .tmp may have kept a looser mode
        with os.fdopen(fd, "w") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        self._stamp = self._current_stamp()
