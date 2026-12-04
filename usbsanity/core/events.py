"""A small synchronous publish/subscribe bus.

Modules never import each other directly. The interceptor publishes
`device.detected`; the profiler subscribes to it and publishes
`device.profiled`; the analyzer subscribes to that, and so on. That keeps each
module independently testable -- you can feed the analyzer a synthetic
`device.profiled` event with no USB hardware present at all.
"""

import fnmatch
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .log import get_logger

log = get_logger("core.events")


# -- topic names, referenced everywhere; never spell these as raw strings ----
class Topic:
    DEVICE_DETECTED = "device.detected"    # M1 -> a device appeared
    DEVICE_PROFILED = "device.profiled"    # M2 -> descriptors parsed
    DEVICE_ANALYZED = "device.analyzed"    # M3 -> assessment ready
    DEVICE_REMOVED = "device.removed"      # M1 -> unplugged
    DEVICE_STATE = "device.state"          # any -> state transition

    SANDBOX_STARTED = "sandbox.started"    # M4 -> device caged
    SANDBOX_KEYSTROKE = "sandbox.keystroke"  # M4 -> live keystroke capture
    SANDBOX_REPORT = "sandbox.report"      # M4/M5 -> decoded payload
    SANDBOX_STORAGE = "sandbox.storage"    # M6 -> drive contents scanned

    POLICY_DECISION = "policy.decision"    # M7 -> allow/block applied
    USER_COMMAND = "user.command"          # M8 -> operator clicked something
    USER_CLEAN = "user.clean"              # M8 -> operator asked to clean a drive
    USER_SCAN = "user.scan"                # M8 -> operator asked to read a drive now
    STORAGE_CLEANED = "sandbox.cleaned"    # M6 -> worm quarantined off a drive


@dataclass(slots=True)
class Event:
    topic: str
    payload: Any = None
    ts: float = field(default_factory=time.time)


Handler = Callable[[Event], None]


class EventBus:
    """Thread-safe, synchronous dispatch.

    Handlers run on the publisher's thread. That is intentional: the pipeline
    from "device plugged in" to "device authorized or blocked" must complete
    as one ordered sequence, and a queue would let a device sit unauthorized
    while the queue drained. Handlers are expected to be quick; anything slow
    (the HID cage, a filesystem scan) spawns its own thread itself.
    """

    def __init__(self) -> None:
        self._subs: list[tuple[str, Handler]] = []
        self._lock = threading.RLock()

    def subscribe(self, pattern: str, handler: Handler) -> None:
        """Subscribe to a topic. Supports globs: `subscribe("device.*", h)`."""
        with self._lock:
            self._subs.append((pattern, handler))

    def unsubscribe(self, handler: Handler) -> None:
        with self._lock:
            self._subs = [(p, h) for p, h in self._subs if h is not handler]

    def publish(self, topic: str, payload: Any = None) -> Event:
        event = Event(topic=topic, payload=payload)
        with self._lock:
            targets = [h for p, h in self._subs if fnmatch.fnmatchcase(topic, p)]
        for handler in targets:
            try:
                handler(event)
            except Exception:
                # One broken subscriber must not stop the others, and must
                # never leave a device stuck mid-pipeline.
                log.exception("subscriber failed on %s", topic)
        return event


# Process-wide default bus. Tests build their own instance instead.
bus = EventBus()
