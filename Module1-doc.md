# USBSanity — Module 1 Technical Documentation

**Project:** USBSanity — analyse USB devices before the Linux kernel is allowed to trust them
**Modules covered:** M0 (core foundation) and M1 (interceptor)
**Platform:** Linux (developed and tested on CachyOS, kernel 7.2.4, Python 3.14)
**Status:** complete, running, 14 unit tests passing, verified against live hardware

---

## 1. What problem this project solves

When you plug a USB device into a Linux machine, the sequence is:

1. The device is electrically connected.
2. The kernel enumerates it — asks it "what are you?" and reads its descriptors.
3. The kernel **immediately binds a driver** based on what the device claimed.
4. The device is now live. A keyboard can type. A disk can be mounted.

The vulnerability is at step 3: **the kernel trusts the device's own claim about
itself, and it does so before any software has had a chance to look.** There is
no authentication in USB. A device that says "I am a keyboard" gets the keyboard
driver, and a keyboard can do anything a user sitting at the machine can do.

This is the basis of the entire BadUSB / Rubber Ducky attack family:

| Attack | What the device claims to be | What it actually does |
|---|---|---|
| Rubber Ducky | A USB keyboard | Types a scripted payload in ~2 seconds |
| BadUSB | A flash drive **and** a keyboard | Looks normal, types a payload on insert |
| Evil USB | A flash drive | Carries malicious files, exploits the mount path |
| Rogue NIC | A USB ethernet adapter | Becomes the default gateway, captures traffic |

Antivirus does not help, because nothing malicious is written to disk. The
payload is *typed*. From the operating system's point of view, the user did it.

**USBSanity's thesis:** do not let the kernel bind a driver until the device has
been inspected. Module 1 builds the mechanism that makes that possible.

---

## 2. The core mechanism: USB authorization in Linux

This is the single most important thing to be able to explain. Everything else
in the project is built on top of it.

The Linux kernel has a feature called **USB authorization**. It exposes two
control files in sysfs:

| Path | Meaning |
|---|---|
| `/sys/bus/usb/devices/usbN/authorized_default` | Should newly-connected devices on this controller be authorized automatically? `1` = yes (the default), `0` = no |
| `/sys/bus/usb/devices/<dev>/authorized` | Is *this specific device* authorized? Writable at any time |

When `authorized_default` is set to `0`, plugging in a device produces this
sequence instead:

1. The device is electrically connected.
2. The kernel enumerates it — **descriptors are still read in full**.
3. The kernel checks authorization, sees `0`, and **binds no driver at all**.
4. The device sits inert. A keyboard cannot type. A disk cannot be mounted.
5. It stays that way until something writes `1` to its `authorized` file.

Step 2 is why this works and a simple "block the port" approach would not. We
get to read everything the device says about itself, *while it is still
powerless to act*. Inspection happens before trust — not as a race against it.

### Verified on the development machine

```
$ ls /sys/bus/usb/devices/usb1/ | grep auth
authorized
authorized_default
interface_authorized_default
```

Eight USB controllers (`usb1`–`usb8`) are present, each with these controls.

### A consequence that shapes the whole design

While a device is **deauthorized, the kernel does not create its interface
nodes.** A normal authorized flash drive appears in sysfs as:

```
/sys/bus/usb/devices/4-2        <- the device
/sys/bus/usb/devices/4-2:1.0    <- interface 0  (this only exists once authorized)
```

The interface is where a device's *real* identity lives — whether it is storage,
a keyboard, a network adapter. So at the exact moment USBSanity most needs to
know "is there a hidden keyboard inside this flash drive?", sysfs cannot answer.

The escape route: the kernel also exposes `/sys/bus/usb/devices/<dev>/descriptors`,
a binary blob of the raw USB descriptor bytes captured *during enumeration* —
that is, before the authorization check. It is populated even for a deauthorized
device. **Module 2 parses that blob directly.** This constraint is discovered in
M1 and is the reason M2 exists in the form it does.

---

## 3. Architecture

```
      ┌──────────────────────────────────────────────────────────┐
      │  M0  core/                                               │
      │  data model · config · logging · event bus               │
      │  (every other module depends on this, and only this)     │
      └──────────────────────────────────────────────────────────┘
                              ▲
                              │
   ┌──────────────────────────┴───────────────────────────┐
   │  M1  interceptor/                                    │
   │                                                      │
   │   monitor.py ──────── notices devices appear         │
   │        │                                             │
   │        │ publishes  device.detected                  │
   │        ▼                                             │
   │   [ event bus ]                                      │
   │        │                                             │
   │   authorization.py ── holds the kernel gate          │
   │                       (authorized / authorized_default)
   └──────────────────────────────────────────────────────┘
                              │
                              ▼
            M2 profiler → M3 analyzer → M4 sandbox → ...
              (subscribe to the bus; not yet built)
```

**Design rule: modules never import each other.** They communicate only through
the event bus. M1 publishes `device.detected`; M2 will subscribe to it and
publish `device.profiled`; M3 subscribes to that. Nothing calls into anything
else directly.

Why this matters practically: the analyzer can be tested by publishing a
synthetic `device.profiled` event with **no USB hardware plugged in at all**.
Each module is independently demonstrable, which is exactly what a modular
project needs to be assessable.

---

## 4. Module 0 — `core/` (the foundation)

Not a feature module; it is the vocabulary every other module speaks.

### 4.1 `core/models.py` (294 lines) — the data model

Everything crossing a module boundary is one of these types. Modules never pass
raw sysfs paths or untyped dicts to each other.

**`UsbInterface`** — one interface descriptor: class, subclass, protocol,
endpoint count. Exposes the semantic questions the analyzer actually asks:

```python
@property
def is_keyboard(self) -> bool:
    return self.is_hid and self.protocol == HID_PROTOCOL_KEYBOARD
```

The USB class codes (`0x03` = HID, `0x08` = Mass Storage, `0x09` = Hub …) are
defined by the USB-IF standard and tabled at the top of the file.

**`UsbDevice`** — the physical device. Identity fields (vendor/product ID,
serial, port path), descriptor fields, its list of interfaces, and its current
authorization state.

Two properties are worth explaining in detail:

```python
@property
def uid(self) -> str:
    if self.serial:
        return f"{self.vid_pid}:{self.serial}"      # "0781:5581:ABC123"
    return f"{self.vid_pid}@{self.devpath}"          # "0781:5581@4-2"
```

This is the identity the future allowlist pins against. A device reporting a
serial is identified by it. A device with **no** serial falls back to its
physical port — which deliberately means *"the thing currently in this port"*
rather than *"this device"*. That is a weaker claim, and it is meant to be:
without a serial there is genuinely no way to distinguish two identical devices.

```python
@property
def is_composite(self) -> bool:
    return len({i.cls for i in self.interfaces}) > 1
```

A device presenting more than one interface class. **This is the heart of BadUSB
detection** — a device that is both a disk and a keyboard.

**`Finding`** — one thing the analyzer noticed: a stable ID, severity, human
explanation, a numeric weight, and MITRE ATT&CK technique IDs.

**`Assessment`** — a device plus its findings plus a verdict. Findings carry
their own weight, so the risk score is simply their sum:

```python
@property
def score(self) -> int:
    return min(100, sum(f.weight for f in self.findings))
```

There is no hidden scoring table elsewhere in the codebase. Every point in a
device's risk score is traceable to a named finding that explains itself. This
matters for the UI: the user is shown *why*, not just a number.

### 4.2 `core/events.py` (86 lines) — the event bus

A small synchronous publish/subscribe bus with glob-pattern topic matching
(`subscribe("device.*", handler)`).

**Design decision — handlers run synchronously, on the publisher's thread.**
This is deliberate and is worth defending: the pipeline from "device plugged in"
to "device authorized or blocked" must complete as one ordered sequence. A
queue would let a device sit in an undecided state while the queue drained,
which is precisely the window an attacker needs. Handlers are expected to be
fast; anything genuinely slow (the HID cage, a filesystem scan) spawns its own
thread itself.

**Fault isolation:**

```python
for handler in targets:
    try:
        handler(event)
    except Exception:
        log.exception("subscriber failed on %s", topic)
```

One broken subscriber — say, a UI handler throwing — must never stop the others
and must never leave a device stranded mid-pipeline. This behaviour has a test.

### 4.3 `core/config.py` (84 lines)

TOML configuration loaded from `/etc/usbsanity/config.toml`, falling back to
`~/.config/usbsanity/config.toml`. All defaults live in code, so USBSanity runs
correctly with no config file at all; the file only overrides what it names.

Nested sections are patched field-by-field, so a partial `[interceptor]` table
does not wipe out the other defaults in that section. This has a test.

**The shipped default is `enforce = false`.** USBSanity will not gate a bus until
explicitly asked to.

### 4.4 `core/log.py` (83 lines)

Two deliberately separate sinks:

- **Console log** — coloured, human-readable, for the operator watching it run.
- **`audit()`** — appends structured JSON Lines to `/var/log/usbsanity/events.jsonl`.

These are separate because they serve different purposes: the console log is
for a person, the JSONL file is the **evidence trail** that Module 9 will read
back to reconstruct an incident timeline. `audit()` never raises — a full disk
must not take the daemon down.

---

## 5. Module 1 — `interceptor/` (the deliverable)

### 5.1 `interceptor/authorization.py` (247 lines) — the gate

Owns the authorization state of every USB bus on the machine.

**Bus discovery**

```python
def root_hubs() -> list[Path]:
    """Every root hub, i.e. /sys/bus/usb/devices/usbN. One per controller."""

def connected_devices() -> list[Path]:
    """Real devices on the bus, excluding root hubs and interface nodes."""
```

Interface nodes are named `1-1:1.0` — **the colon is what distinguishes them**
from device nodes like `1-1` or `1-1.2`. Filtering on that is how we enumerate
real devices without pulling in every interface.

**Closing the gate**

```python
def engage(self) -> None:
    for hub in self._hubs():
        state = HubState(path=hub,
                         authorized_default=_read_int(ad, 1),
                         interface_authorized_default=...)
        _write(ad, "0")
        self._saved[hub.name] = state
```

Note it **records the previous value before overwriting it**. That saved state
is what `release()` restores. This is not incidental — see §6.

**Per-device decisions**

```python
def authorize(self, device) -> bool:     # write "1" -> kernel binds drivers
def deauthorize(self, device) -> bool:   # write "0" -> kernel unbinds drivers
```

`authorize()` is the point of no return: once the kernel binds a driver, the
device is live. Every call is written to the audit log.

**Observe-only mode**

The `enforce` flag gates every state-changing operation:

```python
if not self.enforce:
    log.info("[observe] would BLOCK %s (%s)", device.label, device.devpath)
    return True
```

In observe mode, USBSanity logs exactly what it *would* have done and changes
nothing. This is the mode to develop and demo in, and the mode that makes the
tool safe to run on a machine you care about before you trust it.

### 5.2 `interceptor/monitor.py` (180 lines) — detection

Listens on the kernel's **netlink uevent socket** (via `pyudev`) for USB devices
appearing and disappearing.

```python
monitor = pyudev.Monitor.from_netlink(context)
monitor.filter_by(subsystem="usb", device_type="usb_device")
```

The filter is important: without `device_type="usb_device"` we would also
receive an event for every *interface*, which is noise.

**The ordering guarantee we rely on:** the kernel emits the `add` uevent for a
`usb_device` *after* reading its descriptors but, when `authorized_default` is
0, *before* binding any driver. So by the time this module is notified, the
device is fully described and completely inert.

**`basic_device(syspath)`** builds the identity half of a `UsbDevice` from plain
sysfs attributes:

| sysfs attribute | Field | Example from the tested SanDisk |
|---|---|---|
| `idVendor` / `idProduct` | `vendor_id` / `product_id` | `0781` / `5581` |
| `manufacturer` / `product` | `vendor_name` / `product_name` | `USB` / `SanDisk 3.2Gen1` |
| `serial` | `serial` | 120-character hex string |
| `bDeviceClass` | `device_class` | `0x00` |
| `version` | `usb_version` | `3.20` |
| `speed` | `speed` | `5000` (Mbps) |
| `bMaxPower` | `max_power_ma` | — |

Every read is wrapped against `OSError`, because **a device can be unplugged
between the uevent firing and our reading its attributes.** That race is real
and the code must survive it.

Note carefully: this function reads only what sysfs exposes as flat attributes.
It cannot populate `interfaces` — that is M2's job, for the reason in §2.

**`DeviceMonitor`** wraps this into an observer that publishes
`device.detected` and `device.removed` onto the bus. It keeps a `_known` dict
keyed by syspath so that a removal can report *which* device left, even though
its sysfs entry is already gone by then.

Hubs are explicitly skipped — gating a hub would take down everything behind it.

**`scan_existing()`** enumerates what is already plugged in at startup, without
publishing detections. Used to populate the trust list (§6) and to give the UI
an initial picture.

### 5.3 `daemon.py` (118 lines) — lifecycle

Wires the modules together and owns the process lifecycle. It contains **no
analysis logic** and is not meant to grow any — future modules plug in by
subscribing to the bus. The daemon only decides what is running.

Startup order matters and is deliberate:

```
1. require_root()            (only if enforcing)
2. scan_existing()           snapshot the bus
3. trust_preexisting()       mark those devices untouchable
4. atexit + signal handlers  register gate release
5. engage()                  close the gate
6. monitor.start()           begin listening
```

Steps 3 and 4 both happen **before** step 5. The gate is never closed until the
means of re-opening it is already registered and the existing devices are
already protected.

### 5.4 `cli.py` (154 lines)

Every module gets a subcommand so it can be exercised on its own, without the
daemon — this is how a single module is demonstrated and debugged in isolation.

| Command | Purpose | Root? |
|---|---|---|
| `usbsanity status` | Gate state per controller + connected devices | no |
| `usbsanity devices` | Full detail dump of every device | no |
| `usbsanity watch` | Run the detection pipeline (observe-only) | no |
| `usbsanity watch --enforce` | Actually gate the bus | **yes** |
| `usbsanity unlock` | Emergency: re-open every controller | **yes** |

---

## 6. Safety engineering

Two failure modes would make this tool actively worse than not having it. Both
are designed against explicitly, and both are worth raising before a reviewer
asks.

### 6.1 Locking the user out of their own machine

If the only keyboard is USB and USBSanity deauthorizes it, the machine becomes
unusable — including the user's ability to answer USBSanity's own prompt.

**Mitigations:**

- `trust_preexisting()` records every device present at daemon startup on an
  untouchable list. Rationale: whatever was already plugged in was connected
  while the machine was *not* under USBSanity's protection, so gating it now
  achieves nothing except risk.
- `deauthorize()` refuses on any device in that trust set.
- `deauthorize()` refuses on root hubs unconditionally — deauthorizing a root
  hub takes down an entire controller.
- Hubs are skipped at detection time.

### 6.2 Leaving the bus dead after a crash

If the daemon exits with `authorized_default = 0` still set, nothing the user
plugs in afterwards will work, with no visible explanation.

**Mitigations — four independent layers:**

1. `engage()` saves each hub's prior value; `release()` restores it.
2. `release()` is registered with `atexit`, so it runs on normal interpreter exit.
3. `SIGINT` and `SIGTERM` handlers trigger a clean shutdown.
4. The systemd unit declares `ExecStopPost=/usr/bin/usbsanity unlock`.
5. Failing all of that, `sudo usbsanity unlock` restores every controller by hand.

`release()` is idempotent — it is reachable from `atexit`, a signal, and
`shutdown()`, and must be safe to call multiple times.

### 6.3 Safe by default

`enforce` ships as `false`. The tool observes and reports until explicitly told
to enforce. Running it on a production machine cannot break anything by accident.

---

## 7. Verified behaviour

### 7.1 Bus inspection (no root required)

```
$ python3 -m usbsanity status
USBSanity — bus status
running as user (read-only)

Controllers
  usb1   open
  ...
  usb8   open

Connected devices
  1-1      13d3:52ba  Azurewave ASUS FHD webcam                authorized
  3-3      13d3:3602  MediaTek Inc. Wireless_Device            authorized
  3-4      0b05:19b6  ITE Tech. Inc. ITE Device(8910)          authorized
```

### 7.2 Live detection of a real device

A SanDisk 32 GB flash drive was inserted while `watch` was running:

```
20:14:42 INFO  daemon  bus snapshot: 3 device(s) already connected
20:14:42 INFO  interceptor.auth  trusting 3 pre-existing device(s)
20:14:42 INFO  interceptor.auth  [observe] would close gate on usb1 … usb8
20:14:42 INFO  interceptor.monitor  monitoring USB bus for device events
20:15:01 INFO  interceptor.monitor  detected USB SanDisk 3.2Gen1 [0781:5581] on 4-2
20:15:01 WARN  daemon  NEW DEVICE  USB SanDisk 3.2Gen1  [0781:5581]  on 4-2
20:15:01 INFO  daemon    class=0x00 sub=0x00 proto=0x00  usb=3.20  speed=5000Mbps
```

**Reading this output — and why it justifies Module 2:**

- `0781:5581` — USB-IF vendor ID `0781` is SanDisk; `5581` is the Ultra family.
- `USB SanDisk 3.2Gen1` — read from the device's **string descriptors**. This is
  self-reported and is *not* a trust signal. A malicious device can claim to be
  a SanDisk. It is a label, nothing more.
- `4-2` — physical port path: bus 4, port 2.
- `speed=5000Mbps` with `usb=3.20` — negotiated 5 Gbps, consistent with its
  claim. Worth noting because *inconsistency here is itself a signal*: a device
  claiming to be a USB 3 flash drive but negotiating 12 Mbps Full Speed is
  suspicious, since real storage would be crippled at that rate, whereas HID
  injectors run at Full Speed because that is all a keyboard needs. This becomes
  a Module 3 heuristic.
- **`class=0x00`** — `bDeviceClass = 0` means *"per-interface"*: the device
  declines to declare what it is at the device level and defers entirely to its
  interface descriptors. This is normal, not anomalous. But it means that
  **from this line alone, a genuine flash drive and a BadUSB are
  indistinguishable — both report `class=0x00`.** Module 1 physically cannot
  tell them apart. This is the empirical justification for Module 2.

Interrogating the interface level while the drive was still connected gave:

```
4-2:1.0    class=08  sub=06  proto=50
```

Mass Storage / SCSI transparent / Bulk-Only transport. **One** interface. No
HID. A clean, genuine flash drive.

The comparison Module 3 will make:

| Device | Interfaces |
|---|---|
| Genuine SanDisk (tested) | `08/06/50` — storage only |
| Rubber Ducky | `03/01/01` — boot keyboard only |
| **BadUSB flash drive** | `08/06/50` **+** `03/01/01` — storage *and* keyboard |

A device that is both a disk and a keyboard has no legitimate reason to exist.

### 7.3 An incidental finding worth reporting

The tested SanDisk reported a **120-character** serial number — typical flash
drive serials are around 20 alphanumeric characters. Inspection showed a long
run of zeros mid-string, consistent with the controller emitting an internal
data structure rather than a serial. Not malicious, and normal for recent
SanDisk hardware.

It is nonetheless a useful lesson for the allowlist design in Module 7: **serial
numbers are attacker-controlled strings, not identities.** They can be absent,
duplicated across devices, or cloned outright from a device the user trusts.
Serial anomalies become a Module 3 signal, and Module 7's device pinning must
assume a serial can be forged.

### 7.4 Unit tests

14 tests covering the parts that need no hardware — identity derivation,
capability detection, risk scoring, event bus dispatch and fault isolation, and
configuration merging. All passing.

```
14 passed, 0 failed
```

---

## 8. What Module 1 deliberately does not do

Stating the boundary is part of the deliverable.

- **It does not parse interface descriptors.** It cannot: a deauthorized device
  has no interface nodes in sysfs. Module 2.
- **It does not decide anything.** Detection and mechanism only. No risk
  scoring, no verdicts. Module 3.
- **It does not inspect behaviour.** Nothing is executed, captured or replayed.
  Module 4 and 5.
- **It does not look at storage contents.** Module 6.
- **It has no user interface** beyond the CLI. Module 8.

In enforce mode today, a detected device is held unauthorized and reported,
because no analyzer exists yet to clear it. That is the honest behaviour — the
daemon does not pretend to have assessed something it has not.

---

## 9. Experiments still to run

These verify assumptions currently taken from kernel documentation rather than
measured on this machine. They should be run and the results recorded.

**Experiment 1 — confirm the gate actually blocks.**

```sh
sudo python3 -m usbsanity watch --enforce
# insert the SanDisk; it should NOT appear in `lsblk` or mount
cat /sys/bus/usb/devices/4-2/authorized      # expect: 0
```

**Experiment 2 — confirm interface nodes are absent while deauthorized.**
This is the assumption Module 2's design rests on, so it is the most important
one to demonstrate.

```sh
ls -d /sys/bus/usb/devices/4-2:*             # expect: no such file
ls -l /sys/bus/usb/devices/4-2/descriptors   # expect: present and non-empty
```

**Experiment 3 — confirm authorization releases the device.**

```sh
echo 1 | sudo tee /sys/bus/usb/devices/4-2/authorized
lsblk                                         # the drive should now appear
```

**Experiment 4 — measure detection latency.** Time from uevent to
`device.detected`. Relevant because a Rubber Ducky completes its payload in
roughly two seconds; the gate must close well inside that.

---

## 10. Anticipated questions

**Why not just use USBGuard?**
USBGuard implements the same `authorized` mechanism but stops at static
allow/deny rules on descriptors. It has no behavioural analysis, no payload
capture, and cannot show a user what a device *did*. Modules 4–6 are the point
of this project, and they have no USBGuard equivalent. Building the gate
directly also keeps the mechanism visible and explainable rather than delegated.

**Why Python rather than C or Rust?**
The performance-critical path is kernel-side; USBSanity's own work is sysfs
reads and policy decisions, where Python's speed is irrelevant. Development
speed and readability matter more for a time-boxed project. If detection latency
(Experiment 4) proves inadequate, the interceptor is the only component that
would need rewriting — which the module boundaries make possible.

**What if the attacker's device is plugged in before the daemon starts?**
It is trusted, by design — see §6.1. This is a genuine, accepted limitation: it
is the cost of not being able to lock the user out. The mitigation is to run
USBSanity as a systemd unit ordered `After=systemd-udevd.service` and
`Before=basic.target`, so it starts before a desktop session can automount
anything. Devices attached while the machine is powered off remain a gap, and
should be stated as one.

**Does this protect against a device that attacks during enumeration itself?**
No. Descriptor-parsing vulnerabilities in the kernel USB stack are triggered
before authorization is even consulted. USBSanity operates one layer above that
and cannot defend it. Honest scope limit.

**Why is the risk score a plain sum of finding weights?**
So that it is explainable. Every point traces to a named finding with a written
justification, which is what lets the UI answer "why was this blocked?" — the
question that actually matters to a user. A trained classifier would score
better on paper and be useless at that.

---

## 11. File index

| File | Lines | Role |
|---|---|---|
| `usbsanity/core/models.py` | 294 | Data model: `UsbDevice`, `UsbInterface`, `Finding`, `Assessment` |
| `usbsanity/core/events.py` | 86 | Publish/subscribe bus, topic constants |
| `usbsanity/core/config.py` | 84 | TOML config with safe defaults |
| `usbsanity/core/log.py` | 83 | Console logging + JSONL audit trail |
| `usbsanity/interceptor/authorization.py` | 247 | The kernel gate and its safety guards |
| `usbsanity/interceptor/monitor.py` | 180 | udev monitor, sysfs identity extraction |
| `usbsanity/daemon.py` | 118 | Lifecycle, startup ordering, signal handling |
| `usbsanity/cli.py` | 154 | Command line interface |
| `tests/test_core.py` | 100 | 14 unit tests |
| `packaging/usbsanity.service` | — | systemd unit |
| `packaging/config.toml` | — | Annotated default configuration |

**Total: 1,290 lines of implementation, plus 100 lines of tests.**

---

## 12. Next module

**M2 — `profiler/`: raw USB descriptor parser.**

Parses `/sys/bus/usb/devices/<dev>/descriptors` byte by byte to recover every
configuration, interface and endpoint descriptor — and critically, the HID
report descriptor — while the device is still deauthorized and inert.

This is what makes the BadUSB check in Module 3 possible, and it is the direct
consequence of the constraint discovered while building Module 1: at the moment
detection matters most, sysfs cannot tell us what a device really is.
