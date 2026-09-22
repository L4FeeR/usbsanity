# USBSanity

Analyse USB devices **before** the Linux kernel is allowed to trust them.

When you plug a device in, USBSanity holds it at the kernel's authorization
gate, reads everything it claims about itself, decides whether it is what it
pretends to be, and — for anything that looks like a HID injection device —
runs its payload into a cage where the keystrokes are recorded and **nothing
reaches the system**. You then see the exact commands the device tried to run.

Targets BadUSB, Rubber Ducky / "ruky" style HID injectors, keyboard-in-a-flash-drive
composites, rogue USB ethernet adapters, and malicious storage.

## How the gate works

Linux exposes `authorized_default` on every USB root hub. Set it to `0` and the
kernel still fully enumerates a new device — it reads the descriptors, so we can
inspect it — but binds **no driver** to it. A keyboard cannot type. A flash drive
cannot mount. An ethernet adapter cannot route. The device sits inert until we
write `1` to its `authorized` attribute.

That single mechanism is what makes analysis-before-access possible rather than
a race against the attacker.

A consequence that shapes the design: while a device is deauthorized the kernel
does **not** create its interface nodes (`/sys/bus/usb/devices/1-1:1.0` simply
does not exist). So USBSanity cannot learn what interfaces a device has from
sysfs at the one moment it matters most. Instead it parses the raw descriptor
bytes out of `/sys/bus/usb/devices/1-1/descriptors`, which the kernel *does*
populate during enumeration, before the authorization check. See M2.

## Modules

| # | Module | Status |
|---|--------|--------|
| M0 | `core` — data model, config, logging, event bus | done |
| M1 | `interceptor` — udev monitor + kernel authorization gate | done |
| M2 | `profiler` — raw USB descriptor parser | done |
| M3 | `analyzer` — heuristic risk scoring | done |
| M4 | `sandbox.hid` — the keystroke cage (`EVIOCGRAB`) | next |
| M5 | `sandbox.decoder` — scancodes → text → intent, MITRE ATT&CK | |
| M6 | `sandbox.storage` — namespaced read-only mount + content scan | |
| M7 | `policy` — allow / block / quarantine / prompt, device pinning | |
| M8 | `ui` — Quickshell alert overlay + payload replay | |
| M9 | `forensics` — incident timeline and report export | |

Modules never import each other. They communicate over the event bus in
`usbsanity/core/events.py`, which is what makes each one testable on its own:
you can feed the analyzer a synthetic `device.profiled` event with no USB
hardware present at all.

## Install

```sh
sudo pacman -S python-pyudev python-evdev
```

## Usage

```sh
# What does the bus look like right now?
python3 -m usbsanity status
python3 -m usbsanity devices          # now includes every interface descriptor

# Risk-score everything currently plugged in. No root needed.
python3 -m usbsanity scan

# Show the detection working against synthetic attack hardware.
python3 -m usbsanity simulate --list
python3 -m usbsanity simulate badusb

# Watch devices arrive, without touching anything. Start here.
python3 -m usbsanity watch

# Actually gate the bus. Needs root.
sudo python3 -m usbsanity watch --enforce

# Release or cut off one device by hand.
sudo python3 -m usbsanity allow 4-2
sudo python3 -m usbsanity block 4-2

# If the daemon died with the gate closed and nothing you plug in works:
sudo python3 -m usbsanity unlock
```

## How a device is judged

M3 scores a device out of 100 by summing the weight of every finding, then
proposes a verdict: **block** at 70+, **inspect** at 35+, **prompt** at 15+,
otherwise **allow**. A device that declares a keyboard is never auto-allowed
however clean it looks, because descriptors only say what a device *may* do --
M4's keystroke cage is what shows what it actually does.

Structural findings (what the interfaces say the device can do) carry the heavy
weights, because firmware cannot hide them and still work. Identity findings
(vendor IDs, product names, serials) are trivially spoofable, so they only ever
nudge the score.

## Safety

Two failure modes would make this tool worse than useless. Both are guarded:

- **Locking you out.** If your only keyboard is USB and USBSanity deauthorizes
  it, the machine is unusable. Every device already plugged in when the daemon
  starts is recorded as trusted and can never be blocked, and root hubs are
  never touched.
- **A dead bus after a crash.** `engage()` records each hub's previous
  `authorized_default` so shutdown can restore it; the systemd unit runs
  `usbsanity unlock` on stop; and the command exists for manual recovery.

`enforce` defaults to **false**. USBSanity will not gate your bus until you
explicitly ask it to.
