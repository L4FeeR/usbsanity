# USBSanity — Modules 2 and 3 Technical Documentation

**Project:** USBSanity — analyse USB devices before the Linux kernel is allowed to trust them
**Modules covered:** M2 (profiler) and M3 (analyzer)
**Platform:** Linux (developed and tested on CachyOS, kernel 7.2.6, Python 3.14)
**Status:** complete, 44 tests passing, verified against live hardware and synthetic attack devices

---

## 1. What these two modules add

Module 1 built the **gate**: the ability to hold a USB device at the kernel's
authorization boundary, fully enumerated but with no driver bound, so it can be
inspected while it is powerless to act.

But M1 could only read what sysfs exposes as flat attributes — vendor, product,
serial, speed. Those say *who a device claims to be*. They say nothing about
*what it can do*. In the previous session's live test, a genuine SanDisk flash
drive reported:

```
class=0x00 sub=0x00 proto=0x00  usb=3.20  speed=5000Mbps
```

A BadUSB device reports exactly the same thing. `bDeviceClass = 0x00` means
"per-interface" — the device declines to describe itself at the device level.
**M1 therefore cannot tell a flash drive from a weaponised one.** That was the
measured gap these two modules close.

- **M2 (profiler)** recovers what a device can actually do, by parsing its raw
  descriptor bytes while it is still blocked.
- **M3 (analyzer)** judges that capability set and proposes a verdict, with a
  written reason for every point of risk it assigns.

---

## 2. Concept: how a USB device describes itself

Every USB device answers the question "what are you?" with a set of nested
**descriptors**. They form a tree:

```
Device descriptor            "I am vendor 0781, product 5581, USB 3.20"
└── Configuration descriptor  "here is one way I can be operated, 100 mA"
    ├── Interface descriptor  "function 0: Mass Storage (class 08/06/50)"
    │   ├── Endpoint          bulk IN   — data flowing device → host
    │   └── Endpoint          bulk OUT  — data flowing host → device
    └── Interface descriptor  "function 1: HID keyboard (class 03/01/01)"
        ├── HID descriptor    "my report descriptor is 65 bytes long"
        └── Endpoint          interrupt IN — keystrokes
```

Three ideas matter for this project:

**1. The interface layer is where the truth lives.** A USB device is not one
thing; it is a bundle of *functions*, and each function is an interface with a
three-byte class code. `08/06/50` is mass storage. `03/01/01` is a boot
keyboard. The device-level class is usually `0x00`, meaning "look at my
interfaces". So any honest question about what a device can do is a question
about its interfaces.

**2. The kernel binds drivers per interface.** This is why a single physical
device can be a disk *and* a keyboard at once: the kernel binds `usb-storage`
to one interface and `usbhid` to the other. Neither driver is aware of the
other. Nothing in USB prevents this combination, and nothing warns the user.

**3. A device's descriptors are entirely self-declared.** There is no
authentication anywhere in USB. A device says what it is and the host believes
it. This is not a bug being exploited; it is how the bus was designed, in an
era when plugging something in implied physical trust.

### The class codes that matter here

| Code | Class | Why it matters |
|------|-------|----------------|
| `0x03` | HID | Keyboards. The attack surface — can type anything a user can |
| `0x08` | Mass Storage | Flash drives. The disguise, and the reason it gets plugged in |
| `0x02` / `0x0A` / `0xE0` | CDC / CDC-Data / Wireless | Network interfaces — can redirect traffic |
| `0x09` | Hub | Never gated; blocking one takes down a whole bus |
| `0xFF` | Vendor-specific | Opaque: the descriptors reveal nothing |

A boot keyboard specifically declares `03/01/01`: class HID, subclass 1 (boot
protocol), protocol 1 (keyboard). It is called *boot* protocol because it is
simple enough for a BIOS to drive before any OS loads — which also means it
starts working the instant it is authorized, with no negotiation. That is
exactly the property a HID injector needs.

---

## 3. Concept: the blind spot M2 exists to fill

Here is the constraint that shaped M2's whole design.

When a device is authorized, the kernel creates a sysfs directory for each
interface, and the interface class is readable there:

```
/sys/bus/usb/devices/4-2        the device
/sys/bus/usb/devices/4-2:1.0    interface 0   ← bInterfaceClass readable here
```

**When a device is deauthorized, those interface directories do not exist.**
The kernel has not chosen a configuration, so no interfaces are registered.
The one moment we most need to ask "is there a keyboard hiding in this flash
drive?" is precisely the moment sysfs cannot answer.

The way through is a file the kernel populates *during enumeration*, before it
consults authorization at all:

```
/sys/bus/usb/devices/4-2/descriptors
```

This contains the raw descriptor bytes the device sent: the device descriptor,
then every configuration descriptor with its interfaces and endpoints,
concatenated. It is available for deauthorized devices. So USBSanity parses
those bytes itself rather than relying on the kernel's parsed view.

**This is the central technical claim of M2, and it is worth demonstrating
live:** capability analysis is possible on a device that has not been trusted.

---

## 4. Module 2 — `profiler/`

### 4.1 The parsing loop

Every USB descriptor begins with its own length and type:

```
byte 0: bLength            how many bytes this descriptor occupies
byte 1: bDescriptorType    1=device, 2=configuration, 4=interface,
                           5=endpoint, 0x21=HID, ...
```

So the whole blob is walked by stepping `bLength` bytes at a time, decoding
each descriptor by its type and attaching it to whatever came before it —
endpoints to the current interface, interfaces to the current configuration.

```python
while offset + 2 <= len(blob):
    length = blob[offset]
    dtype = blob[offset + 1]
    ...decode...
    offset += length
```

### 4.2 Parsing hostile input

A point worth making explicitly to a reviewer: **these bytes are entirely
under the attacker's control.** A malicious device can send any descriptor it
likes, including ones that are self-contradictory or malformed. Historically,
descriptor parsing has been a source of kernel vulnerabilities.

So the parser never raises on bad input. It records the problem and continues
where it can, because *a device with malformed descriptors is itself a
finding*, not an error to be discarded. Three specific traps are handled:

| Malformed input | Naive behaviour | What M2 does |
|---|---|---|
| `bLength = 0` | Infinite loop — the walker never advances | Records "zero-length descriptor", stops |
| `bLength` longer than the remaining bytes | Reads past the buffer | Records the mismatch, keeps what already parsed |
| Interface before any configuration | Attaches to `None`, crashes | Records "interface outside any configuration" |

Each of these has a test.

### 4.3 What M2 fills in, and what it deliberately cannot

It populates `UsbDevice.configurations` and `UsbDevice.interfaces`, and
overrides the device-level fields with the descriptor's own raw values rather
than the kernel's summary.

One thing it can get only partially: the **HID report descriptor**. The HID
descriptor announces its length, and M2 captures that — your laptop's built-in
keyboard declares a 745-byte report descriptor. But the report descriptor's
*contents* require an actual control transfer performed by `usbhid` once bound
to the interface, which is exactly what is being withheld. Reading it would
mean trusting the device first, which would defeat the purpose. Its contents
are therefore out of scope for static analysis and belong to M4's behavioural
analysis instead.

### 4.4 Verified on real hardware

| Device | What M2 recovered |
|---|---|
| ASUS FHD webcam (`13d3:52ba`) | 19 interface descriptors across 5 interfaces, Video class `0e`, plus a DFU firmware interface `fe/01/01` |
| MediaTek Wi-Fi/BT (`13d3:3602`) | 10 interface descriptors, Wireless Controller `e0/01/01` |
| Built-in keyboard (`0b05:19b6`) | 1 interface, `03/01/01` boot keyboard, 1 interrupt endpoint, 745-byte HID report descriptor |
| Realtek 2.5G LAN (`0bda:8156`) | 3 configurations, vendor-specific interfaces |

---

## 5. Concept: what actually makes a device malicious

This is the reasoning behind M3, and the part most worth being able to defend.

A naive detector matches known-bad vendor/product IDs, the way early antivirus
matched file hashes. That fails here for a specific reason: **a USB device's
identity is two bytes of firmware.** Any attacker can set their VID/PID to
SanDisk's. Identity-based detection catches only attackers who did not bother.

What an attacker cannot fake away is **capability**. A HID injector must
declare a keyboard interface, because that is the only way the kernel will
bind a keyboard driver and let it type. Remove the declaration and the attack
stops working. The malicious capability has to be visible in the descriptors,
or it does not function.

So M3 divides its signals in two, and weights them accordingly:

| | Example | Can an attacker hide it? | Weight |
|---|---|---|---|
| **Structural** | "declares storage *and* a keyboard" | No — removing it breaks the attack | Heavy (40–70) |
| **Identity** | "vendor ID matches a known Ducky board" | Yes — two bytes | Light (0–35) |

The headline rule follows directly: **a device that is both a disk and a
keyboard**. There is no legitimate product that needs to be both. The storage
is what gets it plugged in and trusted; the keyboard is what runs the payload.

### Explainability as a design requirement

Every finding carries its own weight, so the risk score is simply their sum.
There is no scoring table hidden anywhere else in the codebase.

This is deliberate. The question a user actually asks is not "what is the
score?" but **"why are you blocking my drive?"** A model that scored better on
paper but could not answer that would be useless in the UI, and unreviewable by
a mentor. Every point of every score traces to a named finding with a written
justification aimed at a non-expert.

---

## 6. Module 3 — `analyzer/`

### 6.1 Structure

Each rule is an independent function taking a profiled device and returning a
`Finding` or `None`. Adding a detection means writing a function and listing
it. Each rule can be read, tested and explained on its own.

A rule that raises is logged and skipped — one broken rule must never leave a
device un-assessed. This has a test.

### 6.2 The full rule set

| Weight | Finding | Severity | ATT&CK | What it catches |
|-------:|---------|----------|--------|-----------------|
| 70 | `hid.storage_keyboard_composite` | critical | T1200, T1091 | **The BadUSB signature**: storage + keyboard in one device |
| 65 | `hid.storage_branding_keyboard` | critical | T1200 | Branded as a flash drive, but the only thing it does is type |
| 50 | `hid.keyboard_with_other_function` | high | T1200 | A keyboard smuggled into some other peripheral |
| 45 | `net.network_with_other_function` | high | T1200, T1557 | Network interface bolted onto something else — traffic redirection |
| 40 | `sig.usb_gadget` | high | T1200 | Identifies as a Linux USB gadget: a whole computer emulating a peripheral |
| 40 | `desc.class_contradiction` | high | T1200 | Device-level class disagrees with every interface it contains |
| 35 | `sig.known_attack_tool` | medium | T1200 | VID:PID matches a known HID-injection board |
| 30 | `desc.interface_count_mismatch` | medium | T1200 | Descriptor claims more interfaces than it provides |
| 25 | `hid.multiple_keyboards` | medium | T1200 | Several keyboard interfaces — a way to split a payload |
| 25 | `desc.storage_low_speed` | medium | T1200 | Claims storage but runs at 12 Mbps, where real storage is unusable |
| 25 | `desc.malformed` | medium | T1200 | Descriptors could not be fully parsed |
| 20 | `desc.junk_serial` | medium | — | Placeholder serial: cannot identify the device |
| 15 | `desc.vendor_specific_only` | low | — | Every interface is class `0xFF`: descriptors reveal nothing |
| 10 | `desc.multiple_configurations` | low | — | Can present different capability sets at different times |
| 8 | `desc.no_serial` | low | — | Identifiable only by port, not by device |
| 5 | `net.network_adapter` | info | T1557 | A plain network adapter — normal, but noted |
| 0 | `hid.keyboard_present` | info | T1200 | "This device can type" — no risk added, always shown |

Two design details in that table:

- `hid.keyboard_present` has **weight 0**. It adds no risk, because a keyboard
  is not suspicious. It exists so the UI can always state the single most
  important fact about a device. Severity and risk are not the same thing.
- `r_keyboard_with_other_function` explicitly *defers* when storage is present,
  so the same situation is not scored twice by two rules. Tested.

### 6.3 Scoring and verdicts

```
score = min(100, sum of all finding weights)

score >= 70  ->  BLOCK      refuse it
score >= 35  ->  INSPECT    behavioural analysis before any access (M4)
score >= 15  ->  PROMPT     ask the user
otherwise    ->  ALLOW      authorize it
```

With one override:

> **A device that declares a keyboard is never auto-allowed, whatever its
> score.**

The reasoning: descriptors say what a device *may* do. Only the keystroke cage
shows what it *does*. Typing is the single capability this project exists to
contain, so anything that can type is routed to M4 rather than trusted on
paperwork. In the current build M4 does not exist yet, so such devices are held
and reported — which is the honest behaviour rather than a false pass.

The verdict is a **proposal**. M7 (policy) will own the final decision, because
that depends on the user's allow-list and preferences, which are not the
analyzer's business.

---

## 7. How the modules connect

No module imports another. The pipeline is assembled entirely through the event
bus built in M0:

```
M1 interceptor   udev event        publishes  device.detected
                                                  │
M2 profiler      subscribes to device.detected ───┘
                 parses descriptors    publishes  device.profiled
                                                  │
M3 analyzer      subscribes to device.profiled ───┘
                 runs 17 rules         publishes  device.analyzed
                                                  │
   daemon        subscribes to device.analyzed ───┘
                 applies the verdict (interim; M7 will own this)
```

Adding M2 and M3 required **no change to M1**. That is the payoff of the bus:
a new module needs to know only a topic name and the shared data model.

Verified end to end by pushing a real device through the chain:

```
profiler  profiled ITE Device(8910): 1 config(s), 1 interface(s) -> HID
analyzer  assessed ITE Device(8910): score 8/100, 2 finding(s) -> INSPECT
daemon    VERDICT INSPECT  ITE Device(8910) [0b05:19b6] on 3-4  score 8/100
```

---

## 8. Results

### 8.1 Live hardware

```
Azurewave ASUS FHD webcam      ALLOW      0/100
MediaTek Wireless_Device       PROMPT    25/100   placeholder serial '000000000'
ITE Device(8910)  [keyboard]   INSPECT    8/100   can type
Realtek USB 2.5G LAN           PROMPT    25/100   vendor-specific, 3 configurations
```

### 8.2 Synthetic devices (`usbsanity simulate`)

Attack hardware is not needed to demonstrate the detection, and the same
samples keep the BadUSB rules testable in CI with no USB ports involved.

```
flash-drive      0/100  ALLOW    genuine SanDisk flash drive
keyboard         0/100  INSPECT  ordinary USB keyboard
unifying         8/100  INSPECT  Logitech keyboard+mouse receiver
ducky           43/100  INSPECT  Rubber Ducky style HID injector
badusb         100/100  BLOCK    BadUSB: flash drive that can also type
disguised       73/100  BLOCK    keyboard branded as a flash drive
rogue-net       93/100  BLOCK    Linux gadget with storage + ethernet
```

### 8.3 Three results worth explaining, not hiding

**A genuine keyboard scores 0 but is not allowed.** This is the override in
§6.3 working as designed, not a bug. Zero risk findings, and still not trusted,
because static analysis has reached the limit of what it can prove.

**The Rubber Ducky only scores 43.** Structurally, a Ducky *is* just a
keyboard — there is nothing anomalous in its descriptors, because a real
keyboard's descriptors are what it is imitating. Its 43 points come from
lightweight, spoofable signals (a known board ID, no serial number) that a
competent attacker would remove, dropping it to 0. **Descriptor analysis cannot
catch a well-made HID injector, and claiming otherwise would be dishonest.**
This is the precise, measured gap that M4 exists to close: a Ducky is
distinguishable from a keyboard only by *how it types* — thousands of
keystrokes per minute with near-zero timing variance, beginning seconds after
being plugged in.

**The Realtek LAN adapter is a false positive.** It scores 25 (PROMPT) for two
genuinely unusual but legitimate properties: vendor-specific interfaces and
three configurations. This is the expected cost of heuristic detection, and the
designed answer is M7's allow-list, where a user confirms a device once. False
positive rate on everyday hardware is a fair evaluation metric for this project
and should be measured rather than assumed.

---

## 9. Stated limits

- **M3 cannot catch a well-built HID injector.** §8.3. This is a property of
  static descriptor analysis, not an implementation shortcoming.
- **The signature tables are unverified.** The entries in `signatures.py` are
  marked `UNVERIFIED` in the source and weighted as hints (35 max) precisely so
  that a wrong or stale entry can nudge a score but never condemn a device on
  its own. They need confirming against hardware or citable sources before
  being relied on.
- **HID report descriptor contents are unavailable** by design. §4.3.
- **The verdict is not yet enforced by a real policy.** The daemon currently
  applies the analyzer's proposal directly. M7 will replace this.
- **Alternate settings are counted as interfaces in some views.** The webcam
  legitimately reports 19 interface descriptors across 5 interface numbers;
  capability checks correctly deduplicate by interface number.

---

## 10. Testing

**44 tests, all passing** (`python3 -m pytest tests/ -v` after
`sudo pacman -S python-pytest`).

| Suite | Tests | Covers |
|---|---|---|
| `test_core.py` | 14 | M0: identity, capability flags, scoring, event bus, config merge |
| `test_profiler.py` | 14 | M2: descriptor decoding, and every malformed-input trap |
| `test_analyzer.py` | 16 | M3: attack detection, genuine-device false positives, rule isolation, thresholds |

M2's tests build descriptor blobs byte by byte with `struct.pack`, so the
parser is tested against exactly the input it claims to handle — including
input no real device would ever send. M3's tests run entirely on synthetic
samples, so BadUSB detection is verified with no attack hardware and no USB
ports.

Two tests deliberately raise exceptions (`ValueError: boom`) to prove that one
broken rule or subscriber cannot stop the rest of the pipeline. Their
tracebacks appearing in the test output is the expected result.

---

## 11. How to run it

```sh
# Risk-score everything currently plugged in. No root needed.
python3 -m usbsanity scan

# Demonstrate detection against synthetic attack hardware.
python3 -m usbsanity simulate --list
python3 -m usbsanity simulate badusb

# Every interface descriptor of every connected device.
python3 -m usbsanity devices

# The full pipeline, live. Plug something in.
python3 -m usbsanity watch
```

To see the gate act on a verdict, run in enforce mode limited to a controller
that does not carry the built-in keyboard (which is USB, on `usb3`):

```sh
# ~/usbsanity-test.toml
# [interceptor]
# enforce = true
# buses = ["usb7", "usb8"]
sudo python3 -m usbsanity -c ~/usbsanity-test.toml watch --enforce

sudo python3 -m usbsanity allow 7-1     # release one held device
sudo python3 -m usbsanity block 7-1     # cut one off
sudo python3 -m usbsanity unlock        # emergency: reopen every controller
```

---

## 12. File index

| File | Lines | Role |
|---|---:|---|
| `usbsanity/profiler/descriptors.py` | 203 | The descriptor parser |
| `usbsanity/profiler/profiler.py` | 111 | Fills a `UsbDevice`, publishes `device.profiled` |
| `usbsanity/analyzer/rules.py` | 401 | The 17 detection rules |
| `usbsanity/analyzer/analyzer.py` | 98 | Runs the rules, scores, proposes a verdict |
| `usbsanity/analyzer/samples.py` | 147 | Synthetic devices, including attack hardware |
| `usbsanity/analyzer/signatures.py` | 73 | Vendor and known-tool lookup tables |
| `tests/test_profiler.py` | 129 | 14 tests |
| `tests/test_analyzer.py` | 116 | 16 tests |

M2 + M3 add roughly **1,050 lines of implementation and 245 lines of tests**.
The project now totals about 2,600 lines of implementation.

---

## 13. Next module

**M4 — `sandbox/hid.py`: the keystroke cage.**

§8.3 measured exactly why it is needed. M4 authorizes a suspect HID device but
immediately takes exclusive control of its input node with `EVIOCGRAB`, so the
keystrokes reach **USBSanity and nothing else** — not the shell, not the
desktop, not X11 or Wayland. The device fires its entire payload into a
recording buffer while the system stays untouched.

Two things then become possible that no amount of descriptor analysis could
deliver: timing analysis that separates a human from an injector, and the
recovered payload itself — the actual commands the device tried to run, shown
back to the user.
