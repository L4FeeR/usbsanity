# USBSanity — Project Status (Simple Overview)

A plain-language summary of what this project does today, and what is left to
build. For the full technical detail, see `Module1-doc.md` (the gate) and
`Module2-3-doc.md` (descriptor parsing and risk scoring).

---

## 1. What this project is

**USBSanity checks a USB device before Linux is allowed to trust it.**

Normally, when you plug in a USB device, Linux trusts it immediately. Within a
fraction of a second it is working: a keyboard can type, a pendrive can be
opened. Nobody checks it first.

USBSanity puts a guard at that door. When a device is plugged in, it is held
at the kernel level — Linux can read what the device claims to be, but gives it
**no driver**, so it can do nothing. USBSanity inspects it, decides, and only
then lets it through.

---

## 2. The problem it solves

USB has no authentication. A device says what it is, and the computer believes
it. That is how these attacks work:

| Attack | What it pretends to be | What it really does |
|---|---|---|
| **Rubber Ducky** | A keyboard | Types a malicious script in about 2 seconds |
| **BadUSB** | A flash drive | Is *also* a keyboard, and types a payload when plugged in |
| **Evil USB** | A flash drive | Carries malicious files |
| **Rogue network adapter** | A USB network device | Becomes your gateway and reads your traffic |

Antivirus does not help, because nothing malicious is saved to disk. The
payload is **typed**. To the operating system, it looks like the user did it.

---

## 3. How it works

```
1. You plug in a device
        ↓
2. THE GATE       Linux reads the device but gives it no driver.
   (Module 1)     It cannot type. It cannot be opened. It is frozen.
        ↓
3. INSPECTION     USBSanity reads the device's own description to find out
   (Module 2)     what it can really do -- storage? keyboard? network?
        ↓
4. JUDGEMENT      17 rules score the device from 0 to 100 and decide:
   (Module 3)     allow / block / inspect further / ask the user
        ↓
5. THE DECISION   Safe device  -> the gate opens automatically
                  Risky device -> stays frozen, and you are told exactly why
```

The important part is step 2. Because the device is frozen *while* it is being
inspected, there is no race to win. The check happens before any trust is
given, not at the same time.

---

## 4. What works today

### It can read what a device truly is

Even while the device is blocked and powerless, USBSanity can tell you it is a
"Mass Storage" device, or a "keyboard", or both. This is the part that makes
BadUSB detection possible at all.

### It scores your real devices

```
$ python3 -m usbsanity scan

Azurewave ASUS FHD webcam      ALLOW      0/100
MediaTek Wireless_Device       PROMPT    25/100   placeholder serial '000000000'
ITE Device(8910)  [keyboard]   INSPECT    8/100   can type
Realtek USB 2.5G LAN           PROMPT    25/100   vendor-specific, 3 configurations
```

### It detects attack devices

You do not need to own a Rubber Ducky to show this working:

```
$ python3 -m usbsanity simulate

flash-drive      0/100  ALLOW    genuine SanDisk flash drive
keyboard         0/100  INSPECT  ordinary USB keyboard
ducky           43/100  INSPECT  Rubber Ducky style HID injector
badusb         100/100  BLOCK    BadUSB: flash drive that can also type
disguised       73/100  BLOCK    keyboard branded as a flash drive
rogue-net       93/100  BLOCK    Linux gadget with storage + ethernet
```

### It can actually block and release devices

In enforce mode, a clean device is authorized automatically and a dangerous one
stays frozen. You can also allow or block any device by hand.

---

## 5. What it catches, and what it does not

**It catches** a device that *declares* a dangerous combination of abilities:

- A flash drive that is also a keyboard (the classic BadUSB) — **blocked**
- Something branded as a flash drive that can only type — **blocked**
- A network adapter attached to something unrelated — **blocked**
- A device whose description contradicts itself — **flagged**

**It does not catch** a well-made Rubber Ducky.

This is important to understand and to say honestly: a Rubber Ducky *is* simply
a keyboard. Its description looks exactly like a real keyboard's, because a real
keyboard is what it is copying. Nothing in its description is wrong.

The only way to tell them apart is by **how they type**. A human types around
100–200 ms between keys, irregularly. An injector types in 1–3 ms with almost no
variation, and starts seconds after being plugged in.

That is why **Module 4 is the most important module left**.

---

## 6. Progress: 10 of 10 modules (100%)

| # | Module | What it does | Status |
|---|--------|--------------|--------|
| M0 | core | Shared foundation: data types, settings, logging, the message bus | ✅ done |
| M1 | interceptor | The gate: notice devices, freeze them, release them | ✅ done |
| M2 | profiler | Read what the device truly is, while it is still frozen | ✅ done |
| M3 | analyzer | Score the risk with 17 rules and propose a decision | ✅ done |
| M4 | sandbox (HID) | The keystroke cage — let it type into a trap, record everything | ✅ done |
| M5 | payload decoder | Turn recorded keystrokes back into readable commands | ✅ done |
| M6 | storage scan | Safely inspect the files on a pendrive | ✅ done |
| M7 | policy | Remember user decisions; allow-list trusted devices | ✅ done |
| M8 | UI (PyQt6) | The on-screen alert window, tray icon and payload replay | ✅ done |
| M9 | forensics | Save a timeline and export an incident report | ✅ done |

All ten modules are built. M9 reads the JSON audit log back into incidents
(one per plug-in), prints a plain-English timeline, and exports a Markdown or
JSON incident report with a verifiable SHA-256 evidence section:

```
$ python3 -m usbsanity incidents --sample
  #   first seen           device              score  verdict  outcome
  1   2026-11-20 05:33:41  USB SanDisk 3.2Gen1   0   ALLOW    authorized
  2   2026-11-20 05:52:05  Arduino Leonardo     100   BLOCK    blocked
  3   2026-11-20 06:06:25  USB SanDisk Ultra    100   BLOCK    blocked

$ python3 -m usbsanity report 2 -o ducky.md
$ python3 -m usbsanity report --verify ducky.md
```

Captured HID payloads are now annotated with what each chord *does*: a
universal built-in table (the Run dialog, VT switches, close-window) that works
on any device, enriched with the host's own keybindings where they can be read
(Hyprland, GNOME, KDE, sway, i3) — so a payload that drives *your* terminal
shortcut is shown as such. This is annotation only; it never changes a score.

Current size: about **13,500 lines** of code and **345 tests**, all passing.

---

## 7. What still needs to be built

### M4 — The keystroke cage ← the heart of the project

Right now, a suspicious keyboard is simply held and never tested. M4 makes the
real check possible.

The idea: **let the device type, but into a trap.** Linux has a feature called
`EVIOCGRAB` that gives one program exclusive control of an input device.
USBSanity takes that control, so the keystrokes reach **USBSanity and nothing
else** — not the terminal, not the desktop, not any application.

The device fires its whole payload, every keystroke is recorded, and **nothing
is executed**. Then the timing is measured: impossibly fast and regular typing
means an injection tool, not a person.

*This is what finally catches the Rubber Ducky that M3 cannot.*

### M5 — Payload decoder

Keystrokes are recorded as raw key codes. M5 turns them back into readable text
and works out what the payload was trying to do — open a terminal, download a
file, start a reverse shell, steal data — and labels it with the standard MITRE
ATT&CK technique names.

**This is the feature you described at the start:** showing the user exactly
what the device tried to do, without it ever happening.

### M6 — Storage scanner

For pendrives: mount the drive read-only in an isolated area, look for
suspicious files (autorun files, hidden executables, fake file extensions), then
report before the user ever opens it.


**Added: USB shortcut-virus detection.** Built from a real infected stick (a
`sysvolume/` stash of `u######.vbs/.bat/.dat`: the VBS relaunched itself as
admin, the batch file added Defender exclusions and installed a DLL disguised
as `.dat` into System32). The scanner now parses `.lnk` shortcuts, spots
folder look-alike launchers, generated-name stashes, PE files posing as data,
payload installers and decoy scripts. It gives one headline saying where
the user's files went and how to clean the drive. Try it with
`usbsanity scanfs --sample-worm`.

**Added: "Clean virus" button.** Infected drives get a Clean button on the
alert window (and `usbsanity clean <mountpoint>` / `ui --clean` in the
terminal). It quarantines only the worm's files, with a SHA-256 manifest and
nothing deleted before it has been copied and verified, leaves the user's
files alone, mounts read-write only inside a private namespace, then rescans
and lets the policy engine release the drive if it comes back clean.
### M7 — Policy

Remember decisions. "This is my keyboard, always allow it." This is also what
fixes the false positive on your Realtek adapter — you confirm it once and it is
never questioned again.

### M8 — On-screen window (PyQt6)

A full-screen alert on your desktop the moment a dangerous device is plugged in,
showing the risk score, the reasons, and a replay of what the device typed.
Plus allow/block buttons.


**Moved to PyQt6.** The Quickshell panel only ran where Quickshell is
packaged. `usbsanity ui` is now a PyQt6 window with a tray icon, which runs on
any distro (X11 or Wayland). It has the same cards, Allow / Block, and the Clean
virus button, reconnects to the daemon on its own, and has `--demo` to try it
without root.

**Then made a full dashboard.** The window is now a standard desktop app
that follows the system theme. It has a **Dashboard** (live tiles, needs
attention, activity feed), **Devices** (the whole bus in a table, and per device:
Overview, Interfaces, Security findings, Sandbox results, History) and
**Activity** (filterable log). The daemon now keeps a live inventory, including
devices plugged in before it started, and sends it to the UI, and every event
carries a timestamp.

**Then restyled with Catppuccin.** The window now uses a modern design: rounded
cards, pill-shaped tabs, drawn icons and coloured action buttons. It has a live
theme picker for all four Catppuccin flavours (Mocha by default, plus Macchiato,
Frappé and Latte) and an **OLED black** switch, remembered between launches
(`--theme` / `--oled` on the command line).
### M9 — Forensics ✅

An event timeline saved to disk and an exportable incident report — useful
evidence, and good material for the project report. Built: `usbsanity
incidents`, `timeline`, and `report` (Markdown/JSON, with `--verify`).
`--sample` runs all three on a generated log, no hardware needed.

---

## 8. Known problems — all six now fixed

These were real bugs found by reviewing the code. All six are now resolved.

| # | Problem | How it was fixed |
|---|---------|------------------|
| 1 | Trust stored **by port, not device**; device written two ways in two places | `forget()` drops a port's startup trust the moment that device is unplugged (daemon `_on_removed`), and `trust_preexisting` / `scan_existing` / `is_trusted` all resolve `os.path.realpath`, so the two representations now agree |
| 2 | The audit log file was **never actually written** | `audit()` writes to the JSON sink that `setup()` installs; `build_daemon` now passes it `events.jsonl` |
| 3 | Listing one bus in `buses` only gated half a controller | `companion_hubs()` finds the other root hub on the same controller (they share a PCI parent); `engage()` warns loudly when a guarded bus has an unguarded companion. The gate is not widened on its own — that is how you lock a user out of their own keyboard — but the gap can no longer pass unnoticed |
| 4 | The monitor thread could die silently if a handler crashed | `_on_uevent`, the top frame of pyudev's observer thread, now swallows and logs any exception so detection never stops while the daemon looks alive |
| 5 | Closing the terminal window (SIGHUP) left the gate closed | SIGHUP joins SIGINT/SIGTERM in the handler, so closing the terminal releases the gate like Ctrl+C does |
| 6 | Fix #2 only covered `build_daemon`, which nothing calls: `watch` -- what the systemd unit runs -- never opened the audit log, so the service wrote **no evidence at all** | `core.log.setup_audited()` is now used by `watch`, `cage`, `inspect`, `allow`/`block` and `unlock`; it checks the log is actually writable and `watch` says so when it is not. Findings are logged with titles and ATT&CK ids, capture files are linked, and manual decisions are recorded with the sudo user |

Earlier fix: the `usbsanity allow` command now exists.

---

## 9. Quick reference

```sh
python3 -m usbsanity scan              # score everything plugged in (no root)
python3 -m usbsanity simulate          # demo detection, no attack hardware needed
python3 -m usbsanity devices           # full detail of every device
python3 -m usbsanity watch             # live: plug something in and watch

sudo python3 -m usbsanity allow 7-1    # release a held device
sudo python3 -m usbsanity block 7-1    # cut a device off
sudo python3 -m usbsanity unlock       # emergency: reopen every USB port

python3 -m usbsanity incidents          # what happened, one line per plug-in
python3 -m usbsanity timeline --since 2h
python3 -m usbsanity report 3 -o incident.md
```

**Safety note:** the laptop's built-in keyboard is a USB device on controller
`usb3`. Never gate that controller. Use `usb7` + `usb8`, which are empty.

---

## 10. Suggested order of work

1. ~~**Fix the 5 bugs**~~ — done (see §8)
2. ~~**M4, the keystroke cage**~~ — done
3. ~~**M5, the payload decoder**~~ — done
4. ~~**M7, policy**~~ — done
5. ~~**M8, the on-screen interface**~~ — done (M6 was already built too); later moved from Quickshell to PyQt6 so it runs on every distro
6. ~~**M9, forensics**~~ — done. All modules complete.

M4 and M5 together are what turn this from "a tool that blocks suspicious USB
devices" into "a tool that shows you exactly what the attack would have done".
