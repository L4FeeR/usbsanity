# USBSanity

A Linux security tool that checks USB devices **before** the kernel is allowed to trust them.

When a device is plugged in, USBSanity holds it at the kernel's authorization gate, where it is enumerated but gets no driver: it cannot type, mount or route traffic. USBSanity reads what the device claims to be, scores the risk and decides. A suspected keystroke injector is allowed to type into a cage where nothing reaches the system, and you see exactly what it tried to run.

It targets Rubber Ducky style HID injectors, BadUSB (a flash drive that is also a keyboard), malicious storage and rogue USB network adapters.

## Key Features

- **Kernel authorization gate:** new devices stay unauthorized until they have been inspected, so there is no race against the attacker.
- **Descriptor analysis:** parses the raw USB descriptors and scores the device from 0 to 100 with 17 rules.
- **Keystroke cage:** grabs the input device with `EVIOCGRAB`, records the payload and judges it by typing rhythm and content (mapped to MITRE ATT&CK).
- **Payload decoder:** unpacks encoded PowerShell, base64, hex and `chr()` tricks, extracts URLs and IPs, and infers the target OS.
- **Storage sandbox:** read-only, namespaced mount that flags disguised executables, autorun files and USB shortcut-virus infections, with a one-click quarantine clean.
- **Policy engine:** allow, block or prompt rules pinned by device fingerprint, never by port.
- **Desktop app:** PyQt6 dashboard with Catppuccin themes, a tray icon and desktop alerts.
- **Forensics:** JSON audit log, plain-English timeline and incident reports with SHA-256 evidence.

## Detection Results

Output of `usbsanity simulate` against synthetic attack devices:

| Device | Score | Verdict |
|---|---|---|
| Genuine flash drive | 0 | ALLOW |
| Ordinary keyboard | 0 | INSPECT (sent to the cage) |
| Rubber Ducky style injector | 43 | INSPECT (sent to the cage) |
| Keyboard branded as a flash drive | 73 | BLOCK |
| Linux gadget with storage + ethernet | 93 | BLOCK |
| BadUSB (flash drive that can type) | 100 | BLOCK |

Tested live with an Android phone running a NetHunter HID attack: scored 95, blocked, and all 136 keystrokes were captured without reaching the desktop.

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.11+ |
| Device events | pyudev (udev) |
| Device gating | Linux sysfs `authorized` / `authorized_default` |
| Keystroke capture | python-evdev (`EVIOCGRAB`) |
| Storage isolation | Linux mount namespaces |
| Desktop app | PyQt6 |
| Daemon / UI link | Unix socket, newline-delimited JSON |
| Service | systemd |

## Project Structure

```
usbsanity/
├── usbsanity/
│   ├── core/          # data model, config, logging, event bus
│   ├── interceptor/   # udev monitor + kernel authorization gate
│   ├── profiler/      # raw USB descriptor parser
│   ├── analyzer/      # risk scoring rules
│   ├── sandbox/       # keystroke cage, payload decoder, storage scan
│   ├── policy/        # allow / block / prompt rules
│   ├── ui/            # PyQt6 desktop app
│   ├── notify/        # desktop notifications
│   ├── forensics/     # timeline and incident reports
│   ├── ipc/           # daemon <-> UI socket
│   ├── daemon.py
│   └── cli.py
├── tests/             # unit tests, no USB hardware needed
├── packaging/         # systemd service, config, desktop entry
├── demo/              # live-demo config and recorded run
└── docs/              # technical reference
```

## Prerequisites

1. Linux with udev and systemd
2. Python 3.11 or newer
3. Root access, to gate the bus (analysis and demos work without it)

## Setup & Run

1. Clone the repository:
   ```sh
   git clone https://github.com/L4FeeR/usbsanity.git
   cd usbsanity
   ```
2. Install the dependencies:
   ```sh
   pip install '.[ui]'
   ```
   Or use your distro's packages: `python-pyudev`, `python-evdev`, `python-pyqt6`.
3. Try it without any attack hardware:
   ```sh
   python3 -m usbsanity simulate badusb                 # descriptor detection
   python3 -m usbsanity replay windows-ducky --timeline # keystroke cage
   python3 -m usbsanity scanfs --sample-worm            # shortcut-virus scan
   python3 -m usbsanity ui --demo                       # desktop app
   ```
4. Protect the machine for real:
   ```sh
   sudo python3 -m usbsanity watch --enforce
   python3 -m usbsanity ui
   ```
   If a crash ever leaves USB devices unusable, `sudo python3 -m usbsanity unlock` reopens the gate.

See [docs/TECHNICAL.md](docs/TECHNICAL.md) for how each module works and its known limits.

## Author

Mohamed Labir O A
