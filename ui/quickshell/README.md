# USBSanity UI (M8)

The on-screen half of USBSanity: a [Quickshell](https://quickshell.outfoxxed.me/)
panel that shows every USB device the daemon is holding or has blocked — its
risk score, why, and what it typed if the keystroke cage caught a payload — with
**Allow** and **Block** buttons.

The daemon (root) and this UI (your session) never share memory. They talk over
a Unix-domain socket, `socket_path` in the config (default
`/run/usbsanity/usbsanity.sock`), speaking newline-delimited JSON:

- **daemon → UI**: a snapshot on connect, then every assessment, cage report,
  storage report and decision as it happens;
- **UI → daemon**: `{"cmd":"allow"|"block","devpath":"4-2"}`, which the policy
  engine turns into the same action as `usbsanity allow/block`.

The socket is owned by the one human the alerts are for and created mode `0660`,
and every command is checked against the peer's real uid (`SO_PEERCRED`) before
it is acted on — the socket can authorize hardware, so only root and that owner
may command it. Everyone else can watch but not touch.

## Running it

```sh
usbsanity ui                 # launch this Quickshell panel
usbsanity ui --follow        # or stream the same events to the terminal
usbsanity ui --allow 4-2     # one-shot: decide a held device from a keybinding
usbsanity ui --block 4-2
```

`usbsanity ui` sets `USBSANITY_SOCK` and runs `qs -p ui/quickshell/shell.qml`.
If Quickshell is not installed it falls back to `--follow`. Point it elsewhere
with `--socket`, or override the QML with `USBSANITY_QML`.

## Files

| File | What it is |
|------|------------|
| `shell.qml` | the root: owns the socket, the alert model, and the panel |
| `AlertCard.qml` | one device's card — verdict, score, reasons, payload, buttons |
| `CardButton.qml` | the Allow/Block pill |

The bridge itself (socket server, client, wire protocol) lives in
`usbsanity/ipc/` and is covered by `tests/test_ipc.py`. QML is not unit-tested;
everything it depends on is.

## Notes

- `PanelWindow` is a Wayland layer-shell surface (Hyprland, etc.). `qmllint`
  may warn that `PanelWindow` is "not creatable" and cannot find `anchors.top` —
  those are limitations of its static analysis against Quickshell's C++ types,
  not errors; the panel runs correctly under `qs`.
