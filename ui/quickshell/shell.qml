// USBSanity on-screen UI (M8).
//
// Run by `usbsanity ui`, which sets USBSANITY_SOCK and launches:
//     qs -p ui/quickshell/shell.qml
//
// It connects to the daemon's Unix socket, reads the newline-JSON event
// stream (the same one `usbsanity ui --follow` prints), and shows a card in
// the top-right corner for every device that needs a decision -- its risk
// score, why, and what it typed if the cage caught a payload. Allow / Block
// write one command line back; the daemon's policy engine does the rest.
//
// The shell owns all the state and the socket; AlertCard just renders.
import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io

ShellRoot {
    id: root

    readonly property string socketPath:
        Quickshell.env("USBSANITY_SOCK") || "/run/usbsanity/usbsanity.sock"

    // One row per device currently worth showing. Roles are plain strings and
    // numbers -- ListModel is happiest that way -- so findings arrive
    // pre-joined and the transcript is already a string.
    ListModel { id: alerts }

    function indexOf(devpath) {
        for (let i = 0; i < alerts.count; i++)
            if (alerts.get(i).devpath === devpath) return i;
        return -1;
    }

    // Verdicts a person should see a card for. ALLOW is not here: a device
    // cleared and let through is not something to interrupt anyone with, and
    // an ALLOW decision actively removes the card (the device is resolved).
    function shows(verdict) {
        return verdict === "block" || verdict === "prompt" || verdict === "inspect";
    }

    function upsert(devpath, fields) {
        const i = indexOf(devpath);
        if (i < 0) {
            fields.devpath = devpath;
            alerts.append(fields);
        } else {
            for (const k in fields) alerts.setProperty(i, k, fields[k]);
        }
    }

    function drop(devpath) {
        const i = indexOf(devpath);
        if (i >= 0) alerts.remove(i);
    }

    function joinFindings(list) {
        if (!list || !list.length) return "";
        const out = [];
        for (let i = 0; i < list.length && i < 4; i++)
            out.push("• " + list[i].title);
        if (list.length > 4) out.push("• +" + (list.length - 4) + " more");
        return out.join("\n");
    }

    // The shortcuts a payload triggered, each with what it does on this host.
    function joinShortcuts(list) {
        if (!list || !list.length) return "";
        const out = [];
        for (let i = 0; i < list.length && i < 5; i++)
            out.push(list[i].chord + " → " + list[i].action);
        return out.join("\n");
    }

    function fromDevice(p) {
        const d = p.device || {};
        return {
            label: d.label || "USB device",
            vidpid: d.vid_pid || "",
            score: p.score || 0,
            verdict: p.verdict || "prompt",
            reason: p.reason || "",
            findings: joinFindings(p.findings),
        };
    }

    function handle(msg) {
        if (msg.type === "snapshot") {
            const held = msg.held || [];
            for (let i = 0; i < held.length; i++) {
                const h = held[i];
                upsert(h.devpath, {
                    label: h.label || "USB device", vidpid: h.vid_pid || "",
                    verdict: "prompt", score: 0, reason: h.reason || "",
                    findings: "", transcript: "", actionable: true,
                });
            }
            // Replay the recent event backlog so a UI that connected late still
            // reconstructs full cards -- payloads included -- and honours any
            // decision that has already resolved a device.
            const recent = msg.recent || [];
            for (let j = 0; j < recent.length; j++) handle(recent[j]);
            return;
        }
        if (msg.type !== "event") return;

        const p = msg.payload || {};
        const d = p.device || {};
        const devpath = d.devpath || "";
        if (!devpath) return;

        if (msg.topic === "device.removed") { drop(devpath); return; }

        if (msg.topic === "policy.decision") {
            if (p.verdict === "allow") { drop(devpath); return; }
            const f = fromDevice(p);
            f.actionable = (p.verdict === "prompt");
            upsert(devpath, f);
            return;
        }

        if (msg.topic === "sandbox.report" || msg.topic === "sandbox.storage") {
            const sf = fromDevice(p);
            sf.transcript = p.transcript || "";
            sf.shortcuts = joinShortcuts(p.shortcuts);
            sf.actionable = (p.verdict === "prompt");
            upsert(devpath, sf);
            return;
        }

        if (msg.topic === "device.analyzed" && shows(p.verdict)) {
            const af = fromDevice(p);
            af.actionable = (p.verdict === "prompt");
            upsert(devpath, af);
        }
    }

    function decide(cmd, devpath) {
        sock.write(JSON.stringify({ cmd: cmd, devpath: devpath }) + "\n");
        drop(devpath);   // optimistic: the daemon confirms by what it streams next
    }

    Socket {
        id: sock
        path: root.socketPath
        connected: true
        parser: SplitParser {
            splitMarker: "\n"
            onRead: (line) => {
                try { root.handle(JSON.parse(line)); }
                catch (e) { /* one bad frame is not worth tearing the UI down */ }
            }
        }
    }

    PanelWindow {
        id: panel
        visible: alerts.count > 0
        color: "transparent"

        anchors { top: true; right: true }
        margins { top: 14; right: 14 }
        implicitWidth: 440
        implicitHeight: Math.min(stack.implicitHeight + 24, 900)

        ColumnLayout {
            id: stack
            anchors { top: parent.top; left: parent.left; right: parent.right
                      margins: 12 }
            spacing: 10

            Text {
                text: "USBSanity · " + alerts.count
                      + (alerts.count === 1 ? " device" : " devices")
                color: "#f0f1f4"
                font { pixelSize: 13; bold: true }
            }

            Repeater {
                model: alerts
                delegate: AlertCard {
                    required property var model
                    devpath: model.devpath
                    label: model.label
                    vidpid: model.vidpid
                    verdict: model.verdict
                    score: model.score
                    reason: model.reason
                    findings: model.findings
                    transcript: model.transcript || ""
                    shortcuts: model.shortcuts || ""
                    actionable: model.actionable === undefined ? true : model.actionable
                    onAllow: root.decide("allow", model.devpath)
                    onBlock: root.decide("block", model.devpath)
                }
            }
        }
    }
}
