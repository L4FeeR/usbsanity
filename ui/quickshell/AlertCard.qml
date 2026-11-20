// One device that wants the user's attention: its risk, why, what it typed,
// and the two buttons that decide it. Dumb on purpose -- it renders the
// properties shell.qml sets and emits allow()/block() when clicked; the shell
// owns the socket and the state.
import QtQuick
import QtQuick.Layouts

Rectangle {
    id: card

    property string devpath: ""
    property string label: "USB device"
    property string vidpid: ""
    property string verdict: "prompt"
    property int score: 0
    property string reason: ""
    property string findings: ""     // newline-joined
    property string transcript: ""   // what a caged device typed, if anything
    property string shortcuts: ""    // chords it triggered → what they do here
    property bool actionable: true   // held, so allow/block mean something

    signal allow()
    signal block()

    // block = red, prompt = magenta, inspect = amber, anything else = grey.
    readonly property color accent: verdict === "block" ? "#ff5c6a"
        : verdict === "prompt" ? "#c9a0ff"
        : verdict === "inspect" ? "#ffb454"
        : "#7a7f8a"

    Layout.fillWidth: true
    implicitHeight: body.implicitHeight + 28
    radius: 12
    color: "#1b1d23"
    border.color: accent
    border.width: 1

    // A coloured spine down the left edge, keyed to the verdict.
    Rectangle {
        width: 4; radius: 2
        color: card.accent
        anchors { left: parent.left; top: parent.top; bottom: parent.bottom
                  margins: 6 }
    }

    ColumnLayout {
        id: body
        anchors { fill: parent; leftMargin: 20; rightMargin: 14
                  topMargin: 14; bottomMargin: 14 }
        spacing: 8

        // -- header: verdict badge, name, port --
        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Rectangle {
                radius: 4
                color: card.accent
                implicitWidth: badge.implicitWidth + 14
                implicitHeight: badge.implicitHeight + 6
                Text {
                    id: badge
                    anchors.centerIn: parent
                    text: card.verdict.toUpperCase()
                    color: "#14151a"
                    font { pixelSize: 11; bold: true; family: "monospace" }
                }
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                Text {
                    Layout.fillWidth: true
                    text: card.label
                    color: "#f0f1f4"
                    elide: Text.ElideRight
                    font { pixelSize: 14; bold: true }
                }
                Text {
                    text: card.vidpid + "  ·  " + card.devpath
                    color: "#8a8f9a"
                    font { pixelSize: 11; family: "monospace" }
                }
            }
            Text {
                text: card.score + "/100"
                color: card.accent
                font { pixelSize: 15; bold: true; family: "monospace" }
            }
        }

        // -- score bar --
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 4
            radius: 2
            color: "#2b2e36"
            Rectangle {
                height: parent.height; radius: 2
                width: parent.width * Math.min(1, card.score / 100)
                color: card.accent
            }
        }

        Text {
            Layout.fillWidth: true
            visible: card.reason !== ""
            text: card.reason
            color: "#c4c7cf"
            wrapMode: Text.WordWrap
            font.pixelSize: 12
        }

        Text {
            Layout.fillWidth: true
            visible: card.findings !== ""
            text: card.findings
            color: "#9aa0ab"
            wrapMode: Text.WordWrap
            font.pixelSize: 11
        }

        // -- what it typed, if the cage caught a payload --
        Rectangle {
            Layout.fillWidth: true
            visible: card.transcript !== ""
            radius: 6
            color: "#101117"
            implicitHeight: typed.implicitHeight + 16
            Text {
                id: typed
                anchors { fill: parent; margins: 8 }
                text: card.transcript
                color: "#ff9e9e"
                wrapMode: Text.WrapAnywhere
                font { pixelSize: 11; family: "monospace" }
            }
        }

        // -- shortcuts the payload triggered, and what they do on this host --
        Text {
            Layout.fillWidth: true
            visible: card.shortcuts !== ""
            text: card.shortcuts
            color: "#ffcf8a"
            wrapMode: Text.WordWrap
            font { pixelSize: 11; family: "monospace" }
        }

        // -- the decision --
        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 2
            visible: card.actionable
            spacing: 8
            Item { Layout.fillWidth: true }
            CardButton {
                text: "Block"
                accent: "#ff5c6a"
                onClicked: card.block()
            }
            CardButton {
                text: "Allow"
                accent: "#53c08a"
                onClicked: card.allow()
            }
        }
    }
}
