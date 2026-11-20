// A small pill button used on the alert cards. Kept separate so Allow and
// Block look identical apart from their accent colour.
import QtQuick

Rectangle {
    id: btn
    property string text: ""
    property color accent: "#53c08a"
    signal clicked()

    implicitWidth: lbl.implicitWidth + 28
    implicitHeight: lbl.implicitHeight + 14
    radius: height / 2
    color: mouse.containsMouse ? accent : "transparent"
    border.color: accent
    border.width: 1

    Text {
        id: lbl
        anchors.centerIn: parent
        text: btn.text
        color: mouse.containsMouse ? "#14151a" : btn.accent
        font { pixelSize: 12; bold: true }
    }

    MouseArea {
        id: mouse
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: btn.clicked()
    }
}
