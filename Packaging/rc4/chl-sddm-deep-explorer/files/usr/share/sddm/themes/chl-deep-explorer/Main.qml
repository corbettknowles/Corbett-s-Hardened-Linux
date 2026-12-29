// CHL Deep Explorer — Qt 6 / SDDM
// Appearance only: authentication stays with the SDDM daemon and PAM.
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Rectangle {
    id: root
    width: 1920
    height: 1080
    color: "#10141d"

    readonly property color graphite: config.BackgroundColor || "#252A30"
    readonly property color foreground: config.ForegroundColor || "#E1E6EB"
    readonly property color borderColor: config.BorderColor || "#454D56"
    readonly property color hoverColor: config.HoverColor || "#343B43"
    readonly property color activeColor: config.ActiveColor || "#303840"
    readonly property color accent: config.AccentColor || "#78AFD4"
    readonly property real cardOpacity: Math.max(0, Math.min(1, Number(config.PanelOpacity || "0.75")))
    readonly property int cornerRadius: Number(config.PanelRadius || "3")
    readonly property string family: config.FontFamily || "Noto Sans"
    readonly property int baseSize: Number(config.FontSize || "14")
    property bool largeText: false
    readonly property int textSize: largeText ? Math.round(baseSize * 1.5) : baseSize
    property bool busy: false
    property string statusMessage: ""
    property bool failed: false
    readonly property int edge: Math.max(16, Math.min(64, Math.round(width * 0.045)))

    function submitLogin() {
        if (busy || username.text.trim().length === 0 || sessions.currentIndex < 0)
            return
        failed = false
        statusMessage = qsTr("Signing in…")
        busy = true
        // Never log, store, or validate credentials locally.
        sddm.login(username.text, password.text, sessions.currentIndex)
        password.clear()
    }

    Connections {
        target: sddm
        function onLoginFailed() {
            root.busy = false
            root.failed = true
            root.statusMessage = qsTr("Sign-in failed. Check your credentials and try again.")
            password.clear()
            password.forceActiveFocus()
        }
        function onLoginSucceeded() {
            root.busy = true
            root.failed = false
            root.statusMessage = qsTr("Starting your session…")
            password.clear()
        }
        function onInformationMessage(message) {
            root.statusMessage = message
        }
    }

    Image {
        anchors.fill: parent
        source: Qt.resolvedUrl(config.Background || "assets/CHL-Deep-Space-Explorer.webp")
        fillMode: Image.PreserveAspectCrop
        asynchronous: true
        smooth: true
    }

    // The card's background is translucent, not its text or controls.
    component ChlLabel: Label {
        color: root.foreground
        font.family: root.family
        font.pixelSize: root.textSize
        textFormat: Text.PlainText
    }

    component ChlField: TextField {
        font.family: root.family
        font.pixelSize: root.textSize
        color: root.foreground
        placeholderTextColor: "#B8C1CB"
        selectionColor: root.accent
        selectedTextColor: root.graphite
        leftPadding: 12
        rightPadding: 12
        implicitHeight: Math.max(42, root.textSize + 22)
        selectByMouse: true
        background: Rectangle {
            color: root.activeColor
            radius: root.cornerRadius
            border.color: parent.activeFocus ? root.accent : root.borderColor
            border.width: parent.activeFocus ? 2 : 1
        }
    }

    component ChlButton: Button {
        id: control
        property bool primary: false
        font.family: root.family
        font.pixelSize: root.textSize
        font.weight: Font.Medium
        implicitHeight: Math.max(42, root.textSize + 22)
        leftPadding: 14
        rightPadding: 14
        hoverEnabled: true
        opacity: enabled ? 1 : 0.55
        contentItem: Text {
            text: control.text
            font: control.font
            color: control.primary ? "#121820" : root.foreground
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }
        background: Rectangle {
            radius: root.cornerRadius
            color: control.primary
                   ? (control.down ? "#6099BE" : control.hovered ? "#94C2DF" : root.accent)
                   : (control.down ? root.activeColor : control.hovered ? root.hoverColor : root.graphite)
            border.color: control.activeFocus ? root.foreground : root.borderColor
            border.width: control.activeFocus ? 2 : 1
        }
    }

    component ChlCombo: ComboBox {
        id: combo
        font.family: root.family
        font.pixelSize: root.textSize
        implicitHeight: Math.max(42, root.textSize + 22)
        palette.text: root.foreground
        palette.buttonText: root.foreground
        palette.windowText: root.foreground
        palette.base: root.graphite
        palette.window: root.graphite
        palette.button: root.activeColor
        palette.highlight: root.accent
        palette.highlightedText: root.graphite
        background: Rectangle {
            color: root.activeColor
            border.color: combo.activeFocus ? root.accent : root.borderColor
            border.width: combo.activeFocus ? 2 : 1
            radius: root.cornerRadius
        }
        indicator: Text {
            x: combo.width - width - 12
            y: (combo.height - height) / 2
            text: "▾"
            color: root.foreground
            font.pixelSize: root.textSize
        }
        contentItem: Text {
            leftPadding: 12
            rightPadding: 32
            text: combo.displayText
            font: combo.font
            color: root.foreground
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }
        delegate: ItemDelegate {
            width: combo.width
            text: combo.textAt(index)
            font: combo.font
            highlighted: combo.highlightedIndex === index
            contentItem: Text {
                text: parent.text
                font: combo.font
                color: parent.highlighted ? root.graphite : root.foreground
                elide: Text.ElideRight
                verticalAlignment: Text.AlignVCenter
            }
            background: Rectangle {
                color: parent.highlighted ? root.accent : root.graphite
            }
        }
    }

    // Scrollable at small resolutions and when large text is enabled.
    ScrollView {
        id: cardScroll
        x: root.edge
        y: root.edge
        width: Math.min(root.width - 2 * root.edge, root.largeText ? 440 : 360)
        height: Math.min(card.implicitHeight, Math.max(1, footer.y - y - 16))
        contentWidth: availableWidth
        contentHeight: card.implicitHeight
        clip: true
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ScrollBar.vertical.policy: ScrollBar.AsNeeded

        Item {
            id: card
            width: cardScroll.availableWidth
            height: implicitHeight
            implicitHeight: form.implicitHeight + 40

            Rectangle {
                anchors.fill: parent
                color: Qt.rgba(root.graphite.r, root.graphite.g, root.graphite.b, root.cardOpacity)
                border.color: root.borderColor
                radius: root.cornerRadius
            }

            ColumnLayout {
                id: form
                x: 20
                y: 20
                width: parent.width - 40
                spacing: 10

                ChlLabel {
                    Layout.fillWidth: true
                    text: config.Title || "CHL DEEP EXPLORER"
                    font.pixelSize: root.largeText ? 26 : 22
                    font.weight: Font.DemiBold
                    wrapMode: Text.WordWrap
                }
                ChlLabel {
                    Layout.fillWidth: true
                    text: config.Subtitle || "Corbett's Hardened Linux"
                    wrapMode: Text.WordWrap
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 2
                    Layout.topMargin: 4
                    Layout.bottomMargin: 4
                    color: root.accent
                }

                ChlLabel { text: qsTr("Username") }
                ChlField {
                    id: username
                    Layout.fillWidth: true
                    Accessible.name: qsTr("Username")
                    enabled: !root.busy
                    inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    onAccepted: password.forceActiveFocus()
                }

                ChlLabel { text: qsTr("Password") }
                ChlField {
                    id: password
                    Layout.fillWidth: true
                    Accessible.name: qsTr("Password")
                    enabled: !root.busy
                    echoMode: TextInput.Password
                    inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    onAccepted: root.submitLogin()
                }

                ChlLabel { text: qsTr("Desktop session") }
                ChlCombo {
                    id: sessions
                    Layout.fillWidth: true
                    Accessible.name: qsTr("Desktop session")
                    model: sessionModel
                    textRole: "name"
                    currentIndex: count > 0 ? Math.max(0, Math.min(sessionModel.lastIndex, count - 1)) : -1
                    enabled: !root.busy && count > 0
                }

                ChlLabel {
                    visible: layouts.visible
                    text: qsTr("Keyboard layout")
                }
                ChlCombo {
                    id: layouts
                    Layout.fillWidth: true
                    Accessible.name: qsTr("Keyboard layout")
                    visible: keyboard.enabled && keyboard.layouts.length > 1
                    enabled: !root.busy
                    model: keyboard.layouts
                    textRole: "longName"
                    currentIndex: keyboard.currentLayout
                    onActivated: function(index) { keyboard.currentLayout = index }
                }

                ChlLabel {
                    Layout.fillWidth: true
                    visible: root.statusMessage.length > 0 || sessions.count === 0
                    text: sessions.count === 0 ? qsTr("No desktop session is available.") : root.statusMessage
                    color: root.failed || sessions.count === 0 ? "#FFB4B4" : root.foreground
                    wrapMode: Text.WordWrap
                    Accessible.name: text
                }

                ChlButton {
                    Layout.fillWidth: true
                    Layout.topMargin: 2
                    text: qsTr("Sign in")
                    primary: true
                    enabled: !root.busy && username.text.trim().length > 0 && sessions.currentIndex >= 0
                    onClicked: root.submitLogin()
                }
            }
        }
    }

    // Explicit labels retain meaning even if the greeter lacks an icon theme.
    Rectangle {
        id: footer
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: Math.min(root.edge, 24)
        width: Math.min(parent.width - 2 * anchors.margins, actions.preferredWidth + 16)
        height: actions.childrenRect.height + 16
        radius: root.cornerRadius
        color: Qt.rgba(root.graphite.r, root.graphite.g, root.graphite.b, root.cardOpacity)
        border.color: root.borderColor

        Flow {
            id: actions
            anchors.centerIn: parent
            width: footer.width - 16
            spacing: 6
            readonly property real preferredWidth: zoomButton.implicitWidth +
                (sleepButton.visible ? sleepButton.implicitWidth + spacing : 0) +
                (restartButton.visible ? restartButton.implicitWidth + spacing : 0) +
                (offButton.visible ? offButton.implicitWidth + spacing : 0)
            ChlButton {
                id: zoomButton
                text: root.largeText ? qsTr("Normal text") : qsTr("Large text")
                onClicked: root.largeText = !root.largeText
            }
            ChlButton {
                id: sleepButton
                text: qsTr("Suspend")
                visible: sddm.canSuspend
                enabled: !root.busy
                onClicked: sddm.suspend()
            }
            ChlButton {
                id: restartButton
                text: qsTr("Restart")
                visible: sddm.canReboot
                enabled: !root.busy
                onClicked: sddm.reboot()
            }
            ChlButton {
                id: offButton
                text: qsTr("Power off")
                visible: sddm.canPowerOff
                enabled: !root.busy
                onClicked: sddm.powerOff()
            }
        }
    }

    Component.onCompleted: username.forceActiveFocus()
}
