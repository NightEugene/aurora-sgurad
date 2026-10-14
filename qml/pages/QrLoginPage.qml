import QtQuick 2.6
import Sailfish.Silica 1.0
import QtMultimedia 5.6
import Aurora.Controls 1.0
import ru.nighteugene.sguard 1.0

Page {
    id: page

    property bool loginPushed: false

    Connections {
        target: steamAuth
        onNeedLogin: {
            if (page.loginPushed || pageStack.busy)
                return
            page.loginPushed = true
            var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
            login.loggedIn.connect(function() {
                page.loginPushed = false
                pageStack.pop(page)
            })
            login.Component.onDestruction.connect(function() {
                page.loginPushed = false
            })
        }
    }

    Camera {
        id: camera
        captureMode: Camera.CaptureViewfinder
        position: Camera.BackFace
        focus {
            focusMode: Camera.FocusContinuous
            focusPointMode: Camera.FocusPointAuto
        }

        function pickViewfinderResolution() {
            var supported = supportedViewfinderResolutions()
            if (supported.length === 0)
                return Qt.size(1920, 1080)
            var best = supported[0]
            for (var i = 1; i < supported.length; ++i) {
                if (supported[i].width * supported[i].height > best.width * best.height)
                    best = supported[i]
            }
            return best
        }

        onCameraStatusChanged: {
            if (cameraStatus === Camera.LoadedStatus)
                viewfinder.resolution = pickViewfinderResolution()
        }

        onError: {
            errorLabel.text = camera.errorString.length > 0
                    ? camera.errorString
                    : qsTr("Камера недоступна")
        }
    }

    VideoOutput {
        anchors.fill: parent
        source: camera
        filters: [qrScanner]
        autoOrientation: false
        orientation: 0
        fillMode: VideoOutput.PreserveAspectCrop
    }

    AppBar {
        id: appBar
        z: 1
        headerText: qsTr("Вход по QR")

        AppBarSpacer {}
    }

    Rectangle {
        anchors.centerIn: parent
        width: Math.min(parent.width, parent.height) * 0.6
        height: width
        color: "transparent"
        border.color: Theme.highlightColor
        border.width: 2
        radius: Theme.paddingSmall
        opacity: 0.7
    }

    Label {
        anchors {
            bottom: parent.bottom
            horizontalCenter: parent.horizontalCenter
            bottomMargin: Theme.paddingLarge
        }
        visible: qrScanner.active
        text: qsTr("Наведите на QR-код входа Steam")
        color: Theme.highlightColor
        font.pixelSize: Theme.fontSizeSmall
    }

    Label {
        id: errorLabel
        anchors {
            top: appBar.bottom
            topMargin: Theme.paddingMedium
            horizontalCenter: parent.horizontalCenter
        }
        width: parent.width - 2 * Theme.horizontalPageMargin
        horizontalAlignment: Text.AlignHCenter
        visible: text.length > 0
        wrapMode: Text.Wrap
        color: Theme.errorColor
        font.pixelSize: Theme.fontSizeSmall
    }

    QrScanner {
        id: qrScanner
        onDecoded: {
            if (!steamAuth.isQrChallenge(text)) {
                errorLabel.text = qsTr("Это не QR-код входа Steam (ожидается ссылка s.team)")
                resumeTimer.restart()
                return
            }
            active = false
            pageStack.replace(Qt.resolvedUrl("QrConfirmPage.qml"),
                              { challengeUrl: text })
        }
    }

    Timer {
        id: resumeTimer
        interval: 1500
        onTriggered: qrScanner.active = true
    }
}
