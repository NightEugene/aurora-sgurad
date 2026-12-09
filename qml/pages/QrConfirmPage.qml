import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    property string challengeUrl: ""
    property bool done: false
    property bool confirmed: false
    property bool pendingConfirm: false
    property bool loginPushed: false

    property bool infoLoaded: false
    property bool loadOnActivation: true

    onStatusChanged: {
        if (status === PageStatus.Active && loadOnActivation) {
            loadOnActivation = false
            steamAuth.fetchQrSessionInfo(challengeUrl)
        }
    }

    Connections {
        target: steamAuth
        onNeedLogin: {
            if (page.loginPushed || pageStack.busy)
                return
            page.infoLoaded = false
            page.loginPushed = true
            var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
            login.loggedIn.connect(function() {
                page.loginPushed = false
                page.loadOnActivation = true
                pageStack.pop(page)
            })
            login.Component.onDestruction.connect(function() {
                page.loginPushed = false
            })
        }
        onQrSessionInfoReady: {
            errorLabel.text = ""
            page.infoLoaded = true
            detailsLabel.text = details
        }
        onQrSessionInfoFailed: {
            page.infoLoaded = false
            errorLabel.text = error
        }
        onQrLoginResponded: {
            if (ok) {
                page.confirmed = page.pendingConfirm
                page.done = true
            } else {
                errorLabel.text = error
            }
        }
    }


    AppBar {
        id: appBar
        headerText: qsTr("Подтверждение входа")

        AppBarSpacer {}
    }

    SilicaFlickable {
        anchors { top: appBar.bottom; bottom: parent.bottom; left: parent.left; right: parent.right }
        contentHeight: column.height

        Column {
            id: column
            width: parent.width
            spacing: Theme.paddingMedium


            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                wrapMode: Text.Wrap
                text: qsTr("Запрошен вход в аккаунт %1. Подтвердить?")
                      .arg(steamAuth.accountName)
            }

            BusyIndicator {
                anchors.horizontalCenter: parent.horizontalCenter
                running: steamAuth.busy
                size: BusyIndicatorSize.Medium
            }

            Label {
                id: detailsLabel
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: text.length > 0
                wrapMode: Text.Wrap
                color: Theme.secondaryColor
                font.pixelSize: Theme.fontSizeSmall
            }

            Label {
                id: errorLabel
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: text.length > 0
                wrapMode: Text.Wrap
                color: Theme.errorColor
                font.pixelSize: Theme.fontSizeSmall
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: !page.infoLoaded && !steamAuth.busy && errorLabel.text.length > 0
                text: qsTr("Повторить запрос")
                onClicked: steamAuth.fetchQrSessionInfo(page.challengeUrl)
            }

            Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Theme.paddingLarge
                visible: !page.done

                Button {
                    text: qsTr("Подтвердить")
                    enabled: page.infoLoaded && !steamAuth.busy
                    onClicked: {
                        page.pendingConfirm = true
                        steamAuth.respondQrLogin(page.challengeUrl, true)
                    }
                }

                Button {
                    text: qsTr("Отклонить")
                    enabled: page.infoLoaded && !steamAuth.busy
                    onClicked: {
                        page.pendingConfirm = false
                        steamAuth.respondQrLogin(page.challengeUrl, false)
                    }
                }
            }

            Timer {
                id: closeTimer
                interval: 1500
                running: page.done
                onTriggered: pageStack.pop()
            }

            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: page.done

                Label {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: page.confirmed ? qsTr("Вход подтверждён") : qsTr("Вход отклонён")
                    color: page.confirmed ? "#66c0f4" : Theme.errorColor
                    font.pixelSize: Theme.fontSizeLarge
                }
            }
        }
    }
}
