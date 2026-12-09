import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    AppBar {
        id: appBar

        headerText: qsTr("SGuard")

        AppBarSpacer {}

        AppBarButton {
            id: menuButton
            icon.source: "image://theme/icon-m-more"
            onClicked: headerMenu.open(menuButton)
        }
    }

    PopupMenu {
        id: headerMenu

        PopupMenuItem {
            visible: accountModel.count > 1
            text: qsTr("Выбрать аккаунт")
            hint: accountModel.activeName
            icon.source: "image://theme/icon-m-person"
            onClicked: pageStack.push(Qt.resolvedUrl("AccountsPage.qml"))
        }

        PopupMenuItem {
            enabled: steamAuth.hasAccount
            text: qsTr("Войти по QR")
            hint: qsTr("Подтвердить вход на другом устройстве")
            icon.source: "image://theme/icon-m-qr-small"
            onClicked: {
                if (steamAuth.loggedIn) {
                    pageStack.push(Qt.resolvedUrl("QrLoginPage.qml"))
                } else {
                    var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
                    login.loggedIn.connect(function() {
                        pageStack.replace(Qt.resolvedUrl("QrLoginPage.qml"))
                    })
                }
            }
        }

        PopupMenuItem {
            enabled: steamAuth.hasAccount
            text: qsTr("Экспорт в QR")
            hint: qsTr("Перенести секрет 2FA")
            icon.source: "image://theme/icon-m-share"
            onClicked: pageStack.push(Qt.resolvedUrl("ExportQrPage.qml"))
        }

        PopupMenuItem {
            text: qsTr("Экспорт резервной копии")
            hint: qsTr("Зашифрованный файл с паролем")
            icon.source: "image://theme/icon-m-backup"
            onClicked: pageStack.push(Qt.resolvedUrl("ExportBackupPage.qml"))
        }

        PopupMenuItem {
            text: qsTr("Импорт резервной копии")
            hint: qsTr("Восстановить из файла .sgb")
            icon.source: "image://theme/icon-m-data-download"
            onClicked: pageStack.push(Qt.resolvedUrl("ImportBackupPage.qml"))
        }

        PopupMenuItem {
            enabled: steamAuth.hasAccount
            text: qsTr("Подтверждения")
            hint: qsTr("Трейды, маркет, входы")
            icon.source: "image://theme/icon-m-note"
            onClicked: {
                if (steamAuth.loggedIn) {
                    pageStack.push(Qt.resolvedUrl("ConfirmationsPage.qml"))
                } else {
                    var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
                    login.loggedIn.connect(function() {
                        pageStack.replace(Qt.resolvedUrl("ConfirmationsPage.qml"))
                    })
                }
            }
        }

        PopupMenuItem {
            enabled: steamAuth.hasAccount
            text: qsTr("Привязать новый Guard")
            hint: qsTr("Setup по SMS, заменяет текущий")
            icon.source: "image://theme/icon-m-add"
            onClicked: {
                if (steamAuth.loggedIn) {
                    pageStack.push(Qt.resolvedUrl("SetupPage.qml"))
                } else {
                    var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
                    login.loggedIn.connect(function() {
                        pageStack.replace(Qt.resolvedUrl("SetupPage.qml"))
                    })
                }
            }
        }

        PopupMenuItem {
            text: qsTr("Импорт maFile")
            hint: qsTr("Из steamguard-cli")
            icon.source: "image://theme/icon-m-device-download"
            onClicked: pageStack.push(Qt.resolvedUrl("ImportMafilePage.qml"))
        }
    }

    Label {
        id: storageErrorLabel
        anchors {
            top: appBar.bottom
            left: parent.left
            right: parent.right
            leftMargin: Theme.horizontalPageMargin
            rightMargin: Theme.horizontalPageMargin
        }
        height: visible ? implicitHeight + Theme.paddingSmall : 0
        visible: accountModel.storageError.length > 0
        wrapMode: Text.Wrap
        text: qsTr("Ошибка хранилища: %1").arg(accountModel.storageError)
        color: Theme.errorColor
        font.pixelSize: Theme.fontSizeSmall
    }

    SilicaFlickable {
        id: cardArea
        contentHeight: height
        anchors {
            top: storageErrorLabel.bottom
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }

        ViewPlaceholder {
            enabled: accountModel.count === 0
            text: qsTr("Нет аккаунтов")
            hintText: qsTr("Импортируйте maFile через меню в шапке")
        }

        ListItem {
            id: delegate
            anchors.fill: parent
            visible: accountModel.count > 0
            contentHeight: cardArea.height

            readonly property color steamBg: "#1b2838"
            readonly property color steamRing: "#2a475e"
            readonly property color steamAccent: "#66c0f4"
            readonly property color steamText: "#c7d5e0"

            onClicked: {
                clipboard.copy(accountModel.activeCode)
                copyHint.text = qsTr("Код скопирован")
                copyHint.opacity = 1
                hintTimer.restart()
            }

            Rectangle {
                anchors.fill: parent
                color: delegate.steamBg
            }

            Label {
                id: titleLabel
                anchors {
                    horizontalCenter: parent.horizontalCenter
                    top: parent.top
                    topMargin: Theme.paddingLarge
                }
                width: Math.min(implicitWidth, parent.width - 2 * Theme.horizontalPageMargin)
                truncationMode: TruncationMode.Fade
                text: accountModel.activeName
                color: delegate.steamText
                font.pixelSize: Theme.fontSizeMedium
            }

            Item {
                id: circleItem
                anchors {
                    horizontalCenter: parent.horizontalCenter
                    verticalCenter: parent.verticalCenter
                }
                width: Math.min(cardArea.width, cardArea.height) * 0.75
                height: width

                property int timeLeft: accountModel.activeTimeLeft
                onTimeLeftChanged: ring.requestPaint()

                Canvas {
                    id: ring
                    anchors.fill: parent

                    onPaint: {
                        var ctx = getContext("2d")
                        ctx.reset()
                        var lineWidth = Theme.paddingMedium
                        var radius = Math.min(width, height) / 2 - lineWidth
                        var cx = width / 2
                        var cy = height / 2

                        ctx.lineWidth = lineWidth
                        ctx.lineCap = "round"

                        ctx.strokeStyle = delegate.steamRing
                        ctx.beginPath()
                        ctx.arc(cx, cy, radius, 0, 2 * Math.PI)
                        ctx.stroke()

                        var fraction = circleItem.timeLeft / 30.0
                        if (fraction > 0) {
                            ctx.strokeStyle = delegate.steamAccent
                            ctx.beginPath()
                            ctx.arc(cx, cy, radius, -Math.PI / 2,
                                    -Math.PI / 2 - 2 * Math.PI * fraction, true)
                            ctx.stroke()
                        }
                    }
                }

                Label {
                    anchors.centerIn: parent
                    text: accountModel.activeCode
                    color: "#ffffff"
                    font.pixelSize: Theme.fontSizeHuge * 1.4
                    font.bold: true
                    font.letterSpacing: 6
                }

                Label {
                    anchors {
                        horizontalCenter: parent.horizontalCenter
                        bottom: parent.bottom
                        bottomMargin: Theme.paddingLarge * 2
                    }
                    text: accountModel.activeTimeLeft
                    color: delegate.steamText
                    font.pixelSize: Theme.fontSizeSmall
                }
            }

            Label {
                id: copyHint
                anchors {
                    horizontalCenter: parent.horizontalCenter
                    bottom: parent.bottom
                    bottomMargin: Theme.paddingLarge
                }
                text: qsTr("Нажмите, чтобы скопировать")
                color: delegate.steamAccent
                opacity: 0.6
                font.pixelSize: Theme.fontSizeExtraSmall

                Behavior on opacity {
                    NumberAnimation { duration: 300 }
                }
            }

            Timer {
                id: hintTimer
                interval: 1500
                onTriggered: {
                    copyHint.opacity = 0.6
                    copyHint.text = qsTr("Нажмите, чтобы скопировать")
                }
            }
        }

    }
}
