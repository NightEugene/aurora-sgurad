import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    // 0 — старт, 1 — ждём SMS-код, 2 — успех (revocation code)
    property int stage: 0
    property string revocationCode: ""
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
        onSetupSmsSent: {
            page.stage = 1
            hintLabel.text = phoneHint.length > 0
                    ? qsTr("SMS отправлен на номер %1").arg(phoneHint)
                    : qsTr("SMS с кодом отправлено на привязанный телефон")
        }
        onSetupFailed: {
            errorLabel.text = error
        }
        onSetupCompleted: {
            page.revocationCode = revocationCode
            page.stage = 2
        }
    }


    AppBar {
        id: appBar
        headerText: qsTr("Привязка Steam Guard")

        AppBarSpacer {}
    }

    SilicaFlickable {
        anchors { top: appBar.bottom; bottom: parent.bottom; left: parent.left; right: parent.right }
        contentHeight: column.height

        Column {
            id: column
            width: parent.width
            spacing: Theme.paddingMedium


            // Этап 0: старт
            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: page.stage === 0

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeSmall
                    text: qsTr("Steam отправит SMS с кодом на телефон, привязанный "
                               + "к аккаунту %1. Текущий аутентификатор будет заменён.")
                          .arg(steamAuth.accountName)
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Отправить SMS")
                    enabled: !steamAuth.busy
                    onClicked: {
                        errorLabel.text = ""
                        steamAuth.startSetup()
                    }
                }
            }

            // Этап 1: ввод SMS-кода
            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: page.stage === 1

                Label {
                    id: hintLabel
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.secondaryColor
                }

                TextField {
                    id: smsField
                    width: parent.width
                    label: qsTr("Код из SMS")
                    placeholderText: qsTr("Введите код")
                    inputMethodHints: Qt.ImhDigitsOnly
                    enabled: !steamAuth.busy
                    EnterKey.onClicked: finalizeButton.clicked()
                }

                Button {
                    id: finalizeButton
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Завершить привязку")
                    enabled: !steamAuth.busy && smsField.text.length > 0
                    onClicked: {
                        errorLabel.text = ""
                        steamAuth.finalizeSetup(smsField.text)
                    }
                }
            }

            // Этап 2: успех
            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: page.stage === 2

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    text: qsTr("Аутентификатор привязан!")
                    color: Theme.highlightColor
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.errorColor
                    font.pixelSize: Theme.fontSizeSmall
                    text: qsTr("Обязательно запишите код отзыва — он нужен для "
                               + "восстановления доступа, если телефон будет утерян:")
                }

                Label {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: page.revocationCode
                    font.pixelSize: Theme.fontSizeExtraLarge
                    font.bold: true
                    color: Theme.highlightColor
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Готово")
                    onClicked: pageStack.pop()
                }
            }

            BusyIndicator {
                anchors.horizontalCenter: parent.horizontalCenter
                running: steamAuth.busy
                size: BusyIndicatorSize.Medium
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
        }
    }
}
