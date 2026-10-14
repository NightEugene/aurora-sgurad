import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    signal loggedIn

    Connections {
        target: steamAuth
        onLoginSucceeded: {
            page.loggedIn()
        }
        onLoginFailed: {
            errorLabel.text = error
        }
    }


    AppBar {
        id: appBar
        headerText: qsTr("Вход в Steam")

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
                color: Theme.secondaryColor
                font.pixelSize: Theme.fontSizeSmall
                text: qsTr("Аккаунт: %1").arg(steamAuth.accountName)
            }

            PasswordField {
                id: passwordField
                width: parent.width
                label: qsTr("Пароль")
                placeholderText: qsTr("Введите пароль Steam")
                enabled: !steamAuth.busy
                EnterKey.onClicked: loginButton.clicked()
            }

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: steamAuth.busy
                wrapMode: Text.Wrap
                color: Theme.secondaryColor
                font.pixelSize: Theme.fontSizeSmall
                text: qsTr("Выполняется вход, код устройства подставляется автоматически…")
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

            Button {
                id: loginButton
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Войти")
                enabled: !steamAuth.busy && passwordField.text.length > 0
                onClicked: {
                    errorLabel.text = ""
                    steamAuth.login(passwordField.text)
                }
            }
        }
    }
}
