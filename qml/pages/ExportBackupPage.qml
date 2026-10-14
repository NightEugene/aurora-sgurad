import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    property bool done: false
    property string savedPath: ""

    AppBar {
        id: appBar
        headerText: qsTr("Экспорт резервной копии")

        AppBarSpacer {}
    }

    SilicaFlickable {
        anchors { top: appBar.bottom; bottom: parent.bottom; left: parent.left; right: parent.right }
        contentHeight: column.height

        Column {
            id: column
            width: parent.width
            spacing: Theme.paddingMedium

            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: !page.done

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeSmall
                    text: qsTr("Все аккаунты будут сохранены в файл, зашифрованный "
                               + "этим паролем (AES-256). Без пароля восстановление невозможно.")
                }

                PasswordField {
                    id: passwordField
                    width: parent.width
                    label: qsTr("Пароль резервной копии")
                    placeholderText: qsTr("Минимум 8 символов")
                }

                PasswordField {
                    id: repeatField
                    width: parent.width
                    label: qsTr("Повторите пароль")
                    placeholderText: qsTr("Повторите пароль")
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    visible: repeatField.text.length > 0
                             && repeatField.text !== passwordField.text
                    wrapMode: Text.Wrap
                    color: Theme.errorColor
                    font.pixelSize: Theme.fontSizeSmall
                    text: qsTr("Пароли не совпадают")
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Экспортировать")
                    enabled: passwordField.text.length >= 8
                             && repeatField.text === passwordField.text
                    onClicked: {
                        errorLabel.text = ""
                        var path = accountModel.defaultBackupPath()
                        if (accountModel.exportBackup(path, passwordField.text)) {
                            page.savedPath = path
                            page.done = true
                        } else {
                            errorLabel.text = accountModel.backupError
                        }
                    }
                }
            }

            Column {
                width: parent.width
                spacing: Theme.paddingMedium
                visible: page.done

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.highlightColor
                    text: qsTr("Резервная копия сохранена")
                }

                Label {
                    x: Theme.horizontalPageMargin
                    width: parent.width - 2 * Theme.horizontalPageMargin
                    wrapMode: Text.Wrap
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeSmall
                    text: page.savedPath
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Готово")
                    onClicked: pageStack.pop()
                }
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
