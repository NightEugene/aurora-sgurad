import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0
import Sailfish.Pickers 1.0

Page {
    id: page

    function showAccount(name) {
        infoLabel.text = qsTr("Аккаунт: %1").arg(name)
    }

    // Автопроверка выбранного файла: показать аккаунт или поле пароля.
    function checkFile() {
        errorLabel.text = ""
        infoLabel.text = ""
        passwordField.visible = accountModel.isMafileEncrypted(pathField.text, true)
        if (passwordField.visible) {
            infoLabel.text = qsTr("Файл зашифрован паролем (SDA/steamguard-cli)")
        } else {
            var name = accountModel.mafileInfo(pathField.text, true)
            if (name.length > 0)
                showAccount(name)
            else
                errorLabel.text = qsTr("Не удалось прочитать maFile")
        }
    }

    Component {
        id: pickerComponent

        FilePickerPage {
            nameFilters: ["*.maFile", "*.mafile", "*.json"]
            onSelectedContentPropertiesChanged: {
                var path = selectedContentProperties.filePath
                if (path === undefined || path === null || path.length === 0) {
                    path = String(selectedContentProperties.url).replace(/^file:\/\//, "")
                }
                pathField.text = path
                page.checkFile()
            }
        }
    }

    // При входе сразу открываем файловый менеджер.
    property bool pickerPushed: false

    onStatusChanged: {
        if (status === PageStatus.Active && !pickerPushed) {
            pickerPushed = true
            pageStack.push(pickerComponent)
        }
    }


    AppBar {
        id: appBar
        headerText: qsTr("Импорт maFile")

        AppBarSpacer {}
    }

    SilicaFlickable {
        anchors { top: appBar.bottom; bottom: parent.bottom; left: parent.left; right: parent.right }
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column
            width: parent.width
            spacing: Theme.paddingLarge


            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                wrapMode: Text.Wrap
                color: Theme.secondaryColor
                font.pixelSize: Theme.fontSizeSmall
                text: qsTr("Файл .maFile из steamguard-cli (обычно в ~/.config/steamguard-cli/maFiles/). " +
                           "Зашифрованные файлы (схема SDA) поддерживаются — понадобится пароль.")
            }

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: accountModel.count > 0
                wrapMode: Text.Wrap
                color: Theme.errorColor
                font.pixelSize: Theme.fontSizeSmall
                text: qsTr("Импорт заменит текущий аккаунт")
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Выбрать файл")
                onClicked: pageStack.push(pickerComponent)
            }

            TextField {
                id: pathField
                width: parent.width
                label: qsTr("Путь к файлу")
                placeholderText: qsTr("Выберите файл кнопкой выше")
                inputMethodHints: Qt.ImhNoPredictiveText
            }

            PasswordField {
                id: passwordField
                visible: false
                width: parent.width
                label: qsTr("Пароль maFile")
                placeholderText: qsTr("Введите пароль шифрования")
            }

            SectionHeader {
                text: qsTr("Или вставьте JSON")
            }

            TextArea {
                id: jsonField
                width: parent.width
                label: qsTr("Содержимое maFile")
                placeholderText: '{"shared_secret": "...", ...}'
                inputMethodHints: Qt.ImhNoPredictiveText
            }

            Label {
                id: infoLabel
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: text.length > 0
                wrapMode: Text.Wrap
                color: Theme.highlightColor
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
                id: importButton
                anchors.horizontalCenter: parent.horizontalCenter
                text: qsTr("Импортировать")
                enabled: pathField.text.length > 0 || jsonField.text.length > 0
                onClicked: {
                    errorLabel.text = ""

                    // Приоритет — вставленный JSON.
                    if (jsonField.text.length > 0) {
                        var jsonErr = accountModel.importMafileFromJson(jsonField.text)
                        if (jsonErr.length === 0) {
                            pageStack.pop()
                        } else {
                            errorLabel.text = qsTr("Некорректный JSON maFile")
                        }
                        return
                    }

                    // Импорт из файла: при необходимости расшифровка паролем.
                    var json = ""
                    if (accountModel.isMafileEncrypted(pathField.text, true)) {
                        passwordField.visible = true
                        if (passwordField.text.length === 0) {
                            infoLabel.text = qsTr("Файл зашифрован паролем (SDA/steamguard-cli)")
                            errorLabel.text = qsTr("Введите пароль")
                            return
                        }
                        json = accountModel.decryptMafileToJson(pathField.text,
                                                                passwordField.text)
                        if (json.length === 0) {
                            errorLabel.text = qsTr("Не удалось расшифровать: неверный пароль "
                                                   + "или нет manifest.json рядом с файлом")
                            return
                        }
                    } else {
                        var name = accountModel.mafileInfo(pathField.text, true)
                        if (name.length === 0) {
                            errorLabel.text = qsTr("Не удалось прочитать maFile")
                            return
                        }
                        json = pathField.text  // импорт по пути
                    }

                    var error = accountModel.isMafileEncrypted(pathField.text, true)
                            ? accountModel.importMafileFromJson(json)
                            : accountModel.importMafileFromPath(pathField.text)
                    if (error.length === 0) {
                        pageStack.pop()
                    } else {
                        errorLabel.text = error
                    }
                }
            }
        }
    }
}
