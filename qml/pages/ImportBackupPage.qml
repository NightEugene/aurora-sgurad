import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0
import Sailfish.Pickers 1.0

Page {
    id: page

    property bool done: false

    Component {
        id: pickerComponent

        FilePickerPage {
            title: qsTr("Выберите резервную копию")
            nameFilters: ["*.sgb", "*"]
            onSelectedContentPropertiesChanged: {
                var path = selectedContentProperties.filePath
                if (path === undefined || path === null || path.length === 0) {
                    path = String(selectedContentProperties.url).replace(/^file:\/\//, "")
                }
                pathField.text = path
            }
        }
    }

    property bool pickerPushed: false

    onStatusChanged: {
        if (status === PageStatus.Active && !pickerPushed) {
            pickerPushed = true
            pageStack.push(pickerComponent)
        }
    }

    AppBar {
        id: appBar
        headerText: qsTr("Импорт резервной копии")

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

                TextField {
                    id: pathField
                    width: parent.width
                    label: qsTr("Файл резервной копии")
                    placeholderText: qsTr("Выберите файл .sgb")
                    readOnly: true
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Выбрать файл")
                    onClicked: pageStack.push(pickerComponent)
                }

                PasswordField {
                    id: passwordField
                    width: parent.width
                    visible: pathField.text.length > 0
                    label: qsTr("Пароль резервной копии")
                    placeholderText: qsTr("Пароль, заданный при экспорте")
                }

                Button {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: qsTr("Импортировать")
                    enabled: pathField.text.length > 0 && passwordField.text.length > 0
                    onClicked: {
                        errorLabel.text = ""
                        if (accountModel.importBackup(pathField.text, passwordField.text)) {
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
                    text: qsTr("Импортировано: %1").arg(accountModel.lastImportCount)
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
