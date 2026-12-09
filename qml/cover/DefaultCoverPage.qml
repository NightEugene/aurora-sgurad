import QtQuick 2.6
import Sailfish.Silica 1.0
import "../pages"

CoverBackground {
    id: cover

    property bool codeVisible: false

    CoverTemplate {
        visible: accountModel.count === 0
        primaryText: qsTr("Нет аккаунтов")
        icon.source: "qrc:/icons/86x86/ru.nighteugene.sguard.png"
        icon.fillMode: Image.PreserveAspectFit
        icon.asynchronous: true
    }

    Column {
        visible: accountModel.count > 0
        anchors {
            top: parent.top
            topMargin: Theme.paddingLarge
            horizontalCenter: parent.horizontalCenter
        }
        width: parent.width - 2 * Theme.horizontalPageMargin
        spacing: Theme.paddingMedium

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            truncationMode: TruncationMode.Fade
            text: accountModel.activeName
            color: Theme.secondaryColor
            font.pixelSize: Theme.fontSizeSmall
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: cover.codeVisible ? accountModel.activeCode : "•••••"
            color: Theme.highlightColor
            font.pixelSize: Theme.fontSizeHuge
            font.bold: true
        }
    }

    CoverActionList {
        enabled: accountModel.count > 0

        CoverAction {
            iconSource: cover.codeVisible
                        ? "image://theme/icon-l-hide-password"
                        : "image://theme/icon-l-show-password"
            onTriggered: cover.codeVisible = !cover.codeVisible
        }

        CoverAction {
            iconSource: "image://theme/icon-cover-copy"
            onTriggered: clipboard.copy(accountModel.activeCode)
        }
    }
}
