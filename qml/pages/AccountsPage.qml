import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    AppBar {
        id: appBar
        headerText: qsTr("Выбрать аккаунт")
        AppBarSpacer {}
    }

    SilicaListView {
        anchors { top: appBar.bottom; bottom: parent.bottom; left: parent.left; right: parent.right }
        model: accountModel
        delegate: ListItem {
            width: ListView.view.width
            contentHeight: labels.height + 2 * Theme.paddingMedium
            onClicked: {
                accountModel.activeIndex = index
                pageStack.pop()
            }
            Column {
                id: labels
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                anchors.verticalCenter: parent.verticalCenter
                Label {
                    width: parent.width
                    truncationMode: TruncationMode.Fade
                    text: model.name
                    color: index === accountModel.activeIndex ? Theme.highlightColor : Theme.primaryColor
                }
                Label {
                    width: parent.width
                    text: model.steamId || model.issuer
                    visible: text.length > 0
                    font.pixelSize: Theme.fontSizeExtraSmall
                    color: Theme.secondaryColor
                }
            }
        }
        VerticalScrollDecorator {}
    }
}
