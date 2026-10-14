import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    property bool loginPushed: false

    function load() {
        if (steamAuth.busy || !steamAuth.loggedIn) {
            listView.PullToRefresh.refreshCompleted(false)
            return
        }
        steamAuth.fetchConfirmations()
    }

    Component.onCompleted: load()

    Connections {
        target: steamAuth
        onNeedLogin: {
            listView.PullToRefresh.refreshCompleted(false)
            if (page.loginPushed || pageStack.busy)
                return
            page.loginPushed = true
            var login = pageStack.push(Qt.resolvedUrl("LoginPage.qml"))
            login.loggedIn.connect(function() {
                page.loginPushed = false
                pageStack.pop(page)
                page.load()
            })
            login.Component.onDestruction.connect(function() {
                page.loginPushed = false
            })
        }
        onConfirmationsReady: {
            errorLabel.text = ""
            listView.PullToRefresh.refreshCompleted(true)
        }
        onConfirmationsFailed: {
            errorLabel.text = error
            listView.PullToRefresh.refreshCompleted(false)
        }
        onSessionResponded: {
            if (ok)
                errorLabel.text = ""
            resultLabel.text = ok
                    ? (confirmed ? qsTr("Вход подтверждён") : qsTr("Вход отклонён"))
                    : error
            resultLabel.color = ok && confirmed ? "#66c0f4" : Theme.errorColor
            resultLabel.visible = true
            resultTimer.restart()
        }
    }

    AppBar {
        id: appBar
        headerText: qsTr("Подтверждения")

        AppBarSpacer {}
    }

    SilicaListView {
        id: listView
        anchors {
            top: appBar.bottom
            bottom: parent.bottom
            left: parent.left
            right: parent.right
        }
        model: steamAuth.confirmationsModel

        header: Column {
            width: listView.width

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: text.length > 0
                wrapMode: Text.Wrap
                text: steamAuth.error
                color: Theme.errorColor
                font.pixelSize: Theme.fontSizeSmall
            }

            Column {
                width: parent.width
                visible: steamAuth.sessionCount > 0

                SectionHeader {
                    text: qsTr("Ожидающие входы")
                }

                Repeater {
                    id: sessionsRepeater
                    model: steamAuth.sessionsModel

                    delegate: ListItem {
                        id: sessionDelegate
                        contentHeight: sessionColumn.height + 2 * Theme.paddingMedium

                        Column {
                            id: sessionColumn
                            anchors {
                                left: parent.left
                                right: parent.right
                                leftMargin: Theme.horizontalPageMargin
                                rightMargin: Theme.horizontalPageMargin
                                verticalCenter: parent.verticalCenter
                            }
                            spacing: Theme.paddingSmall

                            Label {
                                width: parent.width
                                wrapMode: Text.Wrap
                                text: qsTr("Вход в аккаунт")
                                color: sessionDelegate.highlighted
                                       ? Theme.highlightColor : Theme.primaryColor
                            }

                            Label {
                                width: parent.width
                                visible: text.length > 0
                                wrapMode: Text.Wrap
                                text: {
                                    var parts = []
                                    if (model.deviceName.length > 0)
                                        parts.push(model.deviceName)
                                    if (model.ip.length > 0)
                                        parts.push(model.ip)
                                    if (model.geo.length > 0)
                                        parts.push(model.geo)
                                    return parts.join(" · ")
                                }
                                color: Theme.secondaryColor
                                font.pixelSize: Theme.fontSizeSmall
                            }

                            Label {
                                width: parent.width
                                visible: model.deviceName.length === 0
                                         && model.ip.length === 0
                                text: "client_id: " + model.clientId
                                color: Theme.secondaryColor
                                font.pixelSize: Theme.fontSizeTiny
                            }

                            Row {
                                anchors.horizontalCenter: parent.horizontalCenter
                                spacing: Theme.paddingLarge

                                Button {
                                    text: qsTr("Подтвердить")
                                    enabled: !steamAuth.busy
                                    onClicked: steamAuth.respondToSession(model.clientId, true)
                                }

                                Button {
                                    text: qsTr("Отклонить")
                                    enabled: !steamAuth.busy
                                    onClicked: steamAuth.respondToSession(model.clientId, false)
                                }
                            }
                        }
                    }
                }
            }
        }

        PullToRefresh.description: qsTr("Потяните для обновления")
        PullToRefresh.refreshHandler: page.load

        Label {
            anchors.centerIn: parent
            width: parent.width - 2 * Theme.horizontalPageMargin
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            visible: listView.count === 0 && steamAuth.sessionCount === 0 && !steamAuth.busy
            text: qsTr("Нет подтверждений.\nПотяните вниз, чтобы обновить.")
            color: Theme.secondaryColor
        }

        BusyIndicator {
            anchors.centerIn: parent
            running: steamAuth.busy
            size: BusyIndicatorSize.Large
        }

        delegate: ListItem {
            id: delegate
            contentHeight: column.height + 2 * Theme.paddingMedium

            Column {
                id: column
                anchors {
                    left: parent.left
                    right: parent.right
                    leftMargin: Theme.horizontalPageMargin
                    rightMargin: Theme.horizontalPageMargin
                    verticalCenter: parent.verticalCenter
                }
                spacing: Theme.paddingSmall

                Label {
                    width: parent.width
                    wrapMode: Text.Wrap
                    text: model.headline
                    color: delegate.highlighted ? Theme.highlightColor : Theme.primaryColor
                }

                Label {
                    width: parent.width
                    visible: text.length > 0
                    wrapMode: Text.Wrap
                    text: model.summary
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeSmall
                }

                Label {
                    width: parent.width
                    text: Qt.formatDateTime(new Date(model.creationTime * 1000),
                                            "dd.MM.yyyy hh:mm")
                    color: Theme.secondaryColor
                    font.pixelSize: Theme.fontSizeTiny
                }

                Row {
                    anchors.horizontalCenter: parent.horizontalCenter
                    spacing: Theme.paddingLarge

                    Button {
                        text: qsTr("Принять")
                        enabled: !steamAuth.busy
                        onClicked: steamAuth.respond(index, true)
                    }

                    Button {
                        text: qsTr("Отклонить")
                        enabled: !steamAuth.busy
                        onClicked: steamAuth.respond(index, false)
                    }
                }
            }
        }

        VerticalScrollDecorator {}
    }

    Label {
        id: resultLabel
        anchors {
            bottom: errorLabel.top
            bottomMargin: Theme.paddingMedium
            horizontalCenter: parent.horizontalCenter
        }
        width: parent.width - 2 * Theme.horizontalPageMargin
        horizontalAlignment: Text.AlignHCenter
        visible: false
        wrapMode: Text.Wrap
        font.pixelSize: Theme.fontSizeMedium
    }

    Timer {
        id: resultTimer
        interval: 3000
        onTriggered: resultLabel.visible = false
    }

    Label {
        id: errorLabel
        anchors {
            bottom: parent.bottom
            bottomMargin: Theme.paddingLarge
            horizontalCenter: parent.horizontalCenter
        }
        width: parent.width - 2 * Theme.horizontalPageMargin
        visible: text.length > 0
        wrapMode: Text.Wrap
        color: Theme.errorColor
        font.pixelSize: Theme.fontSizeSmall
    }
}
