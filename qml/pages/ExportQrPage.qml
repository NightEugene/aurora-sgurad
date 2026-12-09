import QtQuick 2.6
import Sailfish.Silica 1.0
import Aurora.Controls 1.0

Page {
    id: page

    property var matrix: ({})
    property string exportUrl: ""

    Component.onCompleted: {
        exportUrl = accountModel.steamExportUrl()
        matrix = qrGenerator.qrMatrix(exportUrl)
        canvas.requestPaint()
    }


    AppBar {
        id: appBar
        headerText: accountModel.count > 1 ? qsTr("Экспорт в QR · %1").arg(steamAuth.accountName)
                                           : qsTr("Экспорт в QR")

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
                color: Theme.errorColor
                font.pixelSize: Theme.fontSizeSmall
                text: qsTr("Внимание: любой, кто отсканирует этот код, получит полный доступ к вашему двухфакторному кодам Steam.")
            }

            Rectangle {
                anchors.horizontalCenter: parent.horizontalCenter
                width: canvas.width + 2 * Theme.paddingLarge
                height: canvas.height + 2 * Theme.paddingLarge
                color: "white"
                radius: Theme.paddingSmall
                visible: matrix.size > 0

                Canvas {
                    id: canvas
                    anchors.centerIn: parent
                    property int module: Math.max(2, Math.floor((page.width * 0.8)
                                                                / (matrix.size || 1)))
                    width: module * (matrix.size || 0)
                    height: width

                    onPaint: {
                        var ctx = getContext("2d")
                        ctx.fillStyle = "white"
                        ctx.fillRect(0, 0, width, height)
                        ctx.fillStyle = "black"
                        var rows = matrix.rows || []
                        for (var y = 0; y < rows.length; ++y) {
                            var row = rows[y]
                            for (var x = 0; x < row.length; ++x) {
                                if (row.charAt(x) === "1")
                                    ctx.fillRect(x * module, y * module, module, module)
                            }
                        }
                    }
                }
            }

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                visible: matrix.size === undefined || matrix.size === 0
                wrapMode: Text.Wrap
                color: Theme.secondaryColor
                text: qsTr("Нет Steam-аккаунта для экспорта")
            }
        }
    }
}
