import QtQuick 2.6
import Sailfish.Silica 1.0
import "cover"
import "pages"

ApplicationWindow {
    id: root

    initialPage: Component { MainPage {} }
    cover: DefaultCoverPage {}
    allowedOrientations: defaultAllowedOrientations
}
