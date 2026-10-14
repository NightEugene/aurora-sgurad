QT += quick qml multimedia network

CONFIG += c++11 link_pkgconfig auroraapp auroraapp_no_deploy_qml

packagesExist(qca2-qt5) {
    PKGCONFIG += qca2-qt5
} else: packagesExist(qca2) {
    PKGCONFIG += qca2
} else {
    error("QCA (qca2-qt5) not found via pkg-config")
}

SOURCES += src/accountkeystore.cpp src/keystorehandler.cpp
HEADERS += src/keystorehandler.h

TARGET = ru.nighteugene.sguard

SOURCES += \
    src/main.cpp \
    src/totp.cpp \
    src/base32.cpp \
    src/account.cpp \
    src/accountmodel.cpp \
    src/accountstorage.cpp \
    src/clipboardhelper.cpp \
    src/qrscanner.cpp \
    src/qrgenerator.cpp \
    src/steamproto.cpp \
    src/steamapi.cpp \
    src/steamauthmanager.cpp \
    src/3rdparty/quirc/quirc.c \
    src/3rdparty/quirc/decode.c \
    src/3rdparty/quirc/identify.c \
    src/3rdparty/quirc/version_db.c \
    src/3rdparty/qrcodegen/qrcodegen.cpp

HEADERS += \
    src/totp.h \
    src/base32.h \
    src/account.h \
    src/accountmodel.h \
    src/accountstorage.h \
    src/clipboardhelper.h \
    src/qrscanner.h \
    src/qrgenerator.h \
    src/steamproto.h \
    src/steamapi.h \
    src/steamauthmanager.h \
    src/3rdparty/quirc/quirc.h \
    src/3rdparty/quirc/quirc_internal.h \
    src/3rdparty/qrcodegen/qrcodegen.hpp

INCLUDEPATH += src

RESOURCES += resources.qrc

target.path = /usr/bin

desktop.files = ru.nighteugene.sguard.desktop
desktop.path = /usr/share/applications

icon86.files = icons/86x86/ru.nighteugene.sguard.png
icon86.path = /usr/share/icons/hicolor/86x86/apps
icon108.files = icons/108x108/ru.nighteugene.sguard.png
icon108.path = /usr/share/icons/hicolor/108x108/apps
icon128.files = icons/128x128/ru.nighteugene.sguard.png
icon128.path = /usr/share/icons/hicolor/128x128/apps
icon172.files = icons/172x172/ru.nighteugene.sguard.png
icon172.path = /usr/share/icons/hicolor/172x172/apps

INSTALLS += target desktop icon86 icon108 icon128 icon172

license.files = LICENSE
license.path = /usr/share/$${TARGET}/licenses
quircLicense.files = src/3rdparty/quirc/LICENSE
quircLicense.path = /usr/share/$${TARGET}/licenses/quirc
qrcodegenLicense.files = src/3rdparty/qrcodegen/LICENSE
qrcodegenLicense.path = /usr/share/$${TARGET}/licenses/qrcodegen
INSTALLS += license quircLicense qrcodegenLicense
