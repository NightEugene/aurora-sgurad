#include "clipboardhelper.h"

#include <QClipboard>
#include <QGuiApplication>

void ClipboardHelper::copy(const QString &text)
{
    QGuiApplication::clipboard()->setText(text);
}
