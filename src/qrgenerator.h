#ifndef QRGENERATOR_H
#define QRGENERATOR_H

#include <QObject>
#include <QString>
#include <QVariantMap>

class QrGenerator : public QObject
{
    Q_OBJECT

public:
    explicit QrGenerator(QObject *parent = 0) : QObject(parent) {}

    // {size: N, rows: ["0101...", ...]} — строки модулей QR (1 = тёмный).
    Q_INVOKABLE QVariantMap qrMatrix(const QString &text) const;
};

#endif
