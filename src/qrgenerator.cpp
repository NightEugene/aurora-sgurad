#include "qrgenerator.h"

#include "3rdparty/qrcodegen/qrcodegen.hpp"

#include <QStringList>

#include <stdexcept>

QVariantMap QrGenerator::qrMatrix(const QString &text) const
{
    QVariantMap result;
    if (text.isEmpty())
        return result;

    try {
        const qrcodegen::QrCode qr = qrcodegen::QrCode::encodeText(
            text.toUtf8().constData(), qrcodegen::QrCode::Ecc::MEDIUM);
        const int size = qr.getSize();

        QStringList rows;
        rows.reserve(size);
        for (int y = 0; y < size; ++y) {
            QString row;
            row.reserve(size);
            for (int x = 0; x < size; ++x)
                row.append(qr.getModule(x, y) ? QLatin1Char('1') : QLatin1Char('0'));
            rows.append(row);
        }
        result.insert(QStringLiteral("size"), size);
        result.insert(QStringLiteral("rows"), rows);
    } catch (const std::length_error &) {
        // Текст не помещается в QR максимальной версии.
        return QVariantMap();
    }
    return result;
}
