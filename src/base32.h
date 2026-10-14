#ifndef BASE32_H
#define BASE32_H

#include <QByteArray>

QByteArray base32Decode(const QString &input, bool *ok = 0);
QString base32Encode(const QByteArray &data);

#endif
