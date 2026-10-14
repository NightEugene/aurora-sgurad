#include "base32.h"

#include <QString>

QByteArray base32Decode(const QString &input, bool *ok)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int table[256];
    for (int i = 0; i < 256; ++i)
        table[i] = -1;
    for (int i = 0; i < 32; ++i) {
        const unsigned char c = (unsigned char)alphabet[i];
        table[c] = i;
        if (c >= 'A' && c <= 'Z')
            table[c + 32] = i;
    }

    QByteArray out;
    int buffer = 0;
    int bits = 0;
    for (int i = 0; i < input.size(); ++i) {
        QChar c = input.at(i);
        if (c == QLatin1Char('=') || c == QLatin1Char(' '))
            continue;
        if (c.unicode() > 255 || table[(unsigned char)c.toLatin1()] < 0) {
            if (ok)
                *ok = false;
            return QByteArray();
        }
        buffer = (buffer << 5) | table[(unsigned char)c.toLatin1()];
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.append((char)((buffer >> bits) & 0xFF));
        }
    }
    if (ok)
        *ok = true;
    return out;
}

QString base32Encode(const QByteArray &data)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    QString out;
    int buffer = 0;
    int bits = 0;
    for (int i = 0; i < data.size(); ++i) {
        buffer = (buffer << 8) | (quint8)data.at(i);
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.append(QLatin1Char(alphabet[(buffer >> bits) & 0x1F]));
        }
    }
    if (bits > 0)
        out.append(QLatin1Char(alphabet[(buffer << (5 - bits)) & 0x1F]));
    return out;
}
