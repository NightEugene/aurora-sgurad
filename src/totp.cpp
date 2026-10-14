#include "totp.h"

#include <QDateTime>
#include <QtCrypto>

quint32 Totp::hotp(const QByteArray &secret, quint64 counter)
{
    QCA::MessageAuthenticationCode mac(QStringLiteral("hmac(sha1)"), QCA::SymmetricKey(secret));
    QByteArray counterBytes(8, 0);
    for (int i = 7; i >= 0; --i) {
        counterBytes[i] = (char)(counter & 0xFF);
        counter >>= 8;
    }
    mac.update(QCA::MemoryRegion(counterBytes));
    const QByteArray hash = mac.final().toByteArray();
    if (hash.size() < 20)
        return 0; // сбой QCA — не читаем за пределами буфера

    const int offset = hash[hash.size() - 1] & 0x0F;
    quint32 code = ((quint32)(hash[offset] & 0x7F) << 24)
                 | ((quint32)(hash[offset + 1] & 0xFF) << 16)
                 | ((quint32)(hash[offset + 2] & 0xFF) << 8)
                 | (quint32)(hash[offset + 3] & 0xFF);
    return code;
}

QString Totp::generate(const QByteArray &secret, qint64 timestamp)
{
    if (timestamp < 0)
        timestamp = QDateTime::currentDateTime().toTime_t();
    quint32 code = hotp(secret, (quint64)(timestamp / TimeStep)) % 1000000;
    return QString::number(code).rightJustified(6, QLatin1Char('0'));
}

QString Totp::generateSteam(const QByteArray &secret, qint64 timestamp)
{
    static const char steamChars[] = "23456789BCDFGHJKMNPQRTVWXY";
    if (timestamp < 0)
        timestamp = QDateTime::currentDateTime().toTime_t();
    quint32 code = hotp(secret, (quint64)(timestamp / TimeStep));
    QString result;
    for (int i = 0; i < 5; ++i) {
        result.append(QLatin1Char(steamChars[code % 26]));
        code /= 26;
    }
    return result;
}

int Totp::timeLeft(qint64 timestamp)
{
    if (timestamp < 0)
        timestamp = QDateTime::currentDateTime().toTime_t();
    return TimeStep - (int)(timestamp % TimeStep);
}
