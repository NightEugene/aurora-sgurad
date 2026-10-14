#ifndef TOTP_H
#define TOTP_H

#include <QByteArray>
#include <QString>

class Totp
{
public:
    static const int TimeStep = 30;

    static QString generate(const QByteArray &secret, qint64 timestamp = -1);
    static QString generateSteam(const QByteArray &secret, qint64 timestamp = -1);
    static int timeLeft(qint64 timestamp = -1);

private:
    static quint32 hotp(const QByteArray &secret, quint64 counter);
};

#endif
