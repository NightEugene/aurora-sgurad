#include "account.h"
#include "totp.h"

Account::Account(QObject *parent)
    : QObject(parent)
    , m_type(Generic)
    , m_steamId(0)
{
}

void Account::setName(const QString &name)
{
    if (m_name == name)
        return;
    m_name = name;
    emit nameChanged();
}

void Account::setIssuer(const QString &issuer)
{
    if (m_issuer == issuer)
        return;
    m_issuer = issuer;
    emit issuerChanged();
}

QString Account::code() const
{
    if (m_type == Steam)
        return Totp::generateSteam(m_secret);
    return Totp::generate(m_secret);
}

int Account::timeLeft() const
{
    return Totp::timeLeft();
}
