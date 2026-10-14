#ifndef ACCOUNT_H
#define ACCOUNT_H

#include <QByteArray>
#include <QObject>
#include <QString>

class Account : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString name READ name WRITE setName NOTIFY nameChanged)
    Q_PROPERTY(QString issuer READ issuer WRITE setIssuer NOTIFY issuerChanged)
    Q_PROPERTY(QString type READ typeString CONSTANT)

public:
    enum Type {
        Generic,
        Steam
    };
    Q_ENUMS(Type)

    explicit Account(QObject *parent = 0);

    QString name() const { return m_name; }
    void setName(const QString &name);

    QString issuer() const { return m_issuer; }
    void setIssuer(const QString &issuer);

    Type type() const { return m_type; }
    void setType(Type type) { m_type = type; }
    QString typeString() const { return m_type == Steam ? QStringLiteral("steam") : QStringLiteral("generic"); }

    QByteArray secret() const { return m_secret; }
    void setSecret(const QByteArray &secret) { m_secret = secret; }

    quint64 steamId() const { return m_steamId; }
    void setSteamId(quint64 id) { m_steamId = id; }

    QString deviceId() const { return m_deviceId; }
    void setDeviceId(const QString &id) { m_deviceId = id; }

    QByteArray identitySecret() const { return m_identitySecret; }
    void setIdentitySecret(const QByteArray &secret) { m_identitySecret = secret; }

    QString accessToken() const { return m_accessToken; }
    void setAccessToken(const QString &token) { m_accessToken = token; }

    QString refreshToken() const { return m_refreshToken; }
    void setRefreshToken(const QString &token) { m_refreshToken = token; }

    Q_INVOKABLE QString code() const;
    Q_INVOKABLE int timeLeft() const;

signals:
    void nameChanged();
    void issuerChanged();

private:
    QString m_name;
    QString m_issuer;
    QByteArray m_secret;
    Type m_type;
    quint64 m_steamId;
    QString m_deviceId;
    QByteArray m_identitySecret;
    QString m_accessToken;
    QString m_refreshToken;
};

#endif
