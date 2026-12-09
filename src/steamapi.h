#ifndef STEAMAPI_H
#define STEAMAPI_H

#include <QByteArray>
#include <QList>
#include <QString>

class QNetworkAccessManager;

// Синхронный клиент Steam WebAPI (HTTPS POST/GET, protobuf).
// Не QObject: создавать в том потоке, где вызывается (QNAM thread-affinity).

struct SteamRsaKey
{
    QString modulusHex;
    QString exponentHex;
    quint64 timestamp;
    SteamRsaKey() : timestamp(0) {}
};

struct SteamConfirmationType
{
    int type;
    QString message;
};

struct SteamBeginSessionResult
{
    quint64 clientId;
    QByteArray requestId;
    float interval;
    quint64 steamId;
    QList<SteamConfirmationType> allowedConfirmations;
    QString extendedError;
    SteamBeginSessionResult() : clientId(0), interval(5.0f), steamId(0) {}
};

struct SteamPollResult
{
    QString refreshToken;
    QString accessToken;
    QString accountName;
    bool hadRemoteInteraction;
    bool hasData;
    SteamPollResult() : hadRemoteInteraction(false), hasData(false) {}
};

struct SteamApiResult
{
    bool ok;
    int eresult;
    bool unauthorized; // HTTP 401 или отказ в авторизации в x-eresult
    QString errorMessage;
    SteamApiResult() : ok(false), eresult(0), unauthorized(false) {}
};

struct SteamConfirmation
{
    QString id;
    QString nonce;
    QString creatorId;
    QString headline;
    QStringList summary;
    int type;
    quint64 creationTime;
    SteamConfirmation() : type(0), creationTime(0) {}
};

struct SteamQrSessionInfo
{
    QString ip;
    QString geoloc;
    QString city;
    QString country;
    QString deviceName;
    int platformType;
    int version;
    SteamQrSessionInfo() : platformType(0), version(1) {}
};

struct SteamSession
{
    quint64 clientId;
    SteamQrSessionInfo info;
    SteamSession() : clientId(0) {}
};

struct SteamLinkResult
{
    QByteArray sharedSecret;
    QByteArray identitySecret;
    QString revocationCode;
    QString accountName;
    QString phoneNumberHint;
    quint64 serverTime;
    int confirmType;
    int status;
    SteamLinkResult() : serverTime(0), confirmType(0), status(0) {}
};

class SteamApiClient
{
public:
    // Клиент принимает владение сетевым менеджером.
    explicit SteamApiClient(QNetworkAccessManager *manager = nullptr);
    ~SteamApiClient();

    QString lastError() const { return m_lastError; }

    // ITwoFactorService/QueryTime → server_time (0 при ошибке)
    quint64 serverTime();

    bool fetchRsaKey(const QString &accountName, SteamRsaKey *key, SteamApiResult *res = 0);
    bool beginAuthSession(const QString &accountName, const QString &encryptedPassword,
                          quint64 encryptionTimestamp, SteamBeginSessionResult *out,
                          SteamApiResult *res = 0);
    bool submitGuardCode(quint64 clientId, quint64 steamId, const QString &code,
                         int codeType, SteamApiResult *res = 0);
    bool pollAuthSession(quint64 clientId, const QByteArray &requestId,
                         SteamPollResult *out, SteamApiResult *res = 0);
    bool generateAccessToken(const QString &refreshToken, quint64 steamId,
                             QString *accessToken, QString *newRefreshToken,
                             SteamApiResult *res = 0);

    // mobileconf: список подтверждений и accept/cancel
    bool getConfirmations(const QByteArray &identitySecret, const QString &deviceId,
                          quint64 steamId, const QString &accessToken,
                          QList<SteamConfirmation> *out, bool *needAuth,
                          QString *errorMessage);
    bool sendConfirmation(const QByteArray &identitySecret, const QString &deviceId,
                          quint64 steamId, const QString &accessToken,
                          const QString &confId, const QString &nonce, bool accept,
                          bool *needAuth, QString *errorMessage);

    // QR-логин: подтверждение/отклонение чужой сессии входа по challenge URL
    static bool parseChallengeUrl(const QString &url, int *version, quint64 *clientId);
    bool getAuthSessionInfo(quint64 clientId, const QString &accessToken,
                            SteamQrSessionInfo *out, SteamApiResult *res = 0);
    bool getAuthSessionsForAccount(const QString &accessToken, QList<quint64> *clientIds,
                                   SteamApiResult *res = 0);
    bool respondToQrLogin(int version, quint64 clientId, quint64 steamId,
                          const QByteArray &sharedSecret, bool confirm,
                          const QString &accessToken, SteamApiResult *res = 0);
    static QByteArray qrLoginSignature(const QByteArray &sharedSecret, quint64 steamId,
                                       int version, quint64 clientId);

    // Привязка нового аутентификатора (ITwoFactorService)
    bool addAuthenticator(quint64 steamId, const QString &deviceId,
                          const QString &accessToken, SteamLinkResult *out,
                          SteamApiResult *res = 0);
    bool finalizeAuthenticator(quint64 steamId, const QByteArray &sharedSecret,
                               const QString &activationCode, quint64 time,
                               const QString &accessToken, bool *wantMore,
                               quint64 *serverTime, SteamApiResult *res = 0);

    static QString encryptPassword(const SteamRsaKey &key, const QString &password);
    static QString confirmationHash(const QByteArray &identitySecret, quint64 time,
                                    const QByteArray &tag);

private:
    SteamApiResult call(const QString &interface, const QString &method, int version,
                        const QByteArray &protoBody, bool isGet,
                        const QString &accessToken, QByteArray *responseBody);

    QNetworkAccessManager *m_nam;
    QString m_lastError;
};

#endif
