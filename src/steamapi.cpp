#include "steamapi.h"

#include "steamproto.h"
#include "totp.h"

#include <QDateTime>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrlQuery>
#include <QtCrypto>

namespace {

const QString apiBase = QStringLiteral("https://api.steampowered.com");
const QString communityBase = QStringLiteral("https://steamcommunity.com");
const char userAgent[] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                         "AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/118.0.0.0 Safari/537.36";

QByteArray base64UrlSafe(const QByteArray &data)
{
    QByteArray b64 = data.toBase64();
    b64.replace('+', '-').replace('/', '_');
    return b64;
}

}

SteamApiClient::SteamApiClient(QNetworkAccessManager *manager)
    : m_nam(manager ? manager : new QNetworkAccessManager)
{
}

SteamApiClient::~SteamApiClient()
{
    delete m_nam;
}

SteamApiResult SteamApiClient::call(const QString &interface, const QString &method,
                                    int version, const QByteArray &protoBody, bool isGet,
                                    const QString &accessToken, QByteArray *responseBody)
{
    SteamApiResult result;
    m_lastError.clear();

    QUrl url(apiBase + QLatin1Char('/') + interface + QLatin1Char('/') + method
             + QLatin1String("/v") + QString::number(version));
    QUrlQuery urlQuery;

    if (!accessToken.isEmpty())
        urlQuery.addQueryItem(QStringLiteral("access_token"), accessToken);

    QNetworkRequest request;
    QByteArray postData;

    if (isGet) {
        urlQuery.addQueryItem(QStringLiteral("input_protobuf_encoded"),
                              QString::fromLatin1(base64UrlSafe(protoBody)));
        url.setQuery(urlQuery);
        request = QNetworkRequest(url);
    } else {
        // multipart от api.steampowered.com иногда отбрасывается (RemoteHostClosed),
        // urlencoded form тоже принимается (комментарий steamguard-cli webapi.rs).
        url.setQuery(urlQuery);
        request = QNetworkRequest(url);
        request.setHeader(QNetworkRequest::ContentTypeHeader,
                          QStringLiteral("application/x-www-form-urlencoded"));
        // QUrlQuery::toString оставляет '+' и '/' неэкранированными,
        // а сервер трактует '+' как пробел — кодируем вручную.
        postData = QByteArray("input_protobuf_encoded=")
                + QUrl::toPercentEncoding(QString::fromLatin1(protoBody.toBase64()));
    }
    QNetworkReply *reply = isGet ? m_nam->get(request) : m_nam->post(request, postData);
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(30000);
    loop.exec();
    if (!reply->isFinished())
        reply->abort();

    result.eresult = reply->rawHeader("x-eresult").toInt();
    result.errorMessage = QString::fromUtf8(reply->rawHeader("x-error_message"));
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    result.unauthorized = status == 401 || result.eresult == 15 || result.eresult == 21;
    if (reply->error() == QNetworkReply::NoError && status >= 200 && status < 300) {
        *responseBody = reply->readAll();
        result.ok = true;
    } else {
        // errorString() может содержать URL с токеном.
        m_lastError = status ? QStringLiteral("Steam вернул HTTP %1").arg(status)
                             : QStringLiteral("Ошибка сети Steam (%1)").arg(reply->error());
        result.errorMessage = m_lastError;
        qWarning("steamapi %s/%s failed: http=%d eresult=%d",
                 interface.toUtf8().constData(), method.toUtf8().constData(),
                 reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(),
                 result.eresult);
    }
    delete reply;
    return result;
}

quint64 SteamApiClient::serverTime()
{
    ProtoWriter req;
    req.addVarint(1, 0); // sender_time не важен
    QByteArray body;
    const SteamApiResult res = call(QStringLiteral("ITwoFactorService"),
                                    QStringLiteral("QueryTime"), 1,
                                    req.result(), false, QString(), &body);
    if (!res.ok)
        return 0;
    ProtoReader reader(body);
    if (!reader.isValid())
        return 0;
    return reader.varint(1);
}

bool SteamApiClient::fetchRsaKey(const QString &accountName, SteamRsaKey *key, SteamApiResult *res)
{
    ProtoWriter req;
    req.addString(1, accountName);
    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("GetPasswordRSAPublicKey"), 1,
             req.result(), true, QString(), &body);
    if (!r.ok || r.eresult != 1)
        return false;
    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    key->modulusHex = reader.string(1);
    key->exponentHex = reader.string(2);
    key->timestamp = reader.varint(3);
    return !key->modulusHex.isEmpty();
}

bool SteamApiClient::addAuthenticator(quint64 steamId, const QString &deviceId,
                                      const QString &accessToken, SteamLinkResult *out,
                                      SteamApiResult *res)
{
    // CTwoFactor_AddAuthenticator_Request
    ProtoWriter req;
    req.addFixed64(1, steamId);
    req.addVarint(4, 1); // authenticator_type = 1 (мобильный)
    req.addString(5, deviceId);
    req.addString(6, QStringLiteral("1")); // sms_phone_id
    req.addVarint(8, 2); // version=2: разрешает DeviceConfirmation при логине

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("ITwoFactorService"),
             QStringLiteral("AddAuthenticator"), 1,
             req.result(), false, accessToken, &body);
    if (!r.ok || r.eresult != 1)
        return false;

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    out->sharedSecret = reader.bytes(1);
    out->revocationCode = reader.string(3);
    out->serverTime = reader.varint(5);
    out->accountName = reader.string(6);
    out->identitySecret = reader.bytes(8);
    out->status = (int)reader.varint(10);
    out->phoneNumberHint = reader.string(11);
    out->confirmType = (int)reader.varint(12);
    return !out->sharedSecret.isEmpty() && !out->identitySecret.isEmpty();
}

bool SteamApiClient::finalizeAuthenticator(quint64 steamId, const QByteArray &sharedSecret,
                                           const QString &activationCode, quint64 time,
                                           const QString &accessToken, bool *wantMore,
                                           quint64 *serverTime, SteamApiResult *res)
{
    // CTwoFactor_FinalizeAddAuthenticator_Request
    ProtoWriter req;
    req.addFixed64(1, steamId);
    req.addString(2, Totp::generateSteam(sharedSecret, (qint64)time)); // authenticator_code
    req.addVarint(3, time); // authenticator_time
    req.addString(4, activationCode);
    req.addVarint(6, 1); // validate_sms_code = true

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("ITwoFactorService"),
             QStringLiteral("FinalizeAddAuthenticator"), 1,
             req.result(), false, accessToken, &body);
    if (!r.ok || r.eresult != 1)
        return false;

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    if (wantMore)
        *wantMore = reader.boolean(2);
    if (serverTime)
        *serverTime = reader.varint(3);
    return reader.boolean(1) || (wantMore && *wantMore);
}

static QByteArray derLen(int len)
{
    QByteArray out;
    if (len < 128) {
        out.append((char)len);
    } else if (len < 256) {
        out.append((char)0x81).append((char)len);
    } else {
        out.append((char)0x82).append((char)((len >> 8) & 0xFF)).append((char)(len & 0xFF));
    }
    return out;
}

static QByteArray derTlv(char tag, const QByteArray &val)
{
    QByteArray out;
    out.append(tag).append(derLen(val.size())).append(val);
    return out;
}

static QByteArray derInteger(QByteArray be)
{
    int i = 0;
    while (i + 1 < be.size() && be.at(i) == 0)
        ++i;
    be = be.mid(i);
    if (be.isEmpty())
        be = QByteArray(1, 0);
    if ((quint8)be.at(0) & 0x80)
        be.prepend('\0');
    return derTlv(0x02, be);
}

// SubjectPublicKeyInfo для RSA из сырых n/e. RSAPublicKey(n,e).encrypt()
// на устройстве не работает ни в одном провайдере, а PublicKey::fromDER — работает.
static QByteArray rsaSpkiDer(const QByteArray &modulus, const QByteArray &exponent)
{
    const QByteArray algId = derTlv(0x30,
        QByteArray::fromHex(QByteArray("06092a864886f70d010101")) + derTlv(0x05, QByteArray()));
    const QByteArray keySeq = derTlv(0x30, derInteger(modulus) + derInteger(exponent));
    return derTlv(0x30, algId + derTlv(0x03, QByteArray(1, 0) + keySeq));
}

QString SteamApiClient::encryptPassword(const SteamRsaKey &key, const QString &password)
{
    const QByteArray n = QByteArray::fromHex(key.modulusHex.toLatin1());
    const QByteArray e = QByteArray::fromHex(key.exponentHex.toLatin1());
    QCA::ConvertResult cr;
    QCA::PublicKey publicKey = QCA::PublicKey::fromDER(rsaSpkiDer(n, e), &cr);
    if (publicKey.isNull())
        return QString();
    const QCA::SecureArray encrypted = publicKey.encrypt(
        QCA::SecureArray(password.toUtf8()), QCA::EME_PKCS1v15);
    if (encrypted.isEmpty())
        return QString();
    return QString::fromLatin1(encrypted.toByteArray().toBase64());
}

bool SteamApiClient::beginAuthSession(const QString &accountName,
                                      const QString &encryptedPassword,
                                      quint64 encryptionTimestamp,
                                      SteamBeginSessionResult *out, SteamApiResult *res)
{
    // CAuthentication_BeginAuthSessionViaCredentials_Request
    ProtoWriter deviceDetails;
    deviceDetails.addString(1, QStringLiteral("sguard (Aurora OS)")); // device_friendly_name
    deviceDetails.addVarint(2, 3); // k_EAuthTokenPlatformType_MobileApp

    ProtoWriter req;
    req.addString(2, accountName);
    req.addString(3, encryptedPassword);
    req.addVarint(4, encryptionTimestamp);
    req.addVarint(6, 3); // platform_type = MobileApp
    req.addVarint(7, 1); // k_ESessionPersistence_Persistent
    req.addBytes(9, deviceDetails.result());

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("BeginAuthSessionViaCredentials"), 1,
             req.result(), false, QString(), &body);
    if (!r.ok)
        return false;
    if (r.eresult != 1) {
        ProtoReader reader(body);
        if (reader.isValid())
            out->extendedError = reader.string(8);
        return false;
    }

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    out->clientId = reader.varint(1);
    out->requestId = reader.bytes(2);
    out->interval = reader.floatVal(3, 5.0f);
    const QList<ProtoReader> confirmations = reader.messages(4);
    for (int i = 0; i < confirmations.size(); ++i) {
        SteamConfirmationType c;
        c.type = (int)confirmations.at(i).varint(1);
        c.message = confirmations.at(i).string(2);
        out->allowedConfirmations.append(c);
    }
    out->steamId = reader.varint(5);
    out->extendedError = reader.string(8);
    return true;
}

bool SteamApiClient::submitGuardCode(quint64 clientId, quint64 steamId,
                                     const QString &code, int codeType, SteamApiResult *res)
{
    ProtoWriter req;
    req.addVarint(1, clientId);
    req.addFixed64(2, steamId);
    req.addString(3, code);
    req.addVarint(4, (quint64)codeType);

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("UpdateAuthSessionWithSteamGuardCode"), 1,
             req.result(), false, QString(), &body);
    return r.ok && r.eresult == 1;
}

bool SteamApiClient::pollAuthSession(quint64 clientId, const QByteArray &requestId,
                                     SteamPollResult *out, SteamApiResult *res)
{
    ProtoWriter req;
    req.addVarint(1, clientId);
    req.addBytes(2, requestId);

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("PollAuthSessionStatus"), 1,
             req.result(), false, QString(), &body);
    if (!r.ok || r.eresult != 1)
        return false;

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    out->refreshToken = reader.string(3);
    out->accessToken = reader.string(4);
    out->hadRemoteInteraction = reader.boolean(5);
    out->accountName = reader.string(6);
    out->hasData = !out->refreshToken.isEmpty() || !out->accessToken.isEmpty()
            || !out->accountName.isEmpty() || out->hadRemoteInteraction;
    return true;
}

bool SteamApiClient::generateAccessToken(const QString &refreshToken, quint64 steamId,
                                         QString *accessToken, QString *newRefreshToken,
                                         SteamApiResult *res)
{
    ProtoWriter req;
    req.addString(1, refreshToken);
    req.addFixed64(2, steamId);

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("GenerateAccessTokenForApp"), 1,
             req.result(), false, QString(), &body);
    if (!r.ok || r.eresult != 1)
        return false;
    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    if (accessToken)
        *accessToken = reader.string(1);
    if (newRefreshToken)
        *newRefreshToken = reader.string(2);
    return accessToken == 0 || !accessToken->isEmpty();
}

bool SteamApiClient::parseChallengeUrl(const QString &url, int *version, quint64 *clientId)
{
    // Формат: https://s.team/q/<version>/<client_id>
    const QUrl u(url.trimmed());
    if (!u.isValid() || (u.scheme() != QStringLiteral("https") && u.scheme() != QStringLiteral("http"))
            || u.host() != QStringLiteral("s.team"))
        return false;
    const QStringList parts = u.path().split(QLatin1Char('/'), QString::SkipEmptyParts);
    if (parts.size() != 3 || parts.at(0) != QStringLiteral("q"))
        return false;
    bool okV = false, okC = false;
    const int v = parts.at(1).toInt(&okV);
    const quint64 c = parts.at(2).toULongLong(&okC);
    if (!okV || !okC || v < 0 || v > 65535 || c == 0)
        return false;
    if (version)
        *version = v;
    if (clientId)
        *clientId = c;
    return true;
}

bool SteamApiClient::getAuthSessionsForAccount(const QString &accessToken,
                                               QList<quint64> *clientIds,
                                               SteamApiResult *res)
{
    // Пустой CAuthentication_GetAuthSessionsForAccount_Request, GET
    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("GetAuthSessionsForAccount"), 1,
             QByteArray(), true, accessToken, &body);
    if (!r.ok || r.eresult != 1)
        return false;

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    *clientIds = reader.varints(1);
    return true;
}

QByteArray SteamApiClient::qrLoginSignature(const QByteArray &sharedSecret, quint64 steamId,
                                            int version, quint64 clientId)
{
    // HMAC-SHA256(shared_secret, version(u16 LE) || client_id(u64 LE) || steamid(u64 LE))
    QCA::MessageAuthenticationCode mac(QStringLiteral("hmac(sha256)"),
                                       QCA::SymmetricKey(sharedSecret));
    QByteArray data;
    data.append((char)(version & 0xFF)).append((char)((version >> 8) & 0xFF));
    for (int i = 0; i < 8; ++i)
        data.append((char)((clientId >> (i * 8)) & 0xFF));
    for (int i = 0; i < 8; ++i)
        data.append((char)((steamId >> (i * 8)) & 0xFF));
    mac.update(QCA::MemoryRegion(data));
    return mac.final().toByteArray();
}

bool SteamApiClient::getAuthSessionInfo(quint64 clientId, const QString &accessToken,
                                        SteamQrSessionInfo *out, SteamApiResult *res)
{
    ProtoWriter req;
    req.addVarint(1, clientId);

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("GetAuthSessionInfo"), 1,
             req.result(), false, accessToken, &body);
    if (!r.ok || r.eresult != 1)
        return false;

    ProtoReader reader(body);
    if (!reader.isValid())
        return false;
    out->ip = reader.string(1);
    out->geoloc = reader.string(2);
    out->city = reader.string(3);
    out->country = reader.string(5);
    out->platformType = (int)reader.varint(6);
    out->deviceName = reader.string(7);
    out->version = int(reader.varint(8, 1));
    return true;
}

bool SteamApiClient::respondToQrLogin(int version, quint64 clientId, quint64 steamId,
                                      const QByteArray &sharedSecret, bool confirm,
                                      const QString &accessToken, SteamApiResult *res)
{
    // CAuthentication_UpdateAuthSessionWithMobileConfirmation_Request
    ProtoWriter req;
    req.addInt32(1, version);
    req.addVarint(2, clientId);
    req.addFixed64(3, steamId);
    req.addBytes(4, qrLoginSignature(sharedSecret, steamId, version, clientId));
    req.addVarint(5, confirm ? 1 : 0);
    req.addVarint(6, 1); // k_ESessionPersistence_Persistent

    QByteArray body;
    SteamApiResult localRes;
    SteamApiResult &r = res ? *res : localRes;
    r = call(QStringLiteral("IAuthenticationService"),
             QStringLiteral("UpdateAuthSessionWithMobileConfirmation"), 1,
             req.result(), false, accessToken, &body);
    return r.ok && r.eresult == 1;
}

QString SteamApiClient::confirmationHash(const QByteArray &identitySecret, quint64 time,
                                         const QByteArray &tag)
{
    QCA::MessageAuthenticationCode mac(QStringLiteral("hmac(sha1)"),
                                       QCA::SymmetricKey(identitySecret));
    QByteArray data(8, 0);
    for (int i = 7; i >= 0; --i) {
        data[i] = (char)(time & 0xFF);
        time >>= 8;
    }
    mac.update(QCA::MemoryRegion(data));
    mac.update(QCA::MemoryRegion(tag));
    return QString::fromLatin1(mac.final().toByteArray().toBase64());
}

static bool runCommunityGet(QNetworkAccessManager *nam, const QString &path,
                            const QUrlQuery &query, quint64 steamId,
                            const QString &accessToken, QJsonObject *out, bool *needAuth, QString *error)
{
    QUrl url(communityBase + path);
    url.setQuery(query);
    QNetworkRequest request(url);
    request.setRawHeader("User-Agent", userAgent);
    request.setRawHeader("Accept-Language", "en-US,en;q=0.9");
    request.setRawHeader("Origin", "https://steamcommunity.com");
    const QByteArray cookie = QByteArray("dob=; steamid=")
            + QByteArray::number(steamId)
            + "; steamLoginSecure=" + QByteArray::number(steamId)
            + "||" + accessToken.toUtf8();
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setRawHeader("Cookie", cookie);

    QNetworkReply *reply = nam->get(request);
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(30000);
    loop.exec();
    if (!reply->isFinished())
        reply->abort();

    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QUrl redirect = url.resolved(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl());
    bool auth = status == 401 || (status >= 300 && status < 400
            && redirect.host() == url.host() && redirect.path().startsWith(QLatin1String("/login")));
    QString message;
    if (reply->error() != QNetworkReply::NoError || status < 200 || status >= 300) {
        message = status ? QStringLiteral("Steam вернул HTTP %1").arg(status)
                         : QStringLiteral("Ошибка сети Steam (%1)").arg(reply->error());
    } else {
        *out = QJsonDocument::fromJson(reply->readAll()).object();
        auth = out->value(QStringLiteral("needauth")).toBool()
                || out->value(QStringLiteral("needsauth")).toBool();
        if (!out->value(QStringLiteral("success")).toBool() || auth) {
            message = out->value(QStringLiteral("message")).toString();
            if (message.isEmpty())
                message = out->value(QStringLiteral("detail")).toString();
            if (message.isEmpty())
                message = QStringLiteral("Steam вернул ошибку подтверждения или неожиданный ответ");
        }
    }
    if (needAuth)
        *needAuth = auth;
    if (error)
        *error = auth ? QStringLiteral("Steam требует повторной авторизации") : message;
    delete reply;
    return message.isEmpty();
}

static QUrlQuery confQuery(const QByteArray &identitySecret, const QString &deviceId,
                           quint64 steamId, quint64 time, const QByteArray &tag)
{
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("p"), deviceId);
    query.addQueryItem(QStringLiteral("a"), QString::number(steamId));
    // QUrlQuery оставляет буквальный плюс, который form-декодер читает как пробел.
    const QString hash = SteamApiClient::confirmationHash(identitySecret, time, tag);
    query.addQueryItem(QStringLiteral("k"), QString::fromLatin1(QUrl::toPercentEncoding(hash)));
    query.addQueryItem(QStringLiteral("t"), QString::number(time));
    query.addQueryItem(QStringLiteral("m"), QStringLiteral("react"));
    query.addQueryItem(QStringLiteral("tag"), QString::fromUtf8(tag));
    return query;
}

bool SteamApiClient::getConfirmations(const QByteArray &identitySecret,
                                      const QString &deviceId, quint64 steamId,
                                      const QString &accessToken,
                                      QList<SteamConfirmation> *out, bool *needAuth,
                                      QString *errorMessage)
{
    quint64 time = serverTime();
    if (time == 0)
        time = (quint64)QDateTime::currentDateTime().toTime_t();

    QJsonObject root;
    if (!runCommunityGet(m_nam, QStringLiteral("/mobileconf/getlist"),
                         confQuery(identitySecret, deviceId, steamId, time, "conf"),
                         steamId, accessToken, &root, needAuth, errorMessage))
        return false;

    const QJsonArray conf = root.value(QStringLiteral("conf")).toArray();
    for (int i = 0; i < conf.size(); ++i) {
        const QJsonObject obj = conf.at(i).toObject();
        SteamConfirmation c;
        c.id = obj.value(QStringLiteral("id")).toString();
        c.nonce = obj.value(QStringLiteral("nonce")).toString();
        c.creatorId = obj.value(QStringLiteral("creator_id")).toString();
        c.headline = obj.value(QStringLiteral("headline")).toString();
        const QJsonArray summary = obj.value(QStringLiteral("summary")).toArray();
        for (int j = 0; j < summary.size(); ++j)
            c.summary.append(summary.at(j).toString());
        c.type = obj.value(QStringLiteral("type")).toInt();
        c.creationTime = (quint64)obj.value(QStringLiteral("creation_time")).toDouble();
        out->append(c);
    }
    return true;
}

bool SteamApiClient::sendConfirmation(const QByteArray &identitySecret,
                                      const QString &deviceId, quint64 steamId,
                                      const QString &accessToken,
                                      const QString &confId, const QString &nonce, bool accept,
                                      bool *needAuth, QString *errorMessage)
{
    quint64 time = serverTime();
    if (time == 0)
        time = (quint64)QDateTime::currentDateTime().toTime_t();

    const QByteArray operation = accept ? "allow" : "cancel";
    QUrlQuery query = confQuery(identitySecret, deviceId, steamId, time, operation);
    query.addQueryItem(QStringLiteral("op"), QString::fromLatin1(operation));
    query.addQueryItem(QStringLiteral("cid"), confId);
    query.addQueryItem(QStringLiteral("ck"), nonce);

    QJsonObject root;
    return runCommunityGet(m_nam, QStringLiteral("/mobileconf/ajaxop"), query,
                           steamId, accessToken, &root, needAuth, errorMessage);
}
