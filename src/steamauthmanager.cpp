#include "steamauthmanager.h"

#include "account.h"
#include "accountmodel.h"
#include "totp.h"

#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QThread>
#include <QUuid>

// Снимок данных аккаунта для worker-потока (Account живёт в GUI-потоке).
struct AccountSnapshot
{
    QString name;
    QByteArray sharedSecret;
    QByteArray identitySecret;
    QString deviceId;
    quint64 steamId;
    QString accessToken;
    QString refreshToken;
    quint64 revision;
};

class SteamAuthManager;

Q_DECLARE_METATYPE(AccountSnapshot)

class SteamAuthWorker : public QObject
{
    Q_OBJECT

public:
    explicit SteamAuthWorker(QObject *parent = 0)
        : QObject(parent)
        , m_setupInProgress(false)
        , m_pendingSteamId(0)
        , m_pendingServerTime(0)
        , m_pendingRevision(0)
    {
    }

public slots:
    void doLogin(const QString &password, const AccountSnapshot &account)
    {
        SteamApiClient api;
        QString error;

        SteamRsaKey rsa;
        SteamApiResult res;
        if (!api.fetchRsaKey(account.name, &rsa, &res)) {
            emit loginFinished(false, 0, QString(), QString(),
                               describeError(res, api.lastError()), account.revision);
            return;
        }

        const QString encrypted = SteamApiClient::encryptPassword(rsa, password);
        if (encrypted.isEmpty()) {
            emit loginFinished(false, 0, QString(), QString(),
                               QStringLiteral("Не удалось зашифровать пароль (RSA)"), account.revision);
            return;
        }

        SteamBeginSessionResult session;
        if (!api.beginAuthSession(account.name, encrypted, rsa.timestamp, &session, &res)) {
            emit loginFinished(false, 0, QString(), QString(),
                               session.extendedError.isEmpty()
                               ? describeError(res, api.lastError())
                               : session.extendedError, account.revision);
            return;
        }

        // Требуется ли код подтверждения (DeviceCode = 3).
        bool needDeviceCode = false;
        for (int i = 0; i < session.allowedConfirmations.size(); ++i) {
            if (session.allowedConfirmations.at(i).type == 3)
                needDeviceCode = true;
        }
        if (needDeviceCode) {
            const QString code = Totp::generateSteam(account.sharedSecret);
            if (!api.submitGuardCode(session.clientId, session.steamId, code, 3, &res)) {
                emit loginFinished(false, 0, QString(), QString(),
                                   describeError(res, api.lastError()), account.revision);
                return;
            }
        }

        // Опрашиваем до получения токенов (макс. ~60 с).
        QString refreshToken, accessToken;
        for (int attempt = 0; attempt < 12; ++attempt) {
            SteamPollResult poll;
            if (!api.pollAuthSession(session.clientId, session.requestId, &poll, &res)) {
                emit loginFinished(false, 0, QString(), QString(),
                                   describeError(res, api.lastError()), account.revision);
                return;
            }
            if (!poll.refreshToken.isEmpty()) {
                refreshToken = poll.refreshToken;
                accessToken = poll.accessToken;
                break;
            }
            QThread::msleep((unsigned long)(qBound(1.0f, session.interval, 10.0f) * 1000));
        }
        if (refreshToken.isEmpty()) {
            emit loginFinished(false, 0, QString(), QString(),
                               QStringLiteral("Сессия входа истекла, повторите"), account.revision);
            return;
        }

        const quint64 steamId = session.steamId;
        if (accessToken.isEmpty()) {
            QString newRefresh;
            if (!api.generateAccessToken(refreshToken, steamId, &accessToken, &newRefresh, &res)) {
                emit loginFinished(false, 0, QString(), QString(),
                                   describeError(res, api.lastError()), account.revision);
                return;
            }
            if (!newRefresh.isEmpty())
                refreshToken = newRefresh;
        }
        emit loginFinished(true, steamId, accessToken, refreshToken, QString(), account.revision);
    }

    // Возвращает свежий access token: при needauth обновляет через refresh_token
    // и сообщает новые токены в GUI-поток сигналом tokensRefreshed.
    QString refreshedAccessToken(SteamApiClient *api, const AccountSnapshot &account,
                                 bool *needAuth)
    {
        QString accessToken = account.accessToken;
        QString newRefresh;
        SteamApiResult res;
        if (api->generateAccessToken(account.refreshToken, account.steamId,
                                     &accessToken, &newRefresh, &res)) {
            qWarning("token refresh ok (new refresh token: %d)", !newRefresh.isEmpty());
            emit tokensRefreshed(accessToken,
                                 newRefresh.isEmpty() ? account.refreshToken : newRefresh, account.revision);
            *needAuth = false;
            return accessToken;
        }
        qWarning("token refresh failed: http_ok=%d eresult=%d %s", res.ok, res.eresult,
                 res.errorMessage.toUtf8().constData());
        // Просим перелогиниться только когда сервер отверг refresh-токен
        // (HTTP ok, но eresult != 1). Сетевая ошибка — не повод для логина.
        *needAuth = res.ok;
        return QString();
    }

    void doFetch(const AccountSnapshot &account)
    {
        SteamApiClient api;
        QString accessToken = account.accessToken;
        QList<SteamConfirmation> items;
        bool needAuth = false;
        QString error;

        bool ok = api.getConfirmations(account.identitySecret, account.deviceId,
                                       account.steamId, accessToken, &items, &needAuth, &error);
        // mobileconf флакует: "Invalid authenticator", ложный needauth (cookie
        // привязан к IP и ломается при смене сети), сетевые сбои. Ретраим;
        // в логин выкидываем только если сервер отверг refresh-токен.
        bool refreshRejected = false;
        for (int attempt = 0; !ok && attempt < 6 && !refreshRejected; ++attempt) {
            QThread::msleep(700 * (attempt + 1));
            if (needAuth) {
                qWarning("getlist needauth, attempt %d", attempt);
                if (account.refreshToken.isEmpty()) {
                    refreshRejected = true;
                    break;
                }
                accessToken = refreshedAccessToken(&api, account, &needAuth);
                if (needAuth) {
                    refreshRejected = true;
                    break;
                }
                QThread::msleep(1500);
            }
            items.clear();
            error.clear();
            needAuth = false;
            ok = api.getConfirmations(account.identitySecret, account.deviceId,
                                      account.steamId, accessToken, &items, &needAuth, &error);
        }
        if (!ok) {
            if (!refreshRejected)
                error = QStringLiteral("Не удалось загрузить (сервер Steam нестабилен). Потяните вниз ещё раз.");
            emit confirmationsFetched(false, refreshRejected,
                                      error.isEmpty() ? api.lastError() : error,
                                      QList<SteamConfirmation>(), account.revision);
            return;
        }
        emit confirmationsFetched(true, false, QString(), items, account.revision);
        fetchSessions(&api, accessToken, account.revision);
    }

    void fetchSessions(SteamApiClient *api, const QString &accessToken, quint64 revision)
    {
        QList<quint64> clientIds;
        SteamApiResult res;
        QList<SteamSession> sessions;
        if (api->getAuthSessionsForAccount(accessToken, &clientIds, &res)) {
            for (int i = 0; i < clientIds.size(); ++i) {
                SteamSession session;
                session.clientId = clientIds.at(i);
                SteamApiResult infoRes;
                if (!api->getAuthSessionInfo(session.clientId, accessToken,
                                             &session.info, &infoRes))
                    qWarning("getAuthSessionInfo failed: eresult=%d", infoRes.eresult);
                sessions.append(session);
            }
        } else {
            qWarning("getAuthSessionsForAccount failed: eresult=%d", res.eresult);
        }
        emit sessionsFetched(sessions, revision);
    }

    void doRespondToSession(const AccountSnapshot &account, quint64 clientId, bool confirm)
    {
        SteamApiClient api;
        SteamApiResult res;
        QString accessToken = account.accessToken;
        bool needAuth = false;
        bool ok = api.respondToQrLogin(1, clientId, account.steamId,
                                       account.sharedSecret, confirm, accessToken, &res);
        if (!ok && res.unauthorized && !account.refreshToken.isEmpty()) {
            accessToken = refreshedAccessToken(&api, account, &needAuth);
            if (!needAuth)
                ok = api.respondToQrLogin(1, clientId, account.steamId,
                                          account.sharedSecret, confirm, accessToken, &res);
        }
        QString error;
        if (!ok) {
            if (res.eresult == 29)
                error = QStringLiteral("Сессия уже подтверждена или отклонена");
            else if (res.eresult == 27)
                error = QStringLiteral("Сессия истекла");
            else
                error = describeError(res, api.lastError());
        }
        emit respondFinished(ok, needAuth, error, account.revision);
        emit sessionResponded(ok, confirm, error, account.revision);
        if (ok)
            fetchSessions(&api, accessToken, account.revision);
    }

    void doRespond(const AccountSnapshot &account, const QString &confId,
                   const QString &nonce, bool accept)
    {
        SteamApiClient api;
        QString accessToken = account.accessToken;
        bool needAuth = false;
        QString error;
        bool ok = api.sendConfirmation(account.identitySecret, account.deviceId,
                                       account.steamId, accessToken,
                                       confId, nonce, accept, &needAuth, &error);
        if (!ok && needAuth && !account.refreshToken.isEmpty()) {
            accessToken = refreshedAccessToken(&api, account, &needAuth);
            if (!needAuth) {
                needAuth = false;
                ok = api.sendConfirmation(account.identitySecret, account.deviceId,
                                          account.steamId, accessToken,
                                          confId, nonce, accept, &needAuth, &error);
            }
        }
        emit respondFinished(ok, needAuth, ok ? QString()
                             : (error.isEmpty() ? api.lastError() : error), account.revision);
        // Контракт с QML: показывать ошибку и при не-auth сбое.
        emit sessionResponded(ok, accept, ok ? QString()
                              : (error.isEmpty() ? api.lastError() : error), account.revision);
    }

    void doQrInfo(const AccountSnapshot &account, const QString &url)
    {
        int version = 0;
        quint64 clientId = 0;
        if (!SteamApiClient::parseChallengeUrl(url, &version, &clientId)) {
            emit qrInfo(false, QString(), QString(), QString(),
                        QStringLiteral("Это не QR-код входа Steam (s.team)"), account.revision);
            return;
        }
        SteamApiClient api;
        SteamQrSessionInfo info;
        SteamApiResult res;
        QString accessToken = account.accessToken;
        bool ok = api.getAuthSessionInfo(clientId, accessToken, &info, &res);
        if (!ok && res.unauthorized && !account.refreshToken.isEmpty()) {
            bool needAuth = false;
            accessToken = refreshedAccessToken(&api, account, &needAuth);
            if (!needAuth)
                ok = api.getAuthSessionInfo(clientId, accessToken, &info, &res);
        }
        if (!ok) {
            emit qrInfo(false, QString(), QString(), QString(),
                        describeError(res, api.lastError()), account.revision);
            return;
        }
        QStringList geo;
        if (!info.city.isEmpty())
            geo << info.city;
        if (!info.country.isEmpty())
            geo << info.country;
        emit qrInfo(true, info.ip, geo.join(QStringLiteral(", ")), info.deviceName, QString(), account.revision);
    }

    void doQrRespond(const AccountSnapshot &account, const QString &url, bool accept)
    {
        int version = 0;
        quint64 clientId = 0;
        if (!SteamApiClient::parseChallengeUrl(url, &version, &clientId)) {
            emit qrResponded(false, false,
                             QStringLiteral("Это не QR-код входа Steam (s.team)"), account.revision);
            return;
        }
        SteamApiClient api;
        SteamApiResult res;
        QString accessToken = account.accessToken;
        bool needAuth = false;
        bool ok = api.respondToQrLogin(version, clientId, account.steamId,
                                       account.sharedSecret, accept, accessToken, &res);
        if (!ok && res.unauthorized && !account.refreshToken.isEmpty()) {
            accessToken = refreshedAccessToken(&api, account, &needAuth);
            if (!needAuth)
                ok = api.respondToQrLogin(version, clientId, account.steamId,
                                          account.sharedSecret, accept, accessToken, &res);
        }
        QString error;
        if (!ok) {
            if (res.eresult == 29)
                error = QStringLiteral("Сессия уже подтверждена или отклонена");
            else if (res.eresult == 27)
                error = QStringLiteral("Сессия истекла, запросите новый QR-код");
            else
                error = describeError(res, api.lastError());
        }
        emit qrResponded(ok, needAuth, error, account.revision);
    }

    void doStartSetup(const AccountSnapshot &account)
    {
        SteamApiClient api;
        const QString deviceId = QStringLiteral("android:") +
                QUuid::createUuid().toString().mid(1, 36); // без фигурных скобок

        SteamLinkResult link;
        SteamApiResult res;
        if (!api.addAuthenticator(account.steamId, deviceId, account.accessToken, &link, &res)) {
            QString error;
            switch (res.eresult) {
            case 123:
                error = QStringLiteral("К аккаунту не привязан номер телефона. "
                                       "Добавьте его: https://store.steampowered.com/phone/add");
                break;
            case 29:
                error = QStringLiteral("Аутентификатор уже привязан к аккаунту");
                break;
            case 84:
                error = QStringLiteral("Слишком много запросов, подождите несколько часов");
                break;
            case 2:
                error = QStringLiteral("Steam отклонил привязку. Проверьте, что к аккаунту "
                                       "привязан телефон, и повторите позже");
                break;
            default:
                error = describeError(res, api.lastError());
            }
            emit setupStarted(false, QString(), error, account.revision);
            return;
        }

        m_pendingSteamId = account.steamId;
        m_pendingAccessToken = account.accessToken;        m_pendingSharedSecret = link.sharedSecret;
        m_pendingIdentitySecret = link.identitySecret;
        m_pendingRevocationCode = link.revocationCode;
        m_pendingAccountName = link.accountName;
        m_pendingDeviceId = deviceId;
        m_pendingServerTime = link.serverTime;
        m_setupInProgress = true;
        m_pendingRevision = account.revision;

        QJsonObject payload;
        payload.insert(QStringLiteral("phone_hint"), link.phoneNumberHint);
        payload.insert(QStringLiteral("confirm_type"), link.confirmType);
        emit setupStarted(true, QString::fromUtf8(
                              QJsonDocument(payload).toJson(QJsonDocument::Compact)),
                          QString(), account.revision);
    }

    void doFinalizeSetup(const QString &smsCode, quint64 revision)
    {
        if (!m_setupInProgress || m_pendingRevision != revision) {
            emit setupFinalized(false, QString(),
                                QStringLiteral("Сначала начните настройку"), revision);
            return;
        }
        SteamApiClient api;
        quint64 time = m_pendingServerTime;
        bool wantMore = false;
        SteamApiResult res;

        // Steam может потребовать несколько кодов подряд (want_more) —
        // каждый раз генерируем код на новое server_time.
        for (int tries = 0; tries < 30; ++tries) {
            wantMore = false;
            if (!api.finalizeAuthenticator(m_pendingSteamId, m_pendingSharedSecret,
                                           smsCode, time, m_pendingAccessToken,
                                           &wantMore, &time, &res)) {
                QString error;
                if (res.eresult == 89)
                    error = QStringLiteral("Неверный SMS-код");
                else
                    error = describeError(res, api.lastError());
                emit setupFinalized(false, QString(), error, revision);
                return;
            }
            if (!wantMore)
                break;
        }
        if (wantMore) {
            emit setupFinalized(false, QString(),
                                QStringLiteral("Steam не принял коды подтверждения, повторите"), revision);
            return;
        }

        QJsonObject payload;
        payload.insert(QStringLiteral("shared_secret"),
                       QString::fromUtf8(m_pendingSharedSecret.toBase64()));
        payload.insert(QStringLiteral("identity_secret"),
                       QString::fromUtf8(m_pendingIdentitySecret.toBase64()));
        payload.insert(QStringLiteral("revocation_code"), m_pendingRevocationCode);
        payload.insert(QStringLiteral("account_name"), m_pendingAccountName);
        payload.insert(QStringLiteral("device_id"), m_pendingDeviceId);
        payload.insert(QStringLiteral("steam_id"), QString::number(m_pendingSteamId));
        m_setupInProgress = false;
        emit setupFinalized(true, QString::fromUtf8(
                                QJsonDocument(payload).toJson(QJsonDocument::Compact)),
                            QString(), revision);
    }

signals:
    void sessionsFetched(const QList<SteamSession> &sessions, quint64 revision);
    void sessionResponded(bool ok, bool confirmed, const QString &error, quint64 revision);
    void loginFinished(bool ok, quint64 steamId, const QString &accessToken,
                       const QString &refreshToken, const QString &error, quint64 revision);
    void tokensRefreshed(const QString &accessToken, const QString &refreshToken, quint64 revision);
    void setupStarted(bool ok, const QString &payloadJson, const QString &error, quint64 revision);
    void setupFinalized(bool ok, const QString &payloadJson, const QString &error, quint64 revision);
    void qrInfo(bool ok, const QString &ip, const QString &geo,
                const QString &device, const QString &error, quint64 revision);
    void qrResponded(bool ok, bool needAuth, const QString &error, quint64 revision);
    void confirmationsFetched(bool ok, bool needAuth, const QString &error,
                              const QList<SteamConfirmation> &items, quint64 revision);
    void respondFinished(bool ok, bool needAuth, const QString &error, quint64 revision);

private:
    bool m_setupInProgress;
    quint64 m_pendingSteamId;
    QString m_pendingAccessToken;
    QByteArray m_pendingSharedSecret;
    QByteArray m_pendingIdentitySecret;
    QString m_pendingRevocationCode;
    QString m_pendingAccountName;
    QString m_pendingDeviceId;
    quint64 m_pendingServerTime;
    quint64 m_pendingRevision;

    static QString describeError(const SteamApiResult &res, const QString &networkError)
    {
        if (!networkError.isEmpty() && res.eresult == 0)
            return networkError;
        switch (res.eresult) {
        case 5: return QStringLiteral("Неверный пароль");
        case 18: return QStringLiteral("Аккаунт не найден");
        case 84: return QStringLiteral("Слишком много попыток, подождите");
        case 87: return QStringLiteral("Вход временно ограничен (throttle)");
        case 88: return QStringLiteral("Неверный код Steam Guard");
        default:
            if (!res.errorMessage.isEmpty())
                return res.errorMessage;
            return QStringLiteral("Ошибка Steam (eresult=%1)").arg(res.eresult);
        }
    }
};

ConfirmationModel::ConfirmationModel(QObject *parent)
    : QAbstractListModel(parent)
{
}

int ConfirmationModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid())
        return 0;
    return m_items.size();
}

QVariant ConfirmationModel::data(const QModelIndex &index, int role) const
{
    if (index.row() < 0 || index.row() >= m_items.size())
        return QVariant();
    const SteamConfirmation &c = m_items.at(index.row());
    switch (role) {
    case HeadlineRole: return c.headline;
    case SummaryRole: return c.summary.join(QStringLiteral(", "));
    case CreationTimeRole: return c.creationTime;
    case TypeRole: return c.type;
    }
    return QVariant();
}

QHash<int, QByteArray> ConfirmationModel::roleNames() const
{
    QHash<int, QByteArray> roles;
    roles[HeadlineRole] = "headline";
    roles[SummaryRole] = "summary";
    roles[CreationTimeRole] = "creationTime";
    roles[TypeRole] = "confType";
    return roles;
}

void ConfirmationModel::setItems(const QList<SteamConfirmation> &items)
{
    beginResetModel();
    m_items = items;
    endResetModel();
}

SteamConfirmation ConfirmationModel::at(int row) const
{
    if (row < 0 || row >= m_items.size())
        return SteamConfirmation();
    return m_items.at(row);
}

SessionModel::SessionModel(QObject *parent)
    : QAbstractListModel(parent)
{
}

int SessionModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid())
        return 0;
    return m_items.size();
}

QVariant SessionModel::data(const QModelIndex &index, int role) const
{
    if (index.row() < 0 || index.row() >= m_items.size())
        return QVariant();
    const SteamSession &s = m_items.at(index.row());
    switch (role) {
    case ClientIdRole: return QString::number(s.clientId);
    case DeviceNameRole: return s.info.deviceName;
    case IpRole: return s.info.ip;
    case GeoRole: {
        QStringList geo;
        if (!s.info.city.isEmpty())
            geo << s.info.city;
        if (!s.info.country.isEmpty())
            geo << s.info.country;
        return geo.join(QStringLiteral(", "));
    }
    }
    return QVariant();
}

QHash<int, QByteArray> SessionModel::roleNames() const
{
    QHash<int, QByteArray> roles;
    roles[ClientIdRole] = "clientId";
    roles[DeviceNameRole] = "deviceName";
    roles[IpRole] = "ip";
    roles[GeoRole] = "geo";
    return roles;
}

void SessionModel::setItems(const QList<SteamSession> &items)
{
    beginResetModel();
    m_items = items;
    endResetModel();
}

SteamAuthManager::SteamAuthManager(AccountModel *accounts, QObject *parent)
    : QObject(parent)
    , m_accounts(accounts)
    , m_busy(false)
    , m_requestRevision(0)
{
    qRegisterMetaType<AccountSnapshot>("AccountSnapshot");
    qRegisterMetaType<QList<SteamConfirmation> >("QList<SteamConfirmation>");
    qRegisterMetaType<QList<SteamSession> >("QList<SteamSession>");
    m_worker = new SteamAuthWorker;
    m_worker->moveToThread(&m_workerThread);
    connect(m_worker, SIGNAL(loginFinished(bool, quint64, QString, QString, QString, quint64)),
            this, SLOT(onLoginFinished(bool, quint64, QString, QString, QString, quint64)));
    connect(m_worker, SIGNAL(confirmationsFetched(bool, bool, QString, QList<SteamConfirmation>, quint64)),
            this, SLOT(onConfirmationsFetched(bool, bool, QString, QList<SteamConfirmation>, quint64)));
    connect(m_worker, SIGNAL(respondFinished(bool, bool, QString, quint64)),
            this, SLOT(onRespondFinished(bool, bool, QString, quint64)));
    connect(m_worker, SIGNAL(tokensRefreshed(QString, QString, quint64)),
            this, SLOT(onTokensRefreshed(QString, QString, quint64)));
    connect(m_worker, SIGNAL(qrInfo(bool, QString, QString, QString, QString, quint64)),
            this, SLOT(onQrInfo(bool, QString, QString, QString, QString, quint64)));
    connect(m_worker, SIGNAL(qrResponded(bool, bool, QString, quint64)),
            this, SLOT(onQrResponded(bool, bool, QString, quint64)));
    connect(m_worker, SIGNAL(sessionsFetched(QList<SteamSession>, quint64)),
            this, SLOT(onSessionsFetched(QList<SteamSession>, quint64)));
    connect(m_worker, SIGNAL(sessionResponded(bool, bool, QString, quint64)),
            this, SLOT(onSessionResponded(bool, bool, QString, quint64)));
    connect(m_worker, SIGNAL(setupStarted(bool, QString, QString, quint64)),
            this, SLOT(onSetupStarted(bool, QString, QString, quint64)));
    connect(m_worker, SIGNAL(setupFinalized(bool, QString, QString, quint64)),
            this, SLOT(onSetupFinalized(bool, QString, QString, quint64)));
    connect(&m_workerThread, &QThread::finished, m_worker, &QObject::deleteLater);
    m_workerThread.start();
    connect(m_accounts, &AccountModel::accountsChanged, this, [this]() {
        m_model.setItems({});
        m_sessionsModel.setItems({});
        emit sessionsUpdated();
        emit accountChanged();
    });
}

SteamAuthManager::~SteamAuthManager()
{
    m_workerThread.quit();
    m_workerThread.wait();
}

Account *SteamAuthManager::steamAccount() const
{
    for (int i = 0; i < m_accounts->count(); ++i) {
        Account *account = m_accounts->accountAt(i);
        if (account && account->type() == Account::Steam)
            return account;
    }
    return 0;
}

bool SteamAuthManager::hasAccount() const
{
    return steamAccount() != 0;
}

QString SteamAuthManager::accountName() const
{
    Account *account = steamAccount();
    return account ? account->name() : QString();
}

bool SteamAuthManager::loggedIn() const
{
    Account *account = steamAccount();
    return account && !account->refreshToken().isEmpty();
}

void SteamAuthManager::setBusy(bool busy)
{
    if (m_busy == busy)
        return;
    m_busy = busy;
    emit busyChanged();
}

void SteamAuthManager::setError(const QString &error)
{
    if (m_error == error)
        return;
    m_error = error;
    emit errorChanged();
}

static AccountSnapshot snapshotOf(const Account *account, quint64 revision)
{
    AccountSnapshot s;
    s.revision = revision;
    s.name = account->name();
    s.sharedSecret = account->secret();
    s.identitySecret = account->identitySecret();
    s.deviceId = account->deviceId();
    s.steamId = account->steamId();
    s.accessToken = account->accessToken();
    s.refreshToken = account->refreshToken();
    return s;
}

void SteamAuthManager::login(const QString &password)
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    setError(QString());
    QMetaObject::invokeMethod(m_worker, "doLogin", Qt::QueuedConnection,
                              Q_ARG(QString, password),
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())));
}

void SteamAuthManager::fetchConfirmations()
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    if (account->refreshToken().isEmpty()) {
        qWarning("needLogin from fetchConfirmations");
        emit needLogin();
        return;
    }
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    setError(QString());
    QMetaObject::invokeMethod(m_worker, "doFetch", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())));
}

void SteamAuthManager::respond(int row, bool accept)
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    const SteamConfirmation c = m_model.at(row);
    if (c.id.isEmpty())
        return;
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    QMetaObject::invokeMethod(m_worker, "doRespond", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())),
                              Q_ARG(QString, c.id),
                              Q_ARG(QString, c.nonce),
                              Q_ARG(bool, accept));
}

void SteamAuthManager::onLoginFinished(bool ok, quint64 steamId, const QString &accessToken,
                                       const QString &refreshToken, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        emit loginFailed(error);
        return;
    }
    Account *account = steamAccount();
    if (account) {
        const quint64 oldSteamId = account->steamId();
        const QString oldAccessToken = account->accessToken();
        const QString oldRefreshToken = account->refreshToken();
        account->setSteamId(steamId);
        account->setAccessToken(accessToken);
        account->setRefreshToken(refreshToken);
        if (!m_accounts->saveSession()) {
            account->setSteamId(oldSteamId);
            account->setAccessToken(oldAccessToken);
            account->setRefreshToken(oldRefreshToken);
            setError(m_accounts->storageError());
            emit loginFailed(m_accounts->storageError());
            return;
        }
    }
    emit accountChanged();
    emit loginSucceeded();
}

void SteamAuthManager::onConfirmationsFetched(bool ok, bool needAuth,
                                              const QString &error,
                                              const QList<SteamConfirmation> &items, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        if (needAuth) {
            qWarning("needLogin from onConfirmationsFetched");
            emit needLogin();
        }
        emit confirmationsFailed(error);
        return;
    }
    m_model.setItems(items);
    emit confirmationsReady();
}

void SteamAuthManager::onTokensRefreshed(const QString &accessToken, const QString &refreshToken, quint64 revision)
{
    if (!acceptsResult(revision, false))
        return;
    Account *account = steamAccount();
    if (!account)
        return;
    account->setAccessToken(accessToken);
    account->setRefreshToken(refreshToken);
    if (!m_accounts->saveSession())
        setError(m_accounts->storageError());
    emit accountChanged();
}

void SteamAuthManager::onRespondFinished(bool ok, bool needAuth, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        if (needAuth) {
            qWarning("needLogin from onRespondFinished");
            emit needLogin();
        }
        return;
    }
    fetchConfirmations();
}

bool SteamAuthManager::acceptsResult(quint64 revision, bool finishesRequest)
{
    if (revision == m_accounts->revision())
        return true;
    // Завершить только старый запрос, не сбрасывая busy у нового запроса.
    if (finishesRequest && revision == m_requestRevision)
        setBusy(false);
    return false;
}

void SteamAuthManager::onSessionResponded(bool ok, bool confirmed, const QString &error,
                                         quint64 revision)
{
    if (acceptsResult(revision, false))
        emit sessionResponded(ok, confirmed, error);
}

bool SteamAuthManager::isQrChallenge(const QString &url) const
{
    return SteamApiClient::parseChallengeUrl(url, 0, 0);
}

void SteamAuthManager::fetchQrSessionInfo(const QString &url)
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    if (account->refreshToken().isEmpty()) {
        qWarning("needLogin from fetchQrSessionInfo");
        emit needLogin();
        return;
    }
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    QMetaObject::invokeMethod(m_worker, "doQrInfo", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())),
                              Q_ARG(QString, url));
}

void SteamAuthManager::respondQrLogin(const QString &url, bool accept)
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    if (account->refreshToken().isEmpty()) {
        qWarning("needLogin from respondQrLogin");
        emit needLogin();
        return;
    }
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    QMetaObject::invokeMethod(m_worker, "doQrRespond", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())),
                              Q_ARG(QString, url),
                              Q_ARG(bool, accept));
}

void SteamAuthManager::onQrInfo(bool ok, const QString &ip, const QString &geo,
                                const QString &device, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        emit qrSessionInfoFailed(error);
        return;
    }
    QStringList parts;
    if (!ip.isEmpty())
        parts << QStringLiteral("IP: %1").arg(ip);
    if (!geo.isEmpty())
        parts << geo;
    if (!device.isEmpty())
        parts << device;
    emit qrSessionInfoReady(parts.join(QStringLiteral("\n")));
}

void SteamAuthManager::onQrResponded(bool ok, bool needAuth, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        if (needAuth) {
            qWarning("needLogin from onQrResponded");
            emit needLogin();
        }
    }
    emit qrLoginResponded(ok, error);
}

void SteamAuthManager::startSetup()
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    if (account->refreshToken().isEmpty()) {
        qWarning("needLogin from startSetup");
        emit needLogin();
        return;
    }
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    setError(QString());
    QMetaObject::invokeMethod(m_worker, "doStartSetup", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())));
}

void SteamAuthManager::finalizeSetup(const QString &smsCode)
{
    if (m_busy)
        return;
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    setError(QString());
    QMetaObject::invokeMethod(m_worker, "doFinalizeSetup", Qt::QueuedConnection,
                              Q_ARG(QString, smsCode),
                              Q_ARG(quint64, m_requestRevision));
}

void SteamAuthManager::onSessionsFetched(const QList<SteamSession> &sessions, quint64 revision)
{
    if (!acceptsResult(revision, false))
        return;
    m_sessionsModel.setItems(sessions);
    emit sessionsUpdated();
}

void SteamAuthManager::respondToSession(const QString &clientId, bool confirm)
{
    Account *account = steamAccount();
    if (!account || m_busy)
        return;
    bool okNum = false;
    const quint64 id = clientId.toULongLong(&okNum);
    if (!okNum)
        return;
    if (account->refreshToken().isEmpty()) {
        qWarning("needLogin from respondToSession");
        emit needLogin();
        return;
    }
    m_requestRevision = m_accounts->revision();
    setBusy(true);
    QMetaObject::invokeMethod(m_worker, "doRespondToSession", Qt::QueuedConnection,
                              Q_ARG(AccountSnapshot, snapshotOf(account, m_accounts->revision())),
                              Q_ARG(quint64, id),
                              Q_ARG(bool, confirm));
}

void SteamAuthManager::onSetupStarted(bool ok, const QString &payloadJson, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        emit setupFailed(error);
        return;
    }
    const QString hint = QJsonDocument::fromJson(payloadJson.toUtf8())
            .object().value(QStringLiteral("phone_hint")).toString();
    emit setupSmsSent(hint);
}

void SteamAuthManager::onSetupFinalized(bool ok, const QString &payloadJson, const QString &error, quint64 revision)
{
    if (!acceptsResult(revision, true))
        return;
    setBusy(false);
    if (!ok) {
        setError(error);
        emit setupFailed(error);
        return;
    }

    const QJsonObject payload = QJsonDocument::fromJson(payloadJson.toUtf8()).object();
    // Сохраняем токены текущей сессии до замены аккаунта.
    Account *old = steamAccount();
    const quint64 steamId = old ? old->steamId() : 0;
    const QString accessToken = old ? old->accessToken() : QString();
    const QString refreshToken = old ? old->refreshToken() : QString();

    // maFile-совместимый JSON: importMafileFromJson заменяет аккаунт и сохраняет.
    QJsonObject mafile;
    mafile.insert(QStringLiteral("shared_secret"),
                  payload.value(QStringLiteral("shared_secret")));
    mafile.insert(QStringLiteral("identity_secret"),
                  payload.value(QStringLiteral("identity_secret")));
    mafile.insert(QStringLiteral("account_name"),
                  payload.value(QStringLiteral("account_name")));
    mafile.insert(QStringLiteral("device_id"), payload.value(QStringLiteral("device_id")));
    mafile.insert(QStringLiteral("steam_id"), QString::number(
        payload.value(QStringLiteral("steam_id")).toString().toULongLong()
        ? payload.value(QStringLiteral("steam_id")).toString().toULongLong() : steamId));
    QJsonObject tokens;
    tokens.insert(QStringLiteral("access_token"), accessToken);
    tokens.insert(QStringLiteral("refresh_token"), refreshToken);
    mafile.insert(QStringLiteral("tokens"), tokens);
    const QString saveError = m_accounts->importMafileFromJson(QString::fromUtf8(
        QJsonDocument(mafile).toJson(QJsonDocument::Compact)));
    if (!saveError.isEmpty()) {
        setError(saveError);
        emit setupFailed(saveError);
        return;
    }
    emit accountChanged();
    emit setupCompleted(payload.value(QStringLiteral("revocation_code")).toString());
}

#include "steamauthmanager.moc"
