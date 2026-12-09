#ifndef STEAMAUTHMANAGER_H
#define STEAMAUTHMANAGER_H

#include <QAbstractListModel>
#include <QObject>
#include <QString>
#include <QThread>

#include "steamapi.h"

class Account;
class AccountModel;

class ConfirmationModel : public QAbstractListModel
{
    Q_OBJECT

public:
    enum Role {
        HeadlineRole = Qt::UserRole + 1,
        SummaryRole,
        CreationTimeRole,
        TypeRole
    };

    explicit ConfirmationModel(QObject *parent = 0);

    int rowCount(const QModelIndex &parent = QModelIndex()) const;
    QVariant data(const QModelIndex &index, int role) const;
    QHash<int, QByteArray> roleNames() const;

    void setItems(const QList<SteamConfirmation> &items);
    SteamConfirmation at(int row) const;

private:
    QList<SteamConfirmation> m_items;
};

class SessionModel : public QAbstractListModel
{
    Q_OBJECT

public:
    enum Role {
        ClientIdRole = Qt::UserRole + 1,
        DeviceNameRole,
        IpRole,
        GeoRole
    };

    explicit SessionModel(QObject *parent = 0);

    int rowCount(const QModelIndex &parent = QModelIndex()) const;
    QVariant data(const QModelIndex &index, int role) const;
    QHash<int, QByteArray> roleNames() const;

    void setItems(const QList<SteamSession> &items);
    int versionForClient(quint64 clientId) const;

private:
    QList<SteamSession> m_items;
};

// Фасад для QML: вся сеть выполняется в worker-потоке.
class SteamAuthManager : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString error READ error NOTIFY errorChanged)
    Q_PROPERTY(bool hasAccount READ hasAccount NOTIFY accountChanged)
    Q_PROPERTY(QString accountName READ accountName NOTIFY accountChanged)
    Q_PROPERTY(bool loggedIn READ loggedIn NOTIFY accountChanged)
    Q_PROPERTY(QAbstractListModel *confirmationsModel READ confirmationsModel CONSTANT)
    Q_PROPERTY(QAbstractListModel *sessionsModel READ sessionsModel CONSTANT)
    Q_PROPERTY(int sessionCount READ sessionCount NOTIFY sessionsUpdated)

public:
    explicit SteamAuthManager(AccountModel *accounts, QObject *parent = 0);
    ~SteamAuthManager();

    bool busy() const { return m_busy; }
    QString error() const { return m_error; }
    bool hasAccount() const;
    QString accountName() const;
    bool loggedIn() const;
    QAbstractListModel *confirmationsModel() { return &m_model; }
    QAbstractListModel *sessionsModel() { return &m_sessionsModel; }
    int sessionCount() const { return m_sessionsModel.rowCount(); }

    Q_INVOKABLE void respondToSession(const QString &clientId, bool confirm);

    Q_INVOKABLE void login(const QString &password);
    Q_INVOKABLE void fetchConfirmations();
    Q_INVOKABLE void respond(int row, bool accept);

    Q_INVOKABLE bool isQrChallenge(const QString &url) const;
    Q_INVOKABLE void fetchQrSessionInfo(const QString &url);
    Q_INVOKABLE void respondQrLogin(const QString &url, bool accept);

    Q_INVOKABLE void startSetup();
    Q_INVOKABLE void finalizeSetup(const QString &smsCode);

signals:
    void busyChanged();
    void errorChanged();
    void accountChanged();
    void loginSucceeded();
    void loginFailed(const QString &error);
    void confirmationsReady();
    void confirmationsFailed(const QString &error);
    void sessionsUpdated();
    void sessionResponded(bool ok, bool confirmed, const QString &error);
    void needLogin();
    void qrSessionInfoReady(const QString &details);
    void qrSessionInfoFailed(const QString &error);
    void qrLoginResponded(bool ok, const QString &error);
    void setupSmsSent(const QString &phoneHint);
    void setupFailed(const QString &error);
    void setupCompleted(const QString &revocationCode);

private slots:
    void onLoginFinished(bool ok, quint64 steamId, const QString &accessToken,
                         const QString &refreshToken, const QString &error, quint64 revision);
    void onConfirmationsFetched(bool ok, bool needAuth, const QString &error,
                                const QList<SteamConfirmation> &items, quint64 revision);
    void onSessionsFetched(const QList<SteamSession> &sessions, quint64 revision);
    void onRespondFinished(bool ok, bool needAuth, const QString &error, quint64 revision);
    void onTokensRefreshed(const QString &accessToken, const QString &refreshToken, quint64 revision);
    void onQrInfo(bool ok, bool needAuth, const QString &ip, const QString &geo,
                  const QString &device, const QString &error, quint64 revision);
    void onQrResponded(bool ok, bool needAuth, const QString &error, quint64 revision);
    void onSetupStarted(bool ok, const QString &payloadJson, const QString &error, quint64 revision);
    void onSetupFinalized(bool ok, const QString &payloadJson, const QString &error, quint64 revision);

    void onSessionResponded(bool ok, bool confirmed, const QString &error, quint64 revision);

private:
    bool acceptsResult(quint64 revision, bool finishesRequest);
    void setBusy(bool busy);
    void setError(const QString &error);
    Account *steamAccount() const;

    AccountModel *m_accounts;
    ConfirmationModel m_model;
    SessionModel m_sessionsModel;
    QThread m_workerThread;
    QObject *m_worker;
    bool m_busy;
    quint64 m_requestRevision;
    QString m_error;
};

#endif
