#include "accountmodel.h"

#include "account.h"
#include "accountstorage.h"
#include "base32.h"
#include "totp.h"

#include <QDateTime>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>

#include <cstdio>

AccountModel::AccountModel(AccountStorage *storage, QObject *parent)
    : QAbstractListModel(parent)
    , m_storage(storage)
    , m_coverIndex(0)
    , m_lastImportCount(0)
    , m_revision(0)
{
    m_accounts = m_storage->load();
    for (int i = 0; i < m_accounts.size(); ++i)
        m_accounts.at(i)->setParent(this);
    setStorageError(m_storage->errorString());

    QTimer *timer = new QTimer(this);
    timer->setInterval(1000);
    connect(timer, &QTimer::timeout, this, &AccountModel::tick);
    timer->start();
}

int AccountModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid())
        return 0;
    return m_accounts.size();
}

QVariant AccountModel::data(const QModelIndex &index, int role) const
{
    if (index.row() < 0 || index.row() >= m_accounts.size())
        return QVariant();
    Account *account = m_accounts.at(index.row());
    switch (role) {
    case NameRole: return account->name();
    case IssuerRole: return account->issuer();
    case CodeRole: return account->code();
    case TimeLeftRole: return account->timeLeft();
    case TypeRole: return account->typeString();
    }
    return QVariant();
}

QHash<int, QByteArray> AccountModel::roleNames() const
{
    QHash<int, QByteArray> roles;
    roles[NameRole] = "name";
    roles[IssuerRole] = "issuer";
    roles[CodeRole] = "code";
    roles[TimeLeftRole] = "timeLeft";
    roles[TypeRole] = "type";
    return roles;
}

int AccountModel::count() const
{
    return m_accounts.size();
}

void AccountModel::setCoverIndex(int index)
{
    if (m_accounts.isEmpty())
        index = 0;
    else
        index = index % m_accounts.size();
    if (m_coverIndex == index)
        return;
    m_coverIndex = index;
    emit coverIndexChanged();
    emit coverChanged();
}

QString AccountModel::coverCode() const
{
    if (m_coverIndex < 0 || m_coverIndex >= m_accounts.size())
        return QStringLiteral("---");
    return m_accounts.at(m_coverIndex)->code();
}

QString AccountModel::coverName() const
{
    if (m_coverIndex < 0 || m_coverIndex >= m_accounts.size())
        return QString();
    return m_accounts.at(m_coverIndex)->name();
}

bool AccountModel::addAccountRaw(const QString &name, const QString &issuer,
                                 const QByteArray &secret, bool steam)
{
    Account *account = new Account;
    account->setName(name);
    account->setIssuer(issuer);
    account->setType(steam ? Account::Steam : Account::Generic);
    account->setSecret(secret);

    QList<Account*> pending = m_accounts;
    pending.append(account);
    if (!saveAccounts(pending)) {
        delete account;
        return false;
    }
    account->setParent(this);
    beginInsertRows(QModelIndex(), m_accounts.size(), m_accounts.size());
    m_accounts.append(account);
    endInsertRows();
    emit countChanged();
    if (m_accounts.size() == 1)
        emit coverChanged();
    ++m_revision;
    emit accountsChanged();
    return true;
}

bool AccountModel::addAccount(const QString &name, const QString &issuer,
                              const QString &secret, bool steam, QString *error)
{
    bool ok = false;
    const QByteArray decoded = steam
        ? QByteArray::fromBase64(secret.toUtf8(), QByteArray::OmitTrailingEquals)
        : base32Decode(secret, &ok);
    // Steam-секрет — строго 20 байт (HMAC-SHA1 ключ).
    if (steam)
        ok = decoded.size() == 20;
    if (!ok || decoded.isEmpty()) {
        if (error)
            *error = QStringLiteral("Неверный секрет (%1)").arg(steam ? QStringLiteral("base64") : QStringLiteral("base32"));
        return false;
    }
    return addAccountRaw(name, issuer, decoded, steam);
}

QString AccountModel::importMafileFromPath(const QString &path)
{
    QString error;
    QString p = path;
    if (p.startsWith(QStringLiteral("file://")))
        p = p.mid(7);
    if (importMafileJson(QString::fromUtf8(m_storage->readMafile(p, &error)), &error))
        return QString();
    return error;
}

QString AccountModel::importMafileFromJson(const QString &json)
{
    QString error;
    if (importMafileJson(json, &error))
        return QString();
    return error;
}

bool AccountModel::importMafileJson(const QString &json, QString *error)
{
    QString name;
    QByteArray secret;
    if (json.isEmpty()) {
        if (error && error->isEmpty())
            *error = QStringLiteral("Пустой JSON");
        return false;
    }
    QString identitySecret, deviceId;
    if (!m_storage->parseMafile(json.toUtf8(), &name, &secret, &identitySecret, &deviceId, error))
        return false;
    if (name.isEmpty())
        name = QStringLiteral("Steam");
    // Подготовить полный аккаунт и сохранить одним commit до изменения модели.
    Account *account = new Account;
    account->setName(name);
    account->setIssuer(QStringLiteral("Steam"));
    account->setType(Account::Steam);
    account->setSecret(secret);
    account->setIdentitySecret(QByteArray::fromBase64(identitySecret.toUtf8()));
    account->setDeviceId(deviceId);
    quint64 steamId = 0;
    QString accessToken, refreshToken;
    if (m_storage->parseMafileSession(json.toUtf8(), &steamId, &accessToken, &refreshToken)) {
        account->setSteamId(steamId);
        account->setAccessToken(accessToken);
        account->setRefreshToken(refreshToken);
    }
    if (!saveAccounts({ account })) {
        delete account;
        if (error)
            *error = m_storageError;
        return false;
    }
    beginResetModel();
    qDeleteAll(m_accounts);
    m_accounts = { account };
    account->setParent(this);
    m_coverIndex = 0;
    ++m_revision;
    endResetModel();
    emit countChanged();
    emit coverIndexChanged();
    emit coverChanged();
    emit accountsChanged();
    return true;
}

QString AccountModel::mafileInfo(const QString &jsonOrPath, bool isPath) const
{
    QString error;
    QByteArray data = jsonOrPath.toUtf8();
    if (isPath) {
        QString p = jsonOrPath;
        if (p.startsWith(QStringLiteral("file://")))
            p = p.mid(7);
        data = m_storage->readMafile(p, &error);
    }
    if (data.isEmpty())
        return QString();
    return m_storage->mafileAccountName(data);
}

bool AccountModel::isMafileEncrypted(const QString &jsonOrPath, bool isPath) const
{
    QString error;
    QByteArray data = jsonOrPath.toUtf8();
    if (isPath) {
        QString p = jsonOrPath;
        if (p.startsWith(QStringLiteral("file://")))
            p = p.mid(7);
        data = m_storage->readMafile(p, &error);
    }
    return AccountStorage::isMafileEncrypted(data);
}

QString AccountModel::decryptMafileToJson(const QString &path, const QString &password) const
{
    QString error;
    QString p = path;
    if (p.startsWith(QStringLiteral("file://")))
        p = p.mid(7);
    const QByteArray data = m_storage->readMafile(p, &error);
    if (data.isEmpty())
        return QString();

    QByteArray saltB64, ivB64;
    if (!AccountStorage::mafileEncryptionParams(p, &saltB64, &ivB64, &error)) {
        std::fprintf(stderr, "sguard: %s\n", error.toUtf8().constData());
        return QString();
    }
    QByteArray plain;
    if (!AccountStorage::decryptMafile(data.trimmed(), password, saltB64, ivB64,
                                       &plain, &error)) {
        std::fprintf(stderr, "sguard: %s\n", error.toUtf8().constData());
        return QString();
    }
    return QString::fromUtf8(plain);
}

void AccountModel::removeAt(int index)
{
    if (index < 0 || index >= m_accounts.size())
        return;
    QList<Account*> pending = m_accounts;
    pending.removeAt(index);
    if (!saveAccounts(pending))
        return;
    beginRemoveRows(QModelIndex(), index, index);
    delete m_accounts.takeAt(index);
    endRemoveRows();
    if (m_coverIndex >= m_accounts.size())
        setCoverIndex(0);
    emit countChanged();
    emit coverChanged();
    ++m_revision;
    emit accountsChanged();
}

void AccountModel::tick()
{
    if (!m_accounts.isEmpty()) {
        const QModelIndex first = createIndex(0, 0);
        const QModelIndex last = createIndex(m_accounts.size() - 1, 0);
        emit dataChanged(first, last, QVector<int>() << CodeRole << TimeLeftRole);
    }
    emit coverChanged();
}

Account *AccountModel::accountAt(int index) const
{
    if (index < 0 || index >= m_accounts.size())
        return 0;
    return m_accounts.at(index);
}

bool AccountModel::saveSession()
{
    return save();
}

QString AccountModel::steamExportUrl() const
{
    for (int i = 0; i < m_accounts.size(); ++i) {
        const Account *account = m_accounts.at(i);
        if (account->type() == Account::Steam) {
            return QStringLiteral("otpauth://totp/Steam:%1?secret=%2&period=30&digits=5&issuer=Steam&encoder=steam")
                    .arg(QString::fromUtf8(QUrl::toPercentEncoding(account->name())),
                         base32Encode(account->secret()));
        }
    }
    return QString();
}

void AccountModel::setStorageError(const QString &error)
{
    if (m_storageError == error)
        return;
    m_storageError = error;
    emit storageErrorChanged();
}

void AccountModel::setBackupError(const QString &error)
{
    if (m_backupError == error)
        return;
    m_backupError = error;
    emit backupErrorChanged();
}

QString AccountModel::defaultBackupPath() const
{
    const QString stamp = QDateTime::currentDateTime()
            .toString(QStringLiteral("yyyyMMdd-hhmmss"));
    return QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation)
            + QStringLiteral("/sguard-backup-") + stamp + QStringLiteral(".sgb");
}

bool AccountModel::exportBackup(const QString &filePath, const QString &password)
{
    if (m_accounts.isEmpty() && !m_storageError.isEmpty()) {
        setBackupError(m_storageError);
        return false;
    }
    QString p = filePath;
    if (p.startsWith(QStringLiteral("file://")))
        p = p.mid(7);
    QString error;
    const bool ok = AccountStorage::exportBackup(p, password, m_accounts, &error);
    setBackupError(error);
    return ok;
}

bool AccountModel::importBackup(const QString &filePath, const QString &password)
{
    QString p = filePath;
    if (p.startsWith(QStringLiteral("file://")))
        p = p.mid(7);

    QList<Account*> imported;
    QString error;
    if (!AccountStorage::importBackup(p, password, &imported, &error)) {
        setBackupError(error);
        return false;
    }

    auto copyFields = [](const Account *from, Account *to) {
        to->setName(from->name());
        to->setIssuer(from->issuer());
        to->setType(from->type());
        to->setSecret(from->secret());
        to->setSteamId(from->steamId());
        to->setDeviceId(from->deviceId());
        to->setIdentitySecret(from->identitySecret());
        to->setAccessToken(from->accessToken());
        to->setRefreshToken(from->refreshToken());
    };
    QList<Account*> pending;
    for (const Account *current : m_accounts) {
        Account *copy = new Account;
        copyFields(current, copy);
        pending.append(copy);
    }
    const int changed = imported.size();
    for (Account *incoming : imported) {
        Account *existing = 0;
        for (Account *current : pending) {
            if (current->name() == incoming->name() && current->steamId() == incoming->steamId()) {
                existing = current;
                break;
            }
        }
        if (existing) {
            copyFields(incoming, existing);
            delete incoming;
        } else {
            pending.append(incoming);
        }
    }
    if (changed > 0 && !saveAccounts(pending)) {
        qDeleteAll(pending);
        setBackupError(m_storageError);
        return false;
    }
    if (changed > 0) {
        beginResetModel();
        qDeleteAll(m_accounts);
        m_accounts = pending;
        for (Account *account : m_accounts)
            account->setParent(this);
        ++m_revision;
        endResetModel();
        emit countChanged();
        emit coverChanged();
        emit accountsChanged();
    } else {
        qDeleteAll(pending);
    }
    m_lastImportCount = changed;
    emit lastImportCountChanged();
    setBackupError(QString());
    return true;
}

bool AccountModel::save()
{
    return saveAccounts(m_accounts);
}

bool AccountModel::saveAccounts(const QList<Account*> &accounts)
{
    if (!m_storage->save(accounts)) {
        setStorageError(m_storage->errorString().isEmpty()
                        ? QStringLiteral("Не удалось сохранить аккаунты")
                        : m_storage->errorString());
        return false;
    }
    setStorageError(QString());
    return true;
}
