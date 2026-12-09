#include "accountmodel.h"

#include "account.h"
#include "accountstorage.h"
#include "base32.h"
#include "totp.h"

#include <QDateTime>
#include <QStandardPaths>
#include <QSettings>
#include <QTimer>
#include <QUrl>

#include <cstdio>

namespace {

QString preferencesPath()
{
    return AccountStorage::storageDir() + QStringLiteral("/preferences.ini");
}

int matchingAccount(const QList<Account*> &accounts, const Account *incoming)
{
    if (incoming->type() == Account::Steam && incoming->steamId()) {
        for (int i = 0; i < accounts.size(); ++i) {
            const Account *current = accounts.at(i);
            if (current->type() == Account::Steam && current->steamId() == incoming->steamId())
                return i;
        }
    }
    for (int i = 0; i < accounts.size(); ++i) {
        const Account *current = accounts.at(i);
        if (current->type() != incoming->type())
            continue;
        if (incoming->type() == Account::Steam) {
            // Без Steam ID различаем записи по секрету, включая безымянные maFile.
            if ((!current->steamId() || !incoming->steamId()) && current->secret() == incoming->secret())
                return i;
        } else if (current->name() == incoming->name() && current->issuer() == incoming->issuer()) {
            return i;
        }
    }
    return -1;
}

}

AccountModel::AccountModel(AccountStorage *storage, QObject *parent)
    : QAbstractListModel(parent)
    , m_storage(storage)
    , m_activeIndex(-1)
    , m_lastImportCount(0)
    , m_revision(0)
{
    m_accounts = m_storage->load();
    for (int i = 0; i < m_accounts.size(); ++i)
        m_accounts.at(i)->setParent(this);
    QSettings preferences(preferencesPath(), QSettings::IniFormat);
    m_activeIndex = preferences.value(QStringLiteral("activeIndex"), -1).toInt();
    if (!activeAccount()) {
        m_activeIndex = m_accounts.isEmpty() ? -1 : 0;
        for (int i = 0; i < m_accounts.size(); ++i) {
            if (m_accounts.at(i)->type() == Account::Steam) {
                m_activeIndex = i;
                break;
            }
        }
    }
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
    case SteamIdRole: return account->steamId() ? QString::number(account->steamId()) : QString();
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
    roles[SteamIdRole] = "steamId";
    return roles;
}

int AccountModel::count() const
{
    return m_accounts.size();
}

void AccountModel::publishAccountChange(int index)
{
    if (index != m_activeIndex) {
        m_activeIndex = index;
        QSettings preferences(preferencesPath(), QSettings::IniFormat);
        preferences.setValue(QStringLiteral("activeIndex"), index);
    }
    ++m_revision;
    emit accountsChanged();
    emit codeChanged();
}

void AccountModel::setActiveIndex(int index)
{
    if (index != m_activeIndex && accountAt(index))
        publishAccountChange(index);
}

QString AccountModel::activeCode() const
{
    const Account *account = activeAccount();
    return account ? account->code() : QString();
}

QString AccountModel::activeName() const
{
    const Account *account = activeAccount();
    return account ? account->name() : QString();
}

int AccountModel::activeTimeLeft() const
{
    const Account *account = activeAccount();
    return account ? account->timeLeft() : 0;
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
    publishAccountChange(m_accounts.size() - 1);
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
    // Подготовить полный аккаунт и сохранить одним commit до изменения модели.
    Account *account = new Account;
    account->setName(name.isEmpty() ? QStringLiteral("Steam") : name);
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
    QList<Account*> pending = m_accounts;
    const int existing = matchingAccount(pending, account);
    if (existing < 0) {
        pending.append(account);
    } else {
        const Account *old = pending.at(existing);
        if (name.isEmpty() && !old->name().isEmpty())
            account->setName(old->name());
        if (!steamId)
            account->setSteamId(old->steamId());
        if (account->secret() == old->secret()) {
            if (account->identitySecret().isEmpty())
                account->setIdentitySecret(old->identitySecret());
            if (account->deviceId().isEmpty())
                account->setDeviceId(old->deviceId());
            if (accessToken.isEmpty() && refreshToken.isEmpty()) {
                account->setAccessToken(old->accessToken());
                account->setRefreshToken(old->refreshToken());
            }
        }
        pending[existing] = account;
    }
    if (!saveAccounts(pending)) {
        delete account;
        if (error)
            *error = m_storageError;
        return false;
    }
    account->setParent(this);
    if (existing < 0) {
        const int row = m_accounts.size();
        beginInsertRows(QModelIndex(), row, row);
        m_accounts.append(account);
        endInsertRows();
        publishAccountChange(row);
        emit countChanged();
    } else {
        delete m_accounts.at(existing);
        m_accounts[existing] = account;
        emit dataChanged(index(existing), index(existing));
        publishAccountChange(existing);
    }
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
    const int selected = index < m_activeIndex ? m_activeIndex - 1 : m_activeIndex;
    publishAccountChange(qMin(selected, m_accounts.size() - 1));
    emit countChanged();
}

void AccountModel::tick()
{
    if (!m_accounts.isEmpty()) {
        const QModelIndex first = createIndex(0, 0);
        const QModelIndex last = createIndex(m_accounts.size() - 1, 0);
        emit dataChanged(first, last, QVector<int>() << CodeRole << TimeLeftRole);
    }
    emit codeChanged();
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
    const Account *account = activeAccount();
    if (!account || account->type() != Account::Steam)
        return QString();
    return QStringLiteral("otpauth://totp/Steam:%1?secret=%2&period=30&digits=5&issuer=Steam&encoder=steam")
            .arg(QString::fromUtf8(QUrl::toPercentEncoding(account->name())), base32Encode(account->secret()));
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
        const int existing = matchingAccount(pending, incoming);
        if (existing >= 0) {
            if (!incoming->steamId())
                incoming->setSteamId(pending.at(existing)->steamId());
            copyFields(incoming, pending.at(existing));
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
        endResetModel();
        publishAccountChange(qMax(0, m_activeIndex));
        emit countChanged();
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
