#ifndef ACCOUNTMODEL_H
#define ACCOUNTMODEL_H

#include <QAbstractListModel>

class Account;
class AccountStorage;

class AccountModel : public QAbstractListModel
{
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)
    Q_PROPERTY(int coverIndex READ coverIndex WRITE setCoverIndex NOTIFY coverIndexChanged)
    Q_PROPERTY(QString coverCode READ coverCode NOTIFY coverChanged)
    Q_PROPERTY(QString coverName READ coverName NOTIFY coverChanged)
    Q_PROPERTY(QString storageError READ storageError NOTIFY storageErrorChanged)
    Q_PROPERTY(QString backupError READ backupError NOTIFY backupErrorChanged)
    Q_PROPERTY(int lastImportCount READ lastImportCount NOTIFY lastImportCountChanged)

public:
    enum Role {
        NameRole = Qt::UserRole + 1,
        IssuerRole,
        CodeRole,
        TimeLeftRole,
        TypeRole
    };

    explicit AccountModel(AccountStorage *storage, QObject *parent = 0);

    int rowCount(const QModelIndex &parent = QModelIndex()) const;
    QVariant data(const QModelIndex &index, int role) const;
    QHash<int, QByteArray> roleNames() const;

    int count() const;
    int coverIndex() const { return m_coverIndex; }
    void setCoverIndex(int index);
    QString coverCode() const;
    QString coverName() const;

    Q_INVOKABLE QString importMafileFromPath(const QString &path);
    Q_INVOKABLE QString importMafileFromJson(const QString &json);
    Q_INVOKABLE QString mafileInfo(const QString &jsonOrPath, bool isPath) const;
    Q_INVOKABLE bool isMafileEncrypted(const QString &jsonOrPath, bool isPath) const;
    Q_INVOKABLE QString decryptMafileToJson(const QString &path, const QString &password) const;
    Q_INVOKABLE void removeAt(int index);

    QString storageError() const { return m_storageError; }
    QString backupError() const { return m_backupError; }
    int lastImportCount() const { return m_lastImportCount; }

    Q_INVOKABLE QString defaultBackupPath() const;
    Q_INVOKABLE bool exportBackup(const QString &filePath, const QString &password);
    Q_INVOKABLE bool importBackup(const QString &filePath, const QString &password);

    Account *accountAt(int index) const;
    bool saveSession();
    quint64 revision() const { return m_revision; }
    Q_INVOKABLE QString steamExportUrl() const;

signals:
    void countChanged();
    void coverIndexChanged();
    void coverChanged();
    void storageErrorChanged();
    void backupErrorChanged();
    void lastImportCountChanged();
    void accountsChanged();

private slots:
    void tick();

private:
    bool save();
    bool saveAccounts(const QList<Account*> &accounts);
    void setStorageError(const QString &error);
    void setBackupError(const QString &error);
    bool addAccount(const QString &name, const QString &issuer,
                    const QString &secret, bool steam, QString *error = 0);
    bool addAccountRaw(const QString &name, const QString &issuer,
                       const QByteArray &secret, bool steam);
    bool importMafileJson(const QString &json, QString *error = 0);

    AccountStorage *m_storage;
    QList<Account*> m_accounts;
    int m_coverIndex;
    QString m_storageError;
    QString m_backupError;
    int m_lastImportCount;
    quint64 m_revision;
};

#endif
