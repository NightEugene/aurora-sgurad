#ifndef ACCOUNTSTORAGE_H
#define ACCOUNTSTORAGE_H

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QtCrypto>

class Account;
class KeystoreHandler;

class AccountStorage : public QObject
{
    Q_OBJECT

public:
    explicit AccountStorage(QObject *parent = 0);
    ~AccountStorage();

    QList<Account*> load();
    bool save(const QList<Account*> &accounts);

    QByteArray readMafile(const QString &path, QString *error = 0) const;
    bool parseMafile(const QByteArray &data, QString *accountName, QByteArray *sharedSecret,
                     QString *identitySecret, QString *deviceId, QString *error = 0) const;
    // Доп. поля steamguard-cli maFile: steam_id, access_token, refresh_token.
    bool parseMafileSession(const QByteArray &data, quint64 *steamId,
                            QString *accessToken, QString *refreshToken) const;
    QString mafileAccountName(const QByteArray &data) const;

    static bool isMafileEncrypted(const QByteArray &data);
    static bool mafileEncryptionParams(const QString &mafilePath, QByteArray *saltB64,
                                       QByteArray *ivB64, QString *error = 0);
    static bool decryptMafile(const QByteArray &cipherB64, const QString &password,
                              const QByteArray &saltB64, const QByteArray &ivB64,
                              QByteArray *plain, QString *error = 0);

    static QString storageDir();
    // Переносит данные из AppConfigLocation в сохраняемый APM каталог org.app.
    static void migrateLegacyDir();

    // Текст ошибки хранилища (ключ/accounts.dat), пусто если всё ок.
    QString errorString() const { return m_error; }

    // v2: AES-256-CBC + HMAC-SHA256; отдельные ключи из PBKDF2-HMAC-SHA256.
    // MAC покрывает все поля конверта. Чтение legacy v1 (SHA1 без MAC) сохранено.
    static bool exportBackup(const QString &path, const QString &password,
                             const QList<Account*> &accounts, QString *error = 0);
    static bool importBackup(const QString &path, const QString &password,
                             QList<Account*> *accounts, QString *error = 0);

    // Проверяет шифрование/расшифрование выбранным ключом без вывода секретов.
    bool selfTest();

private:
    bool ensureKey();
    bool ensureTokenKey(bool allowCreate);

    QByteArray encrypt(const QByteArray &plain) const;
    QByteArray decrypt(const QByteArray &iv, const QByteArray &cipher) const;
    static QByteArray serializeAccounts(const QList<Account*> &accounts);
    static QList<Account*> parseAccounts(const QByteArray &json, bool *ok);
    static QByteArray aesCrypt(QCA::Direction dir, const QCA::SymmetricKey &key,
                               const QByteArray &ivBytes, const QByteArray &input,
                               const QString &provider);
    QCA::SymmetricKey m_tokenKey;
    bool m_ready;
    KeystoreHandler *m_handler;
    QCA::KeyStoreManager *m_keyStoreManager;
    QCA::KeyStore *m_keyStore;
    QString m_entryName;
    QString m_error;
};

#endif
