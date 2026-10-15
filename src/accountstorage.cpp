#include "accountstorage.h"

#include "account.h"
#include "keystorehandler.h"

#include <QDir>
#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <cstdio>

namespace {

const QString ksEntryName = QStringLiteral("sguard accounts AES-256 v2");
const QString legacyEntryName = QStringLiteral("sguard aes key");

const int sdaPbkdf2Iterations = 50000;
const int sdaKeySize = 32;

// QCA::PBKDF2 в 2.3 падает (segfault) — PBKDF2-HMAC-SHA1 реализован вручную.
QByteArray pbkdf2(const QByteArray &password, const QByteArray &salt,
                   int iterations, int dkLen, const QString &algorithm)
{
    QCA::MessageAuthenticationCode mac(algorithm, QCA::SymmetricKey(password));

    QByteArray dk;
    quint32 block = 1;
    while (dk.size() < dkLen) {
        QByteArray data = salt;
        for (int i = 3; i >= 0; --i)
            data.append((char)((block >> (i * 8)) & 0xFF));
        mac.setup(QCA::SymmetricKey(password));
        mac.update(QCA::MemoryRegion(data));
        QByteArray u = mac.final().toByteArray();
        if (u.isEmpty())
            return QByteArray();
        QByteArray t = u;
        for (int i = 1; i < iterations; ++i) {
            mac.setup(QCA::SymmetricKey(password));
            mac.update(QCA::MemoryRegion(u));
            u = mac.final().toByteArray();
            if (u.size() != t.size())
                return QByteArray();
            for (int j = 0; j < t.size(); ++j)
                t[j] = t[j] ^ u[j];
        }
        dk += t;
        ++block;
    }
    return dk.left(dkLen);
}

QByteArray pbkdf2Sha1(const QByteArray &password, const QByteArray &salt, int iterations, int dkLen)
{
    return pbkdf2(password, salt, iterations, dkLen, QStringLiteral("hmac(sha1)"));
}

QByteArray backupMac(const QByteArray &key, const QJsonObject &envelope)
{
    QCA::MessageAuthenticationCode mac(QStringLiteral("hmac(sha256)"), QCA::SymmetricKey(key));
    mac.update(QCA::MemoryRegion(QByteArray("SGuard backup v2\n")));
    mac.update(QCA::MemoryRegion(QJsonDocument(envelope).toJson(QJsonDocument::Compact)));
    return mac.final().toByteArray();
}

bool tagsEqual(const QByteArray &a, const QByteArray &b)
{
    if (a.size() != 32 || b.size() != 32)
        return false;
    unsigned int difference = 0;
    for (int i = 0; i < 32; ++i)
        difference |= static_cast<unsigned char>(a.at(i)) ^ static_cast<unsigned char>(b.at(i));
    return difference == 0;
}

}

AccountStorage::AccountStorage(QObject *parent)
    : QObject(parent)
    , m_ready(false)
    , m_handler(0)
    , m_keyStoreManager(0)
    , m_keyStore(0)
    , m_entryName(ksEntryName)
{
    QCA::Initializer init;
    migrateLegacyDir();
    m_ready = ensureKey();
}

AccountStorage::~AccountStorage()
{
    m_tokenKey = QCA::SymmetricKey();
    delete m_keyStore;
    delete m_keyStoreManager;
    if (m_handler) {
        m_handler->quit();
        m_handler->wait();
    }
}

QString AccountStorage::storageDir()
{
    // ОС создаёт и подключает этот каталог к песочнице при первом запуске.
    // Произвольный соседний каталог внутри песочницы может оказаться в tmpfs.
    return QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
}

void AccountStorage::migrateLegacyDir()
{
    const QString legacy = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation)
            + QLatin1Char('/') + QCoreApplication::organizationName()
            + QLatin1Char('.') + QCoreApplication::applicationName();
    const QString target = storageDir();
    if (legacy == target || !QDir(legacy).exists())
        return;
    QDir().mkpath(target);
    const char *files[] = { "accounts.dat", "accounts.dat.bak" };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        const QString from = legacy + QLatin1Char('/') + QLatin1String(files[i]);
        const QString to = target + QLatin1Char('/') + QLatin1String(files[i]);
        if (QFile::exists(from) && !QFile::exists(to))
            QFile::copy(from, to); // Оставить исходную копию до проверки нового хранилища.
    }
}

bool AccountStorage::ensureKey()
{
    if (!QDir().mkpath(storageDir())) {
        m_error = QStringLiteral("Не удалось создать каталог хранилища");
        return false;
    }

    const QString primary = storageDir() + QStringLiteral("/accounts.dat");
    const QString backup = primary + QStringLiteral(".bak");
    const bool hasData = QFile::exists(primary) || QFile::exists(backup);
    // Исправный основной файл не зависит от состояния предыдущей копии.
    if (hasData) {
        QFile file(QFile::exists(primary) ? primary : backup);
        if (!file.open(QIODevice::ReadOnly)) {
            m_error = QStringLiteral("Не удалось прочитать файл аккаунтов");
            return false;
        }
        QJsonParseError error;
        const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            m_error = QStringLiteral("Файл аккаунтов повреждён");
            return false;
        }
        const QJsonObject envelope = document.object();
        if (envelope.value(QStringLiteral("backend")).toString() != QStringLiteral("keystore")) {
            m_error = QStringLiteral("Неподдерживаемый формат локального хранилища");
            return false;
        }
        m_entryName = envelope.value(QStringLiteral("key")).toString(legacyEntryName);
        if (m_entryName.isEmpty()) {
            m_error = QStringLiteral("Не указано имя ключа KeyStore");
            return false;
        }
    }
    // Создавать токенный ключ можно только для нового хранилища.
    if (!ensureTokenKey(!hasData)) {
        m_error = QStringLiteral("Aurora KeyStore недоступен: доступ к аккаунтам заблокирован");
        return false;
    }
    return true;
}

QByteArray AccountStorage::aesCrypt(QCA::Direction dir, const QCA::SymmetricKey &key,
                                    const QByteArray &ivBytes, const QByteArray &input,
                                    const QString &provider)
{
    if (key.size() != 32 || ivBytes.size() != 16
            || (dir == QCA::Decode && (input.isEmpty() || input.size() % 16 != 0)))
        return QByteArray();
    QCA::InitializationVector iv(ivBytes);
    QCA::Cipher cipher(QStringLiteral("aes256"), QCA::Cipher::CBC,
                       QCA::Cipher::PKCS7, dir, key, iv, provider);
    QCA::MemoryRegion out = cipher.update(QCA::MemoryRegion(input));
    QCA::MemoryRegion finalBlock = cipher.final();
    if (!cipher.ok())
        return QByteArray();
    return out.toByteArray() + finalBlock.toByteArray();
}

bool AccountStorage::selfTest()
{
    std::fprintf(stderr, "sguard: selftest: storage=keystore\n");
    if (!m_ready) {
        std::fprintf(stderr, "sguard: selftest: %s\n", m_error.toUtf8().constData());
        return false;
    }
    const QByteArray plain = "sguard keystore selftest payload";
    const QByteArray enc = encrypt(plain);
    if (enc.isEmpty())
        return false;
    const QJsonObject env = QJsonDocument::fromJson(enc).object();
    const QByteArray dec = decrypt(env.value(QStringLiteral("iv")).toString().toLatin1(),
                                   env.value(QStringLiteral("data")).toString().toLatin1());
    std::fprintf(stderr, "sguard: selftest: decrypt %s\n",
                 dec == plain ? "OK" : "FAIL");
    return dec == plain;
}

QList<Account*> AccountStorage::load()
{
    QList<Account*> accounts;
    if (!m_ready)
        return accounts;

    const QString datPath = storageDir() + QStringLiteral("/accounts.dat");
    QFile file(datPath);
    if (!file.exists())
        return accounts;
    if (!file.open(QIODevice::ReadOnly)) {
        m_error = QStringLiteral("Не удалось прочитать accounts.dat");
        m_ready = false;
        return accounts;
    }

    const QJsonObject envelope = QJsonDocument::fromJson(file.readAll()).object();
    file.close();
    const QByteArray plain = decrypt(
        envelope.value(QStringLiteral("iv")).toString().toLatin1(),
        envelope.value(QStringLiteral("data")).toString().toLatin1());
    bool parseOk = false;
    QList<Account*> result = parseAccounts(plain, &parseOk);
    if (!parseOk) {
        // Файл есть, но не расшифровался/не распарсился — сохраняем для разбора.
        m_error = QStringLiteral("Файл аккаунтов повреждён или ключ не подходит");
        m_ready = false;
        qDeleteAll(result);
        return accounts;
    }
    return result;
}

QList<Account*> AccountStorage::parseAccounts(const QByteArray &json, bool *ok)
{
    QList<Account*> accounts;
    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(json, &error);
    const QJsonArray array = document.array();
    const bool valid = error.error == QJsonParseError::NoError && document.isArray();
    if (ok)
        *ok = valid;
    if (!valid)
        return accounts;

    for (int i = 0; i < array.size(); ++i) {
        const QJsonObject obj = array.at(i).toObject();
        Account *account = new Account;
        account->setName(obj.value(QStringLiteral("name")).toString());
        account->setIssuer(obj.value(QStringLiteral("issuer")).toString());
        account->setType(obj.value(QStringLiteral("type")).toString() == QStringLiteral("steam")
                         ? Account::Steam : Account::Generic);
        account->setSecret(QByteArray::fromBase64(
            obj.value(QStringLiteral("secret")).toString().toUtf8()));
        account->setSteamId(obj.value(QStringLiteral("steam_id")).toString().toULongLong());
        account->setDeviceId(obj.value(QStringLiteral("device_id")).toString());
        account->setIdentitySecret(QByteArray::fromBase64(
            obj.value(QStringLiteral("identity_secret")).toString().toUtf8()));
        account->setAccessToken(obj.value(QStringLiteral("access_token")).toString());
        account->setRefreshToken(obj.value(QStringLiteral("refresh_token")).toString());
        accounts.append(account);
    }
    return accounts;
}

bool AccountStorage::save(const QList<Account*> &accounts)
{
    if (!m_ready)
        return false;
    const QByteArray envelope = encrypt(serializeAccounts(accounts));
    if (envelope.isEmpty()) {
        m_error = QStringLiteral("Не удалось зашифровать аккаунты");
        return false;
    }

    const QString path = storageDir() + QStringLiteral("/accounts.dat");
    // Обновлять резервную копию атомарно, не перемещая рабочий файл до commit.
    if (QFile::exists(path)) {
        QFile previous(path);
        QSaveFile backup(path + QStringLiteral(".bak"));
        if (!previous.open(QIODevice::ReadOnly) || !backup.open(QIODevice::WriteOnly)) {
            m_error = QStringLiteral("Не удалось создать резервную копию аккаунтов");
            return false;
        }
        const QByteArray bytes = previous.readAll();
        if (previous.error() != QFile::NoError
                || !backup.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
                || backup.write(bytes) != bytes.size() || !backup.commit()) {
            m_error = QStringLiteral("Не удалось сохранить резервную копию аккаунтов");
            return false;
        }
    }
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)
            || !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
            || file.write(envelope) != envelope.size() || !file.commit()) {
        m_error = QStringLiteral("Не удалось сохранить аккаунты");
        return false;
    }
    m_error.clear();
    return true;
}

QByteArray AccountStorage::serializeAccounts(const QList<Account*> &accounts)
{
    QJsonArray array;
    for (int i = 0; i < accounts.size(); ++i) {
        const Account *account = accounts.at(i);
        QJsonObject obj;
        obj.insert(QStringLiteral("name"), account->name());
        obj.insert(QStringLiteral("issuer"), account->issuer());
        obj.insert(QStringLiteral("type"), account->typeString());
        obj.insert(QStringLiteral("secret"), QString::fromUtf8(account->secret().toBase64()));
        if (account->steamId() != 0)
            obj.insert(QStringLiteral("steam_id"), QString::number(account->steamId()));
        if (!account->deviceId().isEmpty())
            obj.insert(QStringLiteral("device_id"), account->deviceId());
        if (!account->identitySecret().isEmpty())
            obj.insert(QStringLiteral("identity_secret"),
                       QString::fromUtf8(account->identitySecret().toBase64()));
        if (!account->accessToken().isEmpty())
            obj.insert(QStringLiteral("access_token"), account->accessToken());
        if (!account->refreshToken().isEmpty())
            obj.insert(QStringLiteral("refresh_token"), account->refreshToken());
        array.append(obj);
    }
    return QJsonDocument(array).toJson(QJsonDocument::Compact);
}

bool AccountStorage::exportBackup(const QString &path, const QString &password,
                                  const QList<Account*> &accounts, QString *error)
{
    const int iterations = 100000;
    const QByteArray salt = QCA::Random::randomArray(16).toByteArray();
    const QByteArray iv = QCA::Random::randomArray(16).toByteArray();
    const QByteArray keys = pbkdf2(password.toUtf8(), salt, iterations, 64,
                                   QStringLiteral("hmac(sha256)"));
    const QCA::SymmetricKey key(keys.left(32));
    const QByteArray cipher = aesCrypt(QCA::Encode, key, iv, serializeAccounts(accounts),
                                       QString());
    if (cipher.isEmpty()) {
        if (error)
            *error = QStringLiteral("Ошибка шифрования");
        return false;
    }

    QJsonObject envelope;
    envelope.insert(QStringLiteral("version"), 2);
    envelope.insert(QStringLiteral("kdf"), QStringLiteral("pbkdf2-sha256"));
    envelope.insert(QStringLiteral("iterations"), iterations);
    envelope.insert(QStringLiteral("salt"), QString::fromLatin1(salt.toBase64()));
    envelope.insert(QStringLiteral("iv"), QString::fromLatin1(iv.toBase64()));
    envelope.insert(QStringLiteral("data"), QString::fromLatin1(cipher.toBase64()));

    const QByteArray tag = backupMac(keys.mid(32), envelope);
    if (keys.size() != 64 || tag.size() != 32) {
        if (error)
            *error = QStringLiteral("Ошибка проверки целостности резервной копии");
        return false;
    }
    envelope.insert(QStringLiteral("mac"), QString::fromLatin1(tag.toBase64()));
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error)
            *error = QStringLiteral("Не удалось записать файл: %1").arg(path);
        return false;
    }
    const QByteArray bytes = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
    if (!file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
            || file.write(bytes) != bytes.size() || !file.commit()) {
        if (error)
            *error = QStringLiteral("Ошибка записи файла");
        return false;
    }
    return true;
}

bool AccountStorage::importBackup(const QString &path, const QString &password,
                                  QList<Account*> *accounts, QString *error)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("Не удалось открыть файл: %1").arg(path);
        return false;
    }
    if (file.size() > 8 * 1024 * 1024) {
        if (error)
            *error = QStringLiteral("Резервная копия слишком велика (максимум 8 МиБ)");
        return false;
    }
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &parseError);
    file.close();
    QJsonObject envelope = document.object();
    const int version = envelope.value(QStringLiteral("version")).toInt();
    const QString kdf = envelope.value(QStringLiteral("kdf")).toString();
    if (parseError.error != QJsonParseError::NoError || !document.isObject()
            || !((version == 1 && kdf == QStringLiteral("pbkdf2-sha1"))
                 || (version == 2 && kdf == QStringLiteral("pbkdf2-sha256")))) {
        if (error)
            *error = QStringLiteral("Неподдерживаемый формат резервной копии");
        return false;
    }
    const int iterations = envelope.value(QStringLiteral("iterations")).toInt();
    const QByteArray salt = QByteArray::fromBase64(
        envelope.value(QStringLiteral("salt")).toString().toLatin1());
    const QByteArray iv = QByteArray::fromBase64(
        envelope.value(QStringLiteral("iv")).toString().toLatin1());
    const QByteArray cipher = QByteArray::fromBase64(
        envelope.value(QStringLiteral("data")).toString().toLatin1());
    if (iterations <= 0 || iterations > 1000000 || salt.size() != 16
            || (version == 2 && iterations < 100000) || iv.size() != 16
            || cipher.isEmpty() || cipher.size() % 16 != 0) {
        if (error)
            *error = QStringLiteral("Повреждённый файл резервной копии");
        return false;
    }

    QByteArray keyBytes;
    if (version == 2) {
        const QByteArray tag = QByteArray::fromBase64(envelope.take(QStringLiteral("mac")).toString().toLatin1());
        if (tag.size() != 32) {
            if (error)
                *error = QStringLiteral("В резервной копии отсутствует корректный MAC");
            return false;
        }
        const QByteArray keys = pbkdf2(password.toUtf8(), salt, iterations, 64,
                                       QStringLiteral("hmac(sha256)"));
        if (keys.size() != 64 || !tagsEqual(tag, backupMac(keys.mid(32), envelope))) {
            if (error)
                *error = QStringLiteral("Неверный пароль или резервная копия изменена");
            return false;
        }
        keyBytes = keys.left(32);
    } else {
        keyBytes = pbkdf2Sha1(password.toUtf8(), salt, iterations, 32);
    }
    const QCA::SymmetricKey key(keyBytes);
    const QByteArray plain = aesCrypt(QCA::Decode, key, iv, cipher, QString());
    bool parseOk = false;
    QList<Account*> parsed = parseAccounts(plain, &parseOk);
    if (plain.isEmpty() || !parseOk) {
        if (error)
            *error = QStringLiteral("Неверный пароль или повреждённый файл");
        qDeleteAll(parsed);
        return false;
    }
    if (accounts)
        *accounts = parsed;
    else
        qDeleteAll(parsed);
    return true;
}

QByteArray AccountStorage::readMafile(const QString &path, QString *error) const
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("Не удалось открыть файл: %1").arg(path);
        return QByteArray();
    }
    return file.readAll();
}

bool AccountStorage::parseMafile(const QByteArray &data, QString *accountName, QByteArray *sharedSecret,
                                 QString *identitySecret, QString *deviceId, QString *error) const
{
    const QJsonObject obj = QJsonDocument::fromJson(data).object();
    const QString shared = obj.value(QStringLiteral("shared_secret")).toString();
    if (shared.isEmpty()) {
        if (error)
            *error = QStringLiteral("В файле нет shared_secret");
        return false;
    }
    const QByteArray secret = QByteArray::fromBase64(shared.toUtf8());
    if (secret.isEmpty()) {
        if (error)
            *error = QStringLiteral("shared_secret не является base64");
        return false;
    }
    if (accountName)
        *accountName = obj.value(QStringLiteral("account_name")).toString();
    if (sharedSecret)
        *sharedSecret = secret;
    if (identitySecret)
        *identitySecret = obj.value(QStringLiteral("identity_secret")).toString();
    if (deviceId)
        *deviceId = obj.value(QStringLiteral("device_id")).toString();
    if (error)
        error->clear();
    return true;
}

QString AccountStorage::mafileAccountName(const QByteArray &data) const
{
    QString name;
    if (!parseMafile(data, &name, 0, 0, 0, 0))
        return QString();
    return name;
}

bool AccountStorage::parseMafileSession(const QByteArray &data, quint64 *steamId,
                                        QString *accessToken, QString *refreshToken) const
{
    const QJsonObject obj = QJsonDocument::fromJson(data).object();
    if (obj.isEmpty())
        return false;
    if (steamId) {
        // steam_id в maFile — 17-значное число JSON: QJsonDocument хранит его
        // как double и теряет точность, поэтому читаем из сырого текста.
        const QRegularExpression re(QStringLiteral("\"steam_id\"\\s*:\\s*\"?(\\d+)\"?"));
        const QRegularExpressionMatch m = re.match(QString::fromUtf8(data));
        *steamId = m.hasMatch() ? m.captured(1).toULongLong() : 0;
    }
    if (accessToken || refreshToken) {
        // steamguard-cli кладёт токены во вложенный объект "tokens".
        const QJsonObject tokens = obj.value(QStringLiteral("tokens")).toObject();
        if (accessToken)
            *accessToken = tokens.value(QStringLiteral("access_token")).toString();
        if (refreshToken)
            *refreshToken = tokens.value(QStringLiteral("refresh_token")).toString();
    }
    return true;
}

bool AccountStorage::isMafileEncrypted(const QByteArray &data)
{
    const QByteArray trimmed = data.trimmed();
    if (trimmed.isEmpty() || trimmed.startsWith('{'))
        return false;
    // Зашифрованный maFile — это base64-строка с шифротекстом (схема SDA).
    return !QByteArray::fromBase64(trimmed).isEmpty();
}

bool AccountStorage::mafileEncryptionParams(const QString &mafilePath, QByteArray *saltB64,
                                            QByteArray *ivB64, QString *error)
{
    // Salt и IV хранятся не в maFile, а в manifest.json рядом с ним
    // (форматы steamguard-cli v1 и SDA).
    const QFileInfo info(mafilePath);
    QFile manifest(info.dir().filePath(QStringLiteral("manifest.json")));
    if (!manifest.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("Нет manifest.json рядом с maFile — salt/IV недоступны");
        return false;
    }
    const QJsonObject root = QJsonDocument::fromJson(manifest.readAll()).object();
    manifest.close();

    const QJsonArray entries = root.value(QStringLiteral("entries")).toArray();
    const QString filename = info.fileName();
    for (int i = 0; i < entries.size(); ++i) {
        const QJsonObject entry = entries.at(i).toObject();
        if (entry.value(QStringLiteral("filename")).toString() != filename)
            continue;

        // steamguard-cli v1: {"encryption": {"scheme": "...", "iv": ..., "salt": ...}}
        const QJsonObject enc = entry.value(QStringLiteral("encryption")).toObject();
        if (!enc.isEmpty()) {
            const QString scheme = enc.value(QStringLiteral("scheme")).toString();
            if (scheme != QStringLiteral("LegacySdaCompatible")) {
                if (error)
                    *error = QStringLiteral("Неподдерживаемая схема шифрования: %1").arg(scheme);
                return false;
            }
            const QByteArray salt = enc.value(QStringLiteral("salt")).toString().toUtf8();
            const QByteArray iv = enc.value(QStringLiteral("iv")).toString().toUtf8();
            if (salt.isEmpty() || iv.isEmpty()) {
                if (error)
                    *error = QStringLiteral("В manifest.json пустые salt/IV");
                return false;
            }
            if (saltB64)
                *saltB64 = salt;
            if (ivB64)
                *ivB64 = iv;
            return true;
        }

        // SDA: {"encryption_iv": ..., "encryption_salt": ...}
        const QString iv = entry.value(QStringLiteral("encryption_iv")).toString();
        const QString salt = entry.value(QStringLiteral("encryption_salt")).toString();
        if (!iv.isEmpty() && !salt.isEmpty()) {
            if (saltB64)
                *saltB64 = salt.toUtf8();
            if (ivB64)
                *ivB64 = iv.toUtf8();
            return true;
        }
        break;
    }
    if (error)
        *error = QStringLiteral("В manifest.json нет salt/IV для этого файла");
    return false;
}

bool AccountStorage::decryptMafile(const QByteArray &cipherB64, const QString &password,
                                   const QByteArray &saltB64, const QByteArray &ivB64,
                                   QByteArray *plain, QString *error)
{
    // Схема SDA/steamguard-cli LegacySdaCompatible:
    // PBKDF2-HMAC-SHA1, 50000 итераций, ключ 32 байта, AES-256-CBC (PKCS7).
    const QByteArray salt = QByteArray::fromBase64(saltB64);
    const QByteArray ivBytes = QByteArray::fromBase64(ivB64);
    const QByteArray cipherBytes = QByteArray::fromBase64(cipherB64);
    if (salt.size() != 8 || ivBytes.size() != 16 || cipherBytes.isEmpty()
            || cipherBytes.size() % 16 != 0) {
        if (error)
            *error = QStringLiteral("Некорректные salt/IV/шифротекст");
        return false;
    }

    const QCA::SymmetricKey key(pbkdf2Sha1(password.toUtf8(), salt,
                                           sdaPbkdf2Iterations, sdaKeySize));
    const QByteArray result = aesCrypt(QCA::Decode, key, ivBytes, cipherBytes, QString());
    if (result.isEmpty() || !result.trimmed().startsWith('{')) {
        if (error)
            *error = QStringLiteral("Неверный пароль или повреждённый файл");
        return false;
    }
    if (plain)
        *plain = result;
    if (error)
        error->clear();
    return true;
}
