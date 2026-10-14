#include "account.h"
#include "accountmodel.h"
#include "accountstorage.h"
#include "base32.h"
#include "clipboardhelper.h"
#include "qrgenerator.h"
#include "qrscanner.h"
#include "steamapi.h"
#include "steamauthmanager.h"
#include "totp.h"

#include <auroraapp.h>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QQmlContext>
#include <QQuickView>
#include <QThread>
#include <QtCrypto>
#include <QtQml>

#include <cstdio>
#include <cstdlib>
#include <sys/stat.h>

// Лог-файл с ротацией (>256 КБ → *.old) и правами 0600.
static FILE *openLog(const QString &name)
{
    const QString path = AccountStorage::storageDir() + QLatin1Char('/') + name;
    QFileInfo info(path);
    if (info.size() > 256 * 1024) {
        QFile::remove(path + QStringLiteral(".old"));
        QFile::rename(path, path + QStringLiteral(".old"));
    }
    FILE *f = std::fopen(path.toUtf8().constData(), "a");
    if (f)
        QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner);
    return f;
}

static FILE *g_guiLog = 0;

class KeystoreErrorLog : public QCA::AbstractLogDevice
{
public:
    KeystoreErrorLog() : QCA::AbstractLogDevice(QStringLiteral("sguard-keystore-errors"))
    {
        QCA::logger()->setLevel(QCA::Logger::Warning);
        QCA::logger()->registerLogDevice(this);
    }
    ~KeystoreErrorLog()
    {
        QCA::logger()->unregisterLogDevice(name());
    }
    void logTextMessage(const QString &message, QCA::Logger::Severity severity) Q_DECL_OVERRIDE
    {
        if (severity <= QCA::Logger::Warning)
            std::fprintf(stderr, "sguard: QCA: %s\n", message.toUtf8().constData());
    }
};

static void guiMessageHandler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    Q_UNUSED(ctx)
    if (type != QtWarningMsg && type != QtCriticalMsg && type != QtFatalMsg)
        return;
    if (!g_guiLog)
        return;
    const QByteArray line = QDateTime::currentDateTime()
            .toString(QStringLiteral("yyyy-MM-dd hh:mm:ss.zzz")).toUtf8()
            + " [" + (type == QtWarningMsg ? "W" : (type == QtCriticalMsg ? "C" : "F"))
            + "] " + msg.toUtf8() + "\n";
    std::fwrite(line.constData(), 1, (size_t)line.size(), g_guiLog);
    std::fflush(g_guiLog);
}

static int testTotp(const QString &secret)
{
    QCA::Initializer init;
    bool ok = false;
    const QByteArray decoded = base32Decode(secret, &ok);
    if (!ok || decoded.isEmpty()) {
        std::fprintf(stderr, "Ошибка: неверный base32-секрет\n");
        return 1;
    }
    std::printf("TOTP:  %s\n", Totp::generate(decoded).toUtf8().constData());
    std::printf("Steam: %s\n", Totp::generateSteam(decoded).toUtf8().constData());
    return 0;
}

static int importMafileCli(const QString &path, const QString &password)
{
    QCA::Initializer init;
    AccountStorage storage;
    QString error;
    QByteArray data = storage.readMafile(path, &error);
    if (data.isEmpty()) {
        std::fprintf(stderr, "Ошибка: %s\n", error.toUtf8().constData());
        return 1;
    }

    if (AccountStorage::isMafileEncrypted(data)) {
        if (password.isEmpty()) {
            std::fprintf(stderr, "Файл зашифрован, нужен --password\n");
            return 1;
        }
        QByteArray saltB64, ivB64, plain;
        if (!AccountStorage::mafileEncryptionParams(path, &saltB64, &ivB64, &error)
                || !AccountStorage::decryptMafile(data.trimmed(), password, saltB64, ivB64,
                                                  &plain, &error)) {
            std::fprintf(stderr, "Ошибка расшифровки: %s\n", error.toUtf8().constData());
            return 1;
        }
        data = plain;
    }

    QString name, identitySecret, deviceId;
    QByteArray sharedSecret;
    if (!storage.parseMafile(data, &name, &sharedSecret, &identitySecret, &deviceId, &error)) {
        std::fprintf(stderr, "Ошибка: %s\n", error.toUtf8().constData());
        return 1;
    }
    std::printf("account_name:    %s\n", name.toUtf8().constData());
    std::printf("shared_secret:   %s (%d байт)\n",
                QString::fromUtf8(sharedSecret.toBase64()).toUtf8().constData(),
                sharedSecret.size());
    std::printf("identity_secret: %s\n", identitySecret.toUtf8().constData());
    std::printf("device_id:       %s\n", deviceId.toUtf8().constData());
    std::printf("Steam-код:       %s\n", Totp::generateSteam(sharedSecret).toUtf8().constData());
    return 0;
}

static int importMafileSaveCli(const QString &path, const QString &password)
{
    QCA::Initializer init;
    AccountStorage storage;
    AccountModel model(&storage);
    QString err;
    if (model.isMafileEncrypted(path, true)) {
        if (password.isEmpty()) {
            std::fprintf(stderr, "Файл зашифрован, нужен --password\n");
            return 1;
        }
        const QString json = model.decryptMafileToJson(path, password);
        if (json.isEmpty()) {
            std::fprintf(stderr, "Ошибка расшифровки maFile\n");
            return 1;
        }
        err = model.importMafileFromJson(json);
    } else {
        err = model.importMafileFromPath(path);
    }
    if (!err.isEmpty()) {
        std::fprintf(stderr, "Ошибка импорта: %s\n", err.toUtf8().constData());
        return 1;
    }
    std::printf("ok: аккаунтов сохранено %d\n", model.count());
    return 0;
}

static int testLoginCli(const QString &accountName, const QString &password)
{
    QCA::Initializer init;
    SteamApiClient api;

    SteamRsaKey rsa;
    SteamApiResult res;
    if (!api.fetchRsaKey(accountName, &rsa, &res)) {
        std::fprintf(stderr, "GetPasswordRSAPublicKey failed: eresult=%d %s %s\n",
                     res.eresult, res.errorMessage.toUtf8().constData(),
                     api.lastError().toUtf8().constData());
        return 1;
    }
    std::printf("RSA key ok: timestamp=%llu mod=%.32s...\n",
                (unsigned long long)rsa.timestamp, rsa.modulusHex.toUtf8().constData());

    const QString encrypted = SteamApiClient::encryptPassword(rsa, password);
    if (encrypted.isEmpty()) {
        std::fprintf(stderr, "RSA encrypt failed\n");
        return 1;
    }
    std::printf("encrypted password: %d байт base64\n", encrypted.size());

    SteamBeginSessionResult session;
    if (!api.beginAuthSession(accountName, encrypted, rsa.timestamp, &session, &res)) {
        std::fprintf(stderr, "BeginAuthSession failed: eresult=%d %s %s\n",
                     res.eresult, res.errorMessage.toUtf8().constData(),
                     session.extendedError.toUtf8().constData());
        return 1;
    }
    std::printf("session ok: client_id=%llu steamid=%llu interval=%.1f\n",
                (unsigned long long)session.clientId, (unsigned long long)session.steamId,
                session.interval);
    for (int i = 0; i < session.allowedConfirmations.size(); ++i)
        std::printf("  confirmation: type=%d msg=%s\n",
                    session.allowedConfirmations.at(i).type,
                    session.allowedConfirmations.at(i).message.toUtf8().constData());
    return 0;
}

static int testRsaCli()
{
    QCA::Initializer init;

    std::printf("providers:");
    const QCA::ProviderList provs = QCA::providers();
    for (int i = 0; i < provs.size(); ++i)
        std::printf(" %s", provs.at(i)->name().toUtf8().constData());
    std::printf("\n");
    std::printf("supported features: %s\n",
                QCA::supportedFeatures().join(",").toUtf8().constData());

    QCA::PrivateKey priv = QCA::KeyGenerator().createRSA(2048);
    if (priv.isNull()) {
        std::fprintf(stderr, "RSA keygen failed\n");
    } else {
        std::printf("RSA keygen ok\n");
        const QCA::SecureArray enc = priv.toPublicKey().encrypt(
            QCA::SecureArray(QByteArray("hello")), QCA::EME_PKCS1v15);
        std::printf("encrypt via PrivateKey->PublicKey: %s\n",
                    enc.isEmpty() ? "FAIL" : "ok");
    }

    const QCA::BigInteger bn(QCA::BigInteger(123456789));
    QCA::RSAPublicKey barePub(bn, QCA::BigInteger(65537));
    std::printf("bare RSAPublicKey(n,e): null=%d\n", barePub.isNull() ? 1 : 0);

    // Реальный модуль Steam (hex-строка, как приходит от API)
    const QByteArray steamMod =
        QByteArray("bef1c8330021680ef24729ba3b17417a")
        + QByteArray(512 - 32, 'a');
    const QCA::BigInteger n((QCA::SecureArray(QByteArray::fromHex(steamMod))));
    const QCA::BigInteger e((QCA::SecureArray(QByteArray::fromHex(QByteArray("010001")))));
    QCA::RSAPublicKey steamKey(n, e);
    std::printf("steam-like RSAPublicKey from hex: null=%d bits=%d\n",
                steamKey.isNull() ? 1 : 0, steamKey.isNull() ? 0 : steamKey.bitSize());
    if (!steamKey.isNull()) {
        const QCA::SecureArray enc = steamKey.encrypt(
            QCA::SecureArray(QByteArray("hello")), QCA::EME_PKCS1v15);
        std::printf("encrypt via steam-like key: %s\n", enc.isEmpty() ? "FAIL" : "ok");
    }

    QCA::RSAPublicKey osslKey(n, e, QStringLiteral("qca-ossl"));
    std::printf("qca-ossl RSAPublicKey: null=%d\n", osslKey.isNull() ? 1 : 0);
    if (!osslKey.isNull()) {
        const QCA::SecureArray enc = osslKey.encrypt(
            QCA::SecureArray(QByteArray("hello")), QCA::EME_PKCS1v15);
        std::printf("encrypt via qca-ossl key: %s\n", enc.isEmpty() ? "FAIL" : "ok");
    }

    QCA::RSAPublicKey auroraKey(n, e, QStringLiteral("qca-aurora-openssl"));
    std::printf("aurora-openssl RSAPublicKey: null=%d\n", auroraKey.isNull() ? 1 : 0);
    if (!auroraKey.isNull()) {
        const QCA::SecureArray enc = auroraKey.encrypt(
            QCA::SecureArray(QByteArray("hello")), QCA::EME_PKCS1v15);
        std::printf("encrypt via aurora-openssl key: %s\n", enc.isEmpty() ? "FAIL" : "ok");
    }

    if (!priv.isNull()) {
        QCA::ConvertResult cr;
        QCA::PublicKey reDer = QCA::PublicKey::fromDER(priv.toPublicKey().toDER(), &cr);
        std::printf("PublicKey::fromDER: null=%d result=%d\n", reDer.isNull() ? 1 : 0, (int)cr);
        if (!reDer.isNull()) {
            const QCA::SecureArray enc = reDer.encrypt(
                QCA::SecureArray(QByteArray("hello")), QCA::EME_PKCS1v15);
            std::printf("encrypt via fromDER key: %s\n", enc.isEmpty() ? "FAIL" : "ok");
        }
    }
    return 0;
}

static int testHmacCli()
{
    QCA::Initializer init;
    QCA::MessageAuthenticationCode mac(QStringLiteral("hmac(sha256)"),
                                       QCA::SymmetricKey(QByteArray("key")));
    mac.update(QCA::MemoryRegion(QByteArray("The quick brown fox jumps over the lazy dog")));
    const QByteArray hex = QCA::arrayToHex(mac.final().toByteArray()).toLatin1();
    std::printf("hmac-sha256: %s\n", hex.constData());
    std::printf("expect:      f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8\n");
    return 0;
}

static QString jwtPayload(const QString &token)
{
    const QStringList parts = token.split(QLatin1Char('.'));
    if (parts.size() < 2)
        return QString();
    QByteArray b64 = parts.at(1).toUtf8().replace('-', '+').replace('_', '/');
    while (b64.size() % 4)
        b64.append('=');
    return QString::fromUtf8(QByteArray::fromBase64(b64));
}

static int testRefreshCli()
{
    QCA::Initializer init;
    AccountStorage storage;
    QList<Account *> accounts = storage.load();
    if (accounts.isEmpty()) {
        std::fprintf(stderr, "no accounts\n");
        return 1;
    }
    Account *a = 0;
    for (int i = 0; i < accounts.size(); ++i)
        if (accounts.at(i)->type() == Account::Steam)
            a = accounts.at(i);
    if (!a) {
        std::fprintf(stderr, "no steam account\n");
        return 1;
    }
    std::printf("stored access len=%d refresh len=%d\n",
                a->accessToken().size(), a->refreshToken().size());
    std::printf("stored access payload: %s\n", jwtPayload(a->accessToken()).toUtf8().constData());

    SteamApiClient api;
    QString accessToken, newRefresh;
    SteamApiResult res;
    if (!api.generateAccessToken(a->refreshToken(), a->steamId(),
                                 &accessToken, &newRefresh, &res)) {
        std::fprintf(stderr, "generateAccessToken failed: http_ok=%d eresult=%d %s\n",
                     res.ok, res.eresult, res.errorMessage.toUtf8().constData());
        return 1;
    }
    std::printf("new access len=%d prefix=%.30s new refresh len=%d\n",
                accessToken.size(), accessToken.toUtf8().constData(), newRefresh.size());
    std::printf("new access payload: %s\n", jwtPayload(accessToken).toUtf8().constData());

    // Повторяем getlist с НОВЫМ токеном несколько раз подряд
    for (int i = 0; i < 5; ++i) {
        QList<SteamConfirmation> items;
        bool needAuth = false;
        QString error;
        const bool ok = api.getConfirmations(a->identitySecret(), a->deviceId(),
                                             a->steamId(), accessToken, &items, &needAuth, &error);
        std::printf("try %d: ok=%d needauth=%d items=%d err=%s\n",
                    i, ok, needAuth, items.size(), error.toUtf8().constData());
        QThread::msleep(800);
    }
    qDeleteAll(accounts);
    return 0;
}

static int dumpAccountCli()
{
    QCA::Initializer init;
    AccountStorage storage;
    QList<Account *> accounts = storage.load();
    for (int i = 0; i < accounts.size(); ++i) {
        const Account *a = accounts.at(i);
        std::printf("account %d: name=%s type=%d steamid=%llu has_access=%d has_refresh=%d has_identity=%d device_id=%s\n",
                    i, a->name().toUtf8().constData(), (int)a->type(),
                    (unsigned long long)a->steamId(),
                    !a->accessToken().isEmpty(), !a->refreshToken().isEmpty(),
                    !a->identitySecret().isEmpty(), a->deviceId().toUtf8().constData());
    }
    if (accounts.isEmpty())
        std::printf("no accounts\n");
    qDeleteAll(accounts);
    return 0;
}

static int exportBackupCli(const QString &path, const QString &password)
{
    QCA::Initializer init;
    AccountStorage storage;
    AccountModel model(&storage);
    if (model.exportBackup(path, password)) {
        std::printf("ok: экспортировано %d аккаунтов в %s\n",
                    model.count(), path.toUtf8().constData());
        return 0;
    }
    std::fprintf(stderr, "Ошибка экспорта: %s\n", model.backupError().toUtf8().constData());
    return 1;
}

static int importBackupCli(const QString &path, const QString &password)
{
    QCA::Initializer init;
    AccountStorage storage;
    AccountModel model(&storage);
    if (model.importBackup(path, password)) {
        std::printf("ok: импортировано/обновлено %d, всего %d\n",
                    model.lastImportCount(), model.count());
        return 0;
    }
    std::fprintf(stderr, "Ошибка импорта: %s\n", model.backupError().toUtf8().constData());
    return 1;
}

static int verifyBackupCli(const QString &path, const QString &password)
{
    QCA::Initializer init;
    QList<Account*> accounts;
    QString error;
    if (!AccountStorage::importBackup(path, password, &accounts, &error)) {
        std::fprintf(stderr, "Ошибка проверки: %s\n", error.toUtf8().constData());
        return 1;
    }
    std::printf("ok: резервная копия прочитана, аккаунтов %d\n", accounts.size());
    qDeleteAll(accounts);
    return 0;
}

int main(int argc, char *argv[])
{
    umask(0077); // accounts.dat/логи — только владельцу

    // До любого использования QStandardPaths (storageDir/логи).
    QCoreApplication::setOrganizationName(QStringLiteral("ru.nighteugene"));
    QCoreApplication::setApplicationName(QStringLiteral("sguard"));

    bool cli = false;
    for (int i = 1; i < argc; ++i) {
        const QString arg = QString::fromLocal8Bit(argv[i]);
        int argsNeeded = -1;
        if (arg == QStringLiteral("--keystore-selftest") || arg == QStringLiteral("--test-rsa")
                || arg == QStringLiteral("--test-hmac") || arg == QStringLiteral("--dump-account")
                || arg == QStringLiteral("--test-refresh"))
            argsNeeded = 0;
        else if (arg == QStringLiteral("--test-totp") || arg == QStringLiteral("--import-mafile")
                 || arg == QStringLiteral("--import-mafile-save"))
            argsNeeded = 1;
        else if (arg == QStringLiteral("--test-login") || arg == QStringLiteral("--export-backup")
                 || arg == QStringLiteral("--import-backup") || arg == QStringLiteral("--verify-backup"))
            argsNeeded = 2;
        if (argsNeeded >= 0 && i + argsNeeded < argc) {
            cli = true;
            break;
        }
    }

    if (cli) {
        // Отладочные режимы — только с явным разрешением (в них печатаются секреты).
        if (!qEnvironmentVariableIsSet("SGUARD_CLI_DEBUG")) {
            std::fprintf(stderr, "Отладочные CLI-режимы требуют SGUARD_CLI_DEBUG=1\n");
            return 1;
        }
        // QCA (KeyStoreManager) требует существующий QCoreApplication.
        QCoreApplication app(argc, argv);
        AccountStorage::migrateLegacyDir();
        // В песочнице stderr теряется — дублируем лог в файл в whitelisted-каталоге.
        QDir().mkpath(AccountStorage::storageDir());
        FILE *cliLog = openLog(QStringLiteral("cli.log"));
        if (cliLog)
            std::fclose(cliLog); // ротация и права применены, переоткроем через freopen
        if (!std::freopen((AccountStorage::storageDir() + "/cli.log").toUtf8().constData(),
                          "a", stderr))
            std::fprintf(stderr, "sguard: не удалось открыть cli.log\n");
        for (int i = 1; i < argc; ++i) {
            const QString arg = QString::fromLocal8Bit(argv[i]);
            if (arg == QStringLiteral("--keystore-selftest")) {
                QCA::Initializer init;
                KeystoreErrorLog errors;
                AccountStorage storage;
                const QList<Account*> accounts = storage.load();
                std::printf("storage=%s accounts=%d\n",
                            storage.errorString().isEmpty() ? "keystore" : "unavailable",
                            accounts.size());
                qDeleteAll(accounts);
                return storage.selfTest() ? 0 : 1;
            }
            if (arg == QStringLiteral("--test-rsa"))
                return testRsaCli();
            if (arg == QStringLiteral("--test-hmac"))
                return testHmacCli();
            if (arg == QStringLiteral("--dump-account"))
                return dumpAccountCli();
            if (arg == QStringLiteral("--test-refresh"))
                return testRefreshCli();
            if (arg == QStringLiteral("--export-backup") && i + 2 < argc)
                return exportBackupCli(QString::fromLocal8Bit(argv[i + 1]),
                                       QString::fromUtf8(argv[i + 2]));
            if (arg == QStringLiteral("--import-backup") && i + 2 < argc)
                return importBackupCli(QString::fromLocal8Bit(argv[i + 1]),
                                       QString::fromUtf8(argv[i + 2]));
            if (arg == QStringLiteral("--verify-backup") && i + 2 < argc)
                return verifyBackupCli(QString::fromLocal8Bit(argv[i + 1]),
                                       QString::fromUtf8(argv[i + 2]));
            if (arg == QStringLiteral("--test-totp") && i + 1 < argc)
                return testTotp(QString::fromLocal8Bit(argv[i + 1]));
            if (arg == QStringLiteral("--test-login") && i + 2 < argc)
                return testLoginCli(QString::fromUtf8(argv[i + 1]),
                                    QString::fromUtf8(argv[i + 2]));
            if (arg == QStringLiteral("--import-mafile") && i + 1 < argc) {
                QString password;
                for (int j = i + 2; j + 1 < argc; ++j) {
                    if (QString::fromLocal8Bit(argv[j]) == QStringLiteral("--password"))
                        password = QString::fromUtf8(argv[j + 1]);
                }
                return importMafileCli(QString::fromLocal8Bit(argv[i + 1]), password);
            }
            if (arg == QStringLiteral("--import-mafile-save") && i + 1 < argc) {
                QString password;
                for (int j = i + 2; j + 1 < argc; ++j) {
                    if (QString::fromLocal8Bit(argv[j]) == QStringLiteral("--password"))
                        password = QString::fromUtf8(argv[j + 1]);
                }
                return importMafileSaveCli(QString::fromLocal8Bit(argv[i + 1]), password);
            }
        }
        return 1;
    }

    QCA::Initializer init;

    QScopedPointer<QGuiApplication> app(Aurora::Application::application(argc, argv));
    app->setOrganizationName(QStringLiteral("ru.nighteugene"));
    app->setApplicationName(QStringLiteral("sguard"));
    app->setApplicationVersion(QStringLiteral("1.0.1"));
    qInstallMessageHandler(guiMessageHandler);
    AccountStorage::migrateLegacyDir();
    QDir().mkpath(AccountStorage::storageDir());
    g_guiLog = openLog(QStringLiteral("gui.log"));

    qmlRegisterType<QrScanner>("ru.nighteugene.sguard", 1, 0, "QrScanner");

    AccountStorage storage;
    AccountModel model(&storage);
    SteamAuthManager steamAuth(&model);
    ClipboardHelper clipboard;
    QrGenerator qrGenerator;

    QScopedPointer<QQuickView> view(Aurora::Application::createView());
    QQmlContext *context = view->engine()->rootContext();
    context->setContextProperty(QStringLiteral("accountModel"), &model);
    context->setContextProperty(QStringLiteral("steamAuth"), &steamAuth);
    context->setContextProperty(QStringLiteral("qrGenerator"), &qrGenerator);
    context->setContextProperty(QStringLiteral("clipboard"), &clipboard);
    view->setSource(QUrl(QStringLiteral("qrc:/qml/sguard.qml")));
    view->show();

    return app->exec();
}
