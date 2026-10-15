#include "accountstorage.h"
#include "fakekeystore.h"
#include "account.h"
#include "keystorehandler.h"
#include "accountmodel.h"
#include "steamauthmanager.h"

#include <QtTest>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QStandardPaths>

class StorageTest : public QObject
{
    Q_OBJECT
private:
    QCA::Initializer m_qca;
    QScopedPointer<QTemporaryDir> m_dir;

    QString path(const QString &name) const { return AccountStorage::storageDir() + '/' + name; }
    QByteArray read(const QString &name) const
    {
        QFile file(path(name));
        if (!file.open(QIODevice::ReadOnly))
            return QByteArray();
        return file.readAll();
    }
    void write(const QString &name, const QByteArray &bytes)
    {
        QDir().mkpath(AccountStorage::storageDir());
        QFile file(path(name));
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(bytes), qint64(bytes.size()));
    }
    void seed()
    {
        Account account;
        account.setName(QStringLiteral("fixture"));
        account.setSecret(QByteArray("test secret"));
        AccountStorage storage;
        QVERIFY(storage.save({ &account }));
        account.setName(QStringLiteral("updated"));
        QVERIFY(storage.save({ &account }));
    }
    QString mafile(const QString &name, quint64 steamId) const
    {
        QJsonObject object;
        object.insert("account_name", name);
        object.insert("steam_id", QString::number(steamId));
        object.insert("shared_secret", QString::fromLatin1(QByteArray(20, 's').toBase64()));
        object.insert("identity_secret", QString::fromLatin1(QByteArray(20, 'i').toBase64()));
        object.insert("device_id", "android:test-fixture");
        QJsonObject tokens;
        tokens.insert("access_token", "fixture-access");
        tokens.insert("refresh_token", "fixture-refresh");
        object.insert("tokens", tokens);
        return QString::fromUtf8(QJsonDocument(object).toJson());
    }
private slots:
    void init()
    {
        resetFakeKeyStore();
        m_dir.reset(new QTemporaryDir);
        QVERIFY(m_dir->isValid());
        qputenv("XDG_CONFIG_HOME", m_dir->path().toUtf8());
        QCoreApplication::setOrganizationName(QStringLiteral("sguard-tests"));
        QCoreApplication::setApplicationName(QStringLiteral("storage"));
    }
    void cleanup()
    {
        resetFakeKeyStore();
    }
    void roundTripAndBackup()
    {
        seed();
        AccountStorage reopened;
        const QList<Account*> accounts = reopened.load();
        QCOMPARE(accounts.size(), 1);
        QCOMPARE(accounts.first()->name(), QStringLiteral("updated"));
        QCOMPARE(accounts.first()->secret(), QByteArray("test secret"));
        qDeleteAll(accounts);
        QVERIFY(reopened.errorString().isEmpty());
        QVERIFY(reopened.selfTest());
        QVERIFY(!read("accounts.dat.bak").isEmpty());
        QCOMPARE(QJsonDocument::fromJson(read("accounts.dat")).object().value("backend").toString(),
                 QStringLiteral("keystore"));
        QFile file(path("accounts.dat"));
        QVERIFY(!(file.permissions() & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther)));
    }
    void missingKeyDoesNotOverwrite()
    {
        seed();
        const QByteArray original = read("accounts.dat");
        removeFakeTokenKeys();
        AccountStorage storage;
        QVERIFY(!storage.errorString().isEmpty());
        QVERIFY(storage.load().isEmpty());
        QVERIFY(!storage.selfTest());
        QVERIFY(!storage.save({}));
        QCOMPARE(read("accounts.dat"), original);
        QCOMPARE(QDir(AccountStorage::storageDir()).entryList(QDir::Files).size(), 2);
    }
    void unavailableToken_data()
    {
        QTest::addColumn<QString>("fileName");
        QTest::newRow("primary") << QStringLiteral("accounts.dat");
        QTest::newRow("backup") << QStringLiteral("accounts.dat.bak");
    }
    void unavailableToken()
    {
        QFETCH(QString, fileName);
        seed();
        if (fileName == QStringLiteral("accounts.dat.bak"))
            QVERIFY(QFile::remove(path("accounts.dat")));
        const QByteArray original = read(fileName);
        setFakeKeyStoreAvailable(false);
        AccountStorage storage;
        QVERIFY(storage.errorString().contains(QStringLiteral("KeyStore")));
        QVERIFY(storage.load().isEmpty());
        QVERIFY(!storage.save({}));
        QCOMPARE(read(fileName), original);
    }
    void unavailableTokenDoesNotCreateData()
    {
        setFakeKeyStoreAvailable(false);
        AccountStorage storage;
        QVERIFY(!storage.errorString().isEmpty());
        QVERIFY(!storage.selfTest());
        QVERIFY(!storage.save({}));
        QVERIFY(QDir(AccountStorage::storageDir()).entryList(QDir::Files).isEmpty());
    }
    void corruptAccountsArePreserved()
    {
        seed();
        QJsonObject envelope = QJsonDocument::fromJson(read("accounts.dat")).object();
        envelope.insert("data", "broken");
        write("accounts.dat", QJsonDocument(envelope).toJson());
        const QByteArray original = read("accounts.dat");
        AccountStorage storage;
        QVERIFY(storage.load().isEmpty());
        QVERIFY(!storage.errorString().isEmpty());
        QVERIFY(!storage.save({}));
        QCOMPARE(read("accounts.dat"), original);
    }
    void unsupportedEnvelopeIsPreserved_data()
    {
        QTest::addColumn<QString>("backend");
        QTest::newRow("missing") << QString();
        QTest::newRow("obsolete") << QStringLiteral("obsolete");
    }
    void unsupportedEnvelopeIsPreserved()
    {
        QFETCH(QString, backend);
        seed();
        QJsonObject envelope = QJsonDocument::fromJson(read("accounts.dat")).object();
        if (backend.isEmpty())
            envelope.remove("backend");
        else
            envelope.insert("backend", backend);
        write("accounts.dat", QJsonDocument(envelope).toJson());
        const QByteArray original = read("accounts.dat");
        AccountStorage storage;
        QVERIFY(!storage.errorString().isEmpty());
        QVERIFY(storage.load().isEmpty());
        QVERIFY(!storage.save({}));
        QCOMPARE(read("accounts.dat"), original);
    }
    void legacyDirectoryMigrates()
    {
        seed();
        const QString oldDir = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation)
                + '/' + QCoreApplication::organizationName() + '.' + QCoreApplication::applicationName();
        QVERIFY(QDir().mkpath(oldDir));
        for (const QString &name : { QStringLiteral("accounts.dat"), QStringLiteral("accounts.dat.bak") })
            QVERIFY(QFile::rename(path(name), oldDir + '/' + name));
        AccountStorage storage;
        const QList<Account*> accounts = storage.load();
        QCOMPARE(accounts.size(), 1);
        qDeleteAll(accounts);
        QVERIFY(!read("accounts.dat.bak").isEmpty());
        QVERIFY(storage.errorString().isEmpty());
    }
    void storageUsesSandboxConfigDirectory()
    {
        QCOMPARE(AccountStorage::storageDir(),
                 QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation));
        seed();
        const QString legacy = m_dir->path() + "/sguard-tests.storage";
        QVERIFY(!QFile::exists(legacy));
        AccountStorage reopened;
        const auto accounts = reopened.load();
        QCOMPARE(accounts.size(), 1);
        qDeleteAll(accounts);
    }
    void handlerReadiness()
    {
        KeystoreHandler handler(QStringLiteral("test key"));
        QVERIFY(handler.waitReady());
        QVERIFY(handler.waitReady());
        handler.quit();
        QVERIFY(handler.wait(5000));
    }
    void importsRollbackOnWriteFailure()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        const QByteArray original = read("accounts.dat");
        const quint64 revision = model.revision();
        const QString backup = m_dir->path() + "/backup.sgb";
        Account incoming;
        incoming.setName("B");
        incoming.setSecret(QByteArray(20, 'b'));
        QString error;
        QVERIFY(AccountStorage::exportBackup(backup, "fixture-password", { &incoming }, &error));
        QVERIFY(QDir().mkdir(path("accounts.dat.bak")));
        QVERIFY(!model.importMafileFromJson(mafile("B", 222)).isEmpty());
        QVERIFY(!model.importBackup(backup, "fixture-password"));
        QVERIFY(!model.backupError().isEmpty());
        QCOMPARE(model.count(), 1);
        QCOMPARE(model.accountAt(0)->name(), QStringLiteral("A"));
        QCOMPARE(model.accountAt(0)->steamId(), quint64(111));
        QCOMPARE(model.revision(), revision);
        QCOMPARE(read("accounts.dat"), original);
    }
    void mafileBackupContainsCompletePreviousAccount()
    {
        QByteArray previous;
        {
            AccountStorage storage;
            AccountModel model(&storage);
            QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
            QVERIFY(model.importMafileFromJson(mafile("B", 222)).isEmpty());
            previous = read("accounts.dat.bak");
        }
        write("accounts.dat", previous);
        AccountStorage restored;
        const auto accounts = restored.load();
        QCOMPARE(accounts.size(), 1);
        QCOMPARE(accounts.first()->name(), QStringLiteral("A"));
        QCOMPARE(accounts.first()->steamId(), quint64(111));
        QCOMPARE(accounts.first()->identitySecret(), QByteArray(20, 'i'));
        QCOMPARE(accounts.first()->refreshToken(), QStringLiteral("fixture-refresh"));
        qDeleteAll(accounts);
    }
    void staleNetworkResultsAreIgnored()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        SteamAuthManager manager(&model);
        const quint64 oldRevision = model.revision();
        QSignalSpy succeeded(&manager, SIGNAL(loginSucceeded()));
        QVERIFY(model.importMafileFromJson(mafile("B", 222)).isEmpty());
        const QByteArray original = read("accounts.dat");
        QVERIFY(QMetaObject::invokeMethod(&manager, "onLoginFinished", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(quint64, quint64(111)), Q_ARG(QString, QString("token-for-A")),
            Q_ARG(QString, QString("refresh-for-A")), Q_ARG(QString, QString()), Q_ARG(quint64, oldRevision)));
        QVERIFY(QMetaObject::invokeMethod(&manager, "onTokensRefreshed", Qt::DirectConnection,
            Q_ARG(QString, QString("token-for-A")), Q_ARG(QString, QString("refresh-for-A")),
            Q_ARG(quint64, oldRevision)));
        const QList<SteamSession> sessions = { SteamSession() };
        QVERIFY(QMetaObject::invokeMethod(&manager, "onSessionsFetched", Qt::DirectConnection,
            Q_ARG(QList<SteamSession>, sessions), Q_ARG(quint64, oldRevision)));
        QCOMPARE(model.accountAt(0)->name(), QStringLiteral("B"));
        QCOMPARE(model.accountAt(0)->steamId(), quint64(222));
        QCOMPARE(model.accountAt(0)->accessToken(), QStringLiteral("fixture-access"));
        QCOMPARE(manager.sessionCount(), 0);
        QCOMPARE(succeeded.count(), 0);
        QCOMPARE(read("accounts.dat"), original);
    }
    void currentNetworkResultsAreSaved()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        SteamAuthManager manager(&model);
        QSignalSpy succeeded(&manager, SIGNAL(loginSucceeded()));
        const quint64 revision = model.revision();
        QVERIFY(QMetaObject::invokeMethod(&manager, "onLoginFinished", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(quint64, quint64(111)), Q_ARG(QString, QString("new-access")),
            Q_ARG(QString, QString("new-refresh")), Q_ARG(QString, QString()), Q_ARG(quint64, revision)));
        QCOMPARE(succeeded.count(), 1);
        AccountStorage reopened;
        const auto saved = reopened.load();
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved.first()->accessToken(), QStringLiteral("new-access"));
        QCOMPARE(saved.first()->refreshToken(), QStringLiteral("new-refresh"));
        qDeleteAll(saved);
    }
    void failedLoginSaveDoesNotReportSuccess()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        SteamAuthManager manager(&model);
        QVERIFY(QDir().mkdir(path("accounts.dat.bak")));
        QSignalSpy succeeded(&manager, SIGNAL(loginSucceeded()));
        QSignalSpy failed(&manager, SIGNAL(loginFailed(QString)));
        const quint64 revision = model.revision();
        QVERIFY(QMetaObject::invokeMethod(&manager, "onLoginFinished", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(quint64, quint64(111)), Q_ARG(QString, QString("new-access")),
            Q_ARG(QString, QString("new-refresh")), Q_ARG(QString, QString()), Q_ARG(quint64, revision)));
        QCOMPARE(succeeded.count(), 0);
        QCOMPARE(failed.count(), 1);
        QCOMPARE(model.accountAt(0)->accessToken(), QStringLiteral("fixture-access"));
    }
    void failedTokenRefreshSaveIsReported()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        SteamAuthManager manager(&model);
        const QByteArray original = read("accounts.dat");
        QVERIFY(QDir().mkdir(path("accounts.dat.bak")));
        QVERIFY(QMetaObject::invokeMethod(&manager, "onTokensRefreshed", Qt::DirectConnection,
            Q_ARG(QString, QString("new-access")), Q_ARG(QString, QString("new-refresh")),
            Q_ARG(quint64, model.revision())));
        QVERIFY(!manager.error().isEmpty());
        QCOMPARE(read("accounts.dat"), original);
        // Сохраняем свежий токен в памяти: сервер уже мог отозвать прежний.
        QCOMPARE(model.accountAt(0)->refreshToken(), QStringLiteral("new-refresh"));
    }
    void failedSetupSaveDoesNotReportSuccess()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        SteamAuthManager manager(&model);
        QVERIFY(QDir().mkdir(path("accounts.dat.bak")));
        QSignalSpy completed(&manager, SIGNAL(setupCompleted(QString)));
        QSignalSpy failed(&manager, SIGNAL(setupFailed(QString)));
        const QString payload = mafile("B", 222);
        const quint64 revision = model.revision();
        QVERIFY(QMetaObject::invokeMethod(&manager, "onSetupFinalized", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(QString, payload), Q_ARG(QString, QString()), Q_ARG(quint64, revision)));
        QCOMPARE(completed.count(), 0);
        QCOMPARE(failed.count(), 1);
        QCOMPARE(model.accountAt(0)->name(), QStringLiteral("A"));
    }
    void damagedBackupDoesNotBlockPrimary()
    {
        seed();
        write("accounts.dat.bak", "broken JSON");
        AccountStorage storage;
        const auto accounts = storage.load();
        QCOMPARE(accounts.size(), 1);
        QVERIFY(storage.errorString().isEmpty());
        QCOMPARE(read("accounts.dat.bak"), QByteArray("broken JSON"));
        QVERIFY(storage.save(accounts));
        QVERIFY(QJsonDocument::fromJson(read("accounts.dat.bak")).isObject());
        qDeleteAll(accounts);
    }
    void backupV2RoundTripAndWrongPassword()
    {
        AccountStorage storage;
        AccountModel model(&storage);
        QVERIFY(model.importMafileFromJson(mafile("A", 111)).isEmpty());
        const QString backup = m_dir->path() + "/backup.sgb";
        QVERIFY(model.exportBackup(backup, "fixture-password"));
        QFile file(backup);
        QVERIFY(file.open(QIODevice::ReadOnly));
        const QJsonObject envelope = QJsonDocument::fromJson(file.readAll()).object();
        QCOMPARE(envelope.value("version").toInt(), 2);
        QCOMPARE(envelope.value("kdf").toString(), QStringLiteral("pbkdf2-sha256"));
        QCOMPARE(QByteArray::fromBase64(envelope.value("mac").toString().toLatin1()).size(), 32);
        file.close();
        QList<Account*> accounts;
        QString error;
        QVERIFY(!AccountStorage::importBackup(backup, "wrong-password", &accounts, &error));
        QVERIFY(accounts.isEmpty());
        QVERIFY(AccountStorage::importBackup(backup, "fixture-password", &accounts, &error));
        QCOMPARE(accounts.size(), 1);
        QCOMPARE(accounts.first()->name(), QStringLiteral("A"));
        QCOMPARE(accounts.first()->identitySecret(), QByteArray(20, 'i'));
        qDeleteAll(accounts);
    }
    void backupTampering_data()
    {
        QTest::addColumn<QString>("field");
        for (const QString &field : { QStringLiteral("iv"), QStringLiteral("data"), QStringLiteral("salt"),
                                      QStringLiteral("mac"), QStringLiteral("iterations"), QStringLiteral("version") })
            QTest::newRow(qPrintable(field)) << field;
    }
    void backupTampering()
    {
        QFETCH(QString, field);
        const QString backup = m_dir->path() + "/backup.sgb";
        Account account;
        account.setName("fixture"); account.setIssuer("Steam"); account.setSecret(QByteArray(20, 's'));
        QString error;
        QVERIFY(AccountStorage::exportBackup(backup, "fixture-password", { &account }, &error));
        QFile file(backup);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QJsonObject envelope = QJsonDocument::fromJson(file.readAll()).object();
        file.close();
        if (field == "iterations")
            envelope.insert(field, 100001);
        else if (field == "version") {
            envelope.insert(field, 1);
            envelope.insert("kdf", "pbkdf2-sha1");
        } else {
            QByteArray value = QByteArray::fromBase64(envelope.value(field).toString().toLatin1());
            value[0] = char(value.at(0) ^ 1);
            envelope.insert(field, QString::fromLatin1(value.toBase64()));
        }
        QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        const QByteArray bytes = QJsonDocument(envelope).toJson();
        QCOMPARE(file.write(bytes), qint64(bytes.size()));
        file.close();
        QList<Account*> imported;
        QVERIFY(!AccountStorage::importBackup(backup, "fixture-password", &imported, &error));
        QVERIFY(imported.isEmpty());
    }
    void legacyBackupV1Loads()
    {
        QList<Account*> imported;
        QString error;
        QVERIFY2(AccountStorage::importBackup(QFINDTESTDATA("fixtures/backup-v1.sgb"),
                    "fixture-password", &imported, &error), qPrintable(error));
        QCOMPARE(imported.size(), 1);
        QCOMPARE(imported.first()->name(), QStringLiteral("legacy-fixture"));
        QCOMPARE(imported.first()->secret(), QByteArray(20, 's'));
        qDeleteAll(imported);
    }
    void referenceBackupV2Loads()
    {
        QList<Account*> imported;
        QString error;
        QVERIFY2(AccountStorage::importBackup(QFINDTESTDATA("fixtures/backup-v2.sgb"),
                    "fixture-password", &imported, &error), qPrintable(error));
        QCOMPARE(imported.size(), 1);
        QCOMPARE(imported.first()->name(), QStringLiteral("reference-v2"));
        QCOMPARE(imported.first()->secret(), QByteArray(20, 's'));
        qDeleteAll(imported);
    }
    void backupIterationLimit()
    {
        QFile fixture(QFINDTESTDATA("fixtures/backup-v1.sgb"));
        QVERIFY(fixture.open(QIODevice::ReadOnly));
        QJsonObject envelope = QJsonDocument::fromJson(fixture.readAll()).object();
        envelope.insert("iterations", 2147483647);
        const QString backup = m_dir->path() + "/invalid.sgb";
        QFile file(backup);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(QJsonDocument(envelope).toJson()); file.close();
        QList<Account*> imported;
        QString error;
        QVERIFY(!AccountStorage::importBackup(backup, "fixture-password", &imported, &error));
        QVERIFY(imported.isEmpty());
        QVERIFY(error.contains(QStringLiteral("Повреждённый")));
    }
    void failedLoadCannotOverwriteExport()
    {
        seed();
        removeFakeTokenKeys();
        AccountStorage storage;
        AccountModel model(&storage);
        const QString backup = m_dir->path() + "/existing.sgb";
        QFile file(backup);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("preserve this backup"); file.close();
        QVERIFY(!model.exportBackup(backup, "fixture-password"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), QByteArray("preserve this backup"));
    }
};

QTEST_GUILESS_MAIN(StorageTest)
#include "storage_test.moc"
