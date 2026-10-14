#include "accountstorage.h"
#include "keystorehandler.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <cstdio>

namespace {
const QString pkcs11Provider = QStringLiteral("qca-aurora-pkcs11");
const QString ksUserapp = QStringLiteral("USERAPP");
}

bool AccountStorage::ensureTokenKey(bool allowCreate)
{
    const auto failed = [](const char *stage) {
        std::fprintf(stderr, "sguard: KeyStore: %s\n", stage);
        const QString diagnostics = QCA::KeyStoreManager::diagnosticText();
        const QRegularExpression code(QStringLiteral("CKR_[A-Z_]+|open pkcs11 session error: [^\\r\\n]+"));
        auto matches = code.globalMatch(diagnostics);
        while (matches.hasNext())
            std::fprintf(stderr, "sguard: KeyStore: %s\n", matches.next().captured().toUtf8().constData());
        return false;
    };
    if (!QCA::isSupported("symmetrickey", pkcs11Provider)
            || !QCA::isSupported("aes256-cbc-pkcs7", pkcs11Provider))
        return failed("provider does not support AES-256-CBC/PKCS7 or symmetric keys");
    // Официальный ContainerTester включает log_level=5 для диагностики PKCS11.
    // Отладочные сообщения остаются в закрытом CLI-логе приложения.
    if (qEnvironmentVariableIsSet("SGUARD_CLI_DEBUG")) {
        QVariantMap config = QCA::getProviderConfig(pkcs11Provider);
        config.insert(QStringLiteral("log_level"), 5);
        QCA::setProviderConfig(pkcs11Provider, config);
    }

    if (!m_handler) {
        m_handler = new KeystoreHandler(m_entryName, this);
        if (!m_handler->waitReady())
            return failed("event handler startup timed out");
    }

    // Менеджер и RW-сессия живут столько же, сколько ключ.
    m_keyStoreManager = new QCA::KeyStoreManager;
    QCA::KeyStoreManager::start(pkcs11Provider);
    m_keyStoreManager->waitForBusyFinished();
    m_keyStoreManager->sync();
    m_keyStore = new QCA::KeyStore(ksUserapp, m_keyStoreManager);
    if (!m_keyStore->isValid())
        return failed("USERAPP store is unavailable");
    if (m_keyStore->name().startsWith(QStringLiteral("**********"))) {
        if (!allowCreate)
            return failed("existing data requires an initialized USERAPP store");
        if (m_keyStoreManager->initKeyStore(ksUserapp).isEmpty())
            return failed("USERAPP initialization failed");
        m_keyStoreManager->sync();
        delete m_keyStore;
        m_keyStore = new QCA::KeyStore(ksUserapp, m_keyStoreManager);
    }
    if (!m_keyStore->isValid())
        return failed("USERAPP store is unavailable after initialization");
    // Официальный пример продолжает работу независимо от результата этого
    // вызова. Провайдер 5.2.2 может не поддерживать переключение режима;
    // пригодность штатной сессии проверяется сохранением и чтением ключа ниже.
    if (!m_keyStore->switchOperatingMode(QCA::KeyStore::RWUserPKCS11))
        std::fprintf(stderr, "sguard: KeyStore: RW mode unavailable, checking default session\n");

    bool keyPresent = false;
    auto findKey = [this, &keyPresent]() -> QCA::SymmetricKey {
        keyPresent = false;
        const QList<QCA::KeyStoreEntry> entries = m_keyStore->entryList();
        for (QCA::KeyStoreEntry entry : entries) {
            if (entry.type() == QCA::KeyStoreEntry::TypeSymmetricKey
                    && entry.name() == m_entryName) {
                keyPresent = true;
                // В примере printEntries() обеспечивает доступ перед чтением ключа.
                if (!entry.ensureAvailable() || !entry.ensureAccess())
                    return QCA::SymmetricKey();
                return entry.symmetricKey();
            }
        }
        return QCA::SymmetricKey();
    };
    m_tokenKey = findKey();
    // В QCA 2.3.2 пустой default-контекст может иметь isNull()==false.
    // Официальный пример проверяет отсутствие ключа по size()==0.
    if (m_tokenKey.isNull() || m_tokenKey.size() == 0) {
        if (keyPresent)
            return failed("stored account key is inaccessible");
        if (!allowCreate)
            return failed("stored account key is missing");
        m_tokenKey = QCA::SymmetricKey(32, pkcs11Provider);
        if (m_tokenKey.isNull() || m_tokenKey.size() != 32)
            return failed("key generation failed");
        if (qEnvironmentVariableIsSet("SGUARD_CLI_DEBUG"))
            std::fprintf(stderr, "sguard: KeyStore: candidate provider=%s size=%d\n",
                         m_tokenKey.provider() ? m_tokenKey.provider()->name().toUtf8().constData() : "none",
                         m_tokenKey.size());
        // Работать с ключом, заново полученным из хранилища, а не с временным.
        m_tokenKey = findKey();
    }
    if (qEnvironmentVariableIsSet("SGUARD_CLI_DEBUG"))
        std::fprintf(stderr, "sguard: KeyStore: loaded provider=%s size=%d\n",
                     m_tokenKey.provider() ? m_tokenKey.provider()->name().toUtf8().constData() : "none",
                     m_tokenKey.size());
    if (m_tokenKey.isNull() || m_tokenKey.size() != 32)
        return failed("AES-256 key could not be reloaded from USERAPP");
    const QByteArray plain = "sguard keystore roundtrip probe";
    const QByteArray iv = QCA::Random::randomArray(16).toByteArray();
    const QByteArray cipher = aesCrypt(QCA::Encode, m_tokenKey, iv, plain, pkcs11Provider);
    if (cipher.isEmpty()
            || aesCrypt(QCA::Decode, m_tokenKey, iv, cipher, pkcs11Provider) != plain)
        return failed("stored key encryption/decryption check failed");
    std::fprintf(stderr, "sguard: KeyStore: stored AES-256 key verified\n");
    return true;
}

QByteArray AccountStorage::encrypt(const QByteArray &plain) const
{
    const QByteArray iv = QCA::Random::randomArray(16).toByteArray();
    const QByteArray cipher = aesCrypt(QCA::Encode, m_tokenKey, iv, plain, pkcs11Provider);
    if (cipher.isEmpty())
        return QByteArray();

    QJsonObject envelope;
    envelope.insert(QStringLiteral("backend"), QStringLiteral("keystore"));
    envelope.insert(QStringLiteral("key"), m_entryName);
    envelope.insert(QStringLiteral("iv"), QString::fromLatin1(iv.toBase64()));
    envelope.insert(QStringLiteral("data"), QString::fromLatin1(cipher.toBase64()));
    return QJsonDocument(envelope).toJson(QJsonDocument::Compact);
}

QByteArray AccountStorage::decrypt(const QByteArray &iv, const QByteArray &cipher) const
{
    return aesCrypt(QCA::Decode, m_tokenKey, QByteArray::fromBase64(iv),
                    QByteArray::fromBase64(cipher), pkcs11Provider);
}
