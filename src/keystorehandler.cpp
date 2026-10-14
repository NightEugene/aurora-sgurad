#include "keystorehandler.h"

#include <QFile>
#include <QtCrypto>
#include <cstdio>

namespace {

const QString ksUserapp = QStringLiteral("USERAPP");
const QString ksName = QStringLiteral("sguard");
const QString ksPin = QStringLiteral("0000");

class ClientAskHandler : public QObject
{
    Q_OBJECT

public:
    ClientAskHandler(const QString &entryName, QObject *parent = 0);

private slots:
    void eventReady(int id, const QCA::Event &event);

private:
    QCA::EventHandler m_handler;
    const QString m_entryName;
};

ClientAskHandler::ClientAskHandler(const QString &entryName, QObject *parent)
    : QObject(parent)
    , m_entryName(entryName)
{
    connect(&m_handler, SIGNAL(eventReady(int, const QCA::Event &)),
            SLOT(eventReady(int, const QCA::Event &)));
    m_handler.start();
}

void ClientAskHandler::eventReady(int id, const QCA::Event &event)
{
    std::fprintf(stderr, "sguard: [EV] event id=%d type=%d source=%d\n",
                 id, (int)event.type(), (int)event.source());
    if (event.isNull() || event.source() != QCA::Event::KeyStore)
        return;

    switch (event.type()) {
    case QCA::Event::Password:
        m_handler.submitPassword(id, QCA::SecureArray(ksPin.toUtf8()));
        break;
    case QCA::Event::KeyStoreId:
        m_handler.submitKeyStoreId(id, ksUserapp);
        break;
    case QCA::Event::KeyStoreName:
        m_handler.submitKeyStoreName(id, ksName);
        break;
    case QCA::Event::KeyStoreEntryName:
        m_handler.submitKeyStoreEntryName(id, m_entryName);
        break;
    case QCA::Event::KeyStorePkcs11Provider: {
        // На устройствах с TEE провайдер "cktee", без TEE — "Aurora-SoftHSM".
        const QString provider = QFile::exists(QStringLiteral("/etc/kcapi/qca_aurora_pkcs11/cktee"))
                ? QStringLiteral("cktee")
                : QStringLiteral("Aurora-SoftHSM");
        m_handler.submitKeyStorePkcs11Provider(id, provider);
        break;
    }
    case QCA::Event::KeyType:
        m_handler.submitKeyType(id, QStringLiteral("aes"));
        break;
    default:
        break;
    }
}

}

KeystoreHandler::KeystoreHandler(const QString &entryName, QObject *parent)
    : QThread(parent)
    , m_entryName(entryName)
{
}

bool KeystoreHandler::waitReady(int msecs)
{
    if (!isRunning())
        start();
    // Семафор сохраняет уведомление, даже если run() уже успел запуститься.
    if (!m_ready.tryAcquire(1, msecs))
        return false;
    m_ready.release();
    return true;
}

void KeystoreHandler::run()
{
    ClientAskHandler handler(m_entryName);
    m_ready.release();
    emit ready();
    exec();
}

#include "keystorehandler.moc"
