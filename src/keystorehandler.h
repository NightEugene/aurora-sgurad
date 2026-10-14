#ifndef KEYSTOREHANDLER_H
#define KEYSTOREHANDLER_H

#include <QThread>
#include <QSemaphore>

// Поток обработчика запросов QCA-провайдера (qca-aurora-pkcs11):
// отвечает на события Password(PIN), KeyStoreId, KeyStoreName,
// KeyStoreEntryName, KeyStorePkcs11Provider, KeyType.
// Должен жить в отдельном потоке, иначе дедлок (см. примеры Авроры).
class KeystoreHandler : public QThread
{
    Q_OBJECT

public:
    KeystoreHandler(const QString &entryName, QObject *parent = 0);

    // Блокирующее ожидание регистрации EventHandler в рабочем потоке.
    bool waitReady(int msecs = 5000);

signals:
    void ready();

protected:
    void run() Q_DECL_OVERRIDE;

private:
    const QString m_entryName;
    QSemaphore m_ready;
};

#endif
