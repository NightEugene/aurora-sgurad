// Подмена аппаратных операций только в тестовом исполняемом файле.
// Ключи существуют в памяти; этот файл не входит в приложение.
#include "fakekeystore.h"
#include "accountstorage.h"

#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>

namespace {
QHash<QString, QCA::SymmetricKey> keys;
bool available = true;
}

void resetFakeKeyStore()
{
    keys.clear();
    available = true;
}

void removeFakeTokenKeys()
{
    keys.clear();
}

void setFakeKeyStoreAvailable(bool value)
{
    available = value;
}

bool AccountStorage::ensureTokenKey(bool allowCreate)
{
    if (!available)
        return false;
    const QString id = storageDir() + '/' + m_entryName;
    if (!keys.contains(id)) {
        if (!allowCreate)
            return false;
        keys.insert(id, QCA::SymmetricKey(32));
    }
    m_tokenKey = keys.value(id);
    return m_tokenKey.size() == 32;
}

QByteArray AccountStorage::encrypt(const QByteArray &plain) const
{
    const QByteArray iv = QCA::Random::randomArray(16).toByteArray();
    const QByteArray cipher = aesCrypt(QCA::Encode, m_tokenKey, iv, plain, QString());
    if (cipher.isEmpty())
        return QByteArray();
    QJsonObject envelope;
    envelope.insert("backend", "keystore");
    envelope.insert("key", m_entryName);
    envelope.insert("iv", QString::fromLatin1(iv.toBase64()));
    envelope.insert("data", QString::fromLatin1(cipher.toBase64()));
    return QJsonDocument(envelope).toJson(QJsonDocument::Compact);
}

QByteArray AccountStorage::decrypt(const QByteArray &iv, const QByteArray &cipher) const
{
    return aesCrypt(QCA::Decode, m_tokenKey, QByteArray::fromBase64(iv),
                    QByteArray::fromBase64(cipher), QString());
}
