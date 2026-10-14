#ifndef STEAMPROTO_H
#define STEAMPROTO_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QString>

// Минимальный protobuf-кодек (varint, fixed32/64, length-delimited)
// под конкретные сообщения IAuthenticationService/ITwoFactorService.

class ProtoWriter
{
public:
    void addVarint(int field, quint64 value);
    void addInt32(int field, qint32 value);
    void addFixed64(int field, quint64 value);
    void addFixed32(int field, quint32 value);
    void addString(int field, const QString &value);
    void addBytes(int field, const QByteArray &value);

    QByteArray result() const { return m_data; }

private:
    void addKey(int field, int wireType);
    static void writeVarint(QByteArray &out, quint64 value);

    QByteArray m_data;
};

class ProtoReader
{
public:
    explicit ProtoReader(const QByteArray &data);

    bool isValid() const { return m_valid; }

    bool hasVarint(int field) const;
    quint64 varint(int field, quint64 def = 0) const;
    QList<quint64> varints(int field) const; // repeated uint64 (обычные и packed)
    bool boolean(int field, bool def = false) const;
    float floatVal(int field, float def = 0.0f) const;
    QString string(int field) const;
    QByteArray bytes(int field) const;
    QList<ProtoReader> messages(int field) const;

private:
    struct Field {
        int wireType;
        quint64 varint;
        QByteArray blob;
    };

    QHash<int, QList<Field> > m_fields;
    bool m_valid;
};

#endif
