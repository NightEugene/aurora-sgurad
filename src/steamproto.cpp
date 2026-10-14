#include "steamproto.h"

#include <cstring>

void ProtoWriter::writeVarint(QByteArray &out, quint64 value)
{
    while (value > 0x7F) {
        out.append((char)((value & 0x7F) | 0x80));
        value >>= 7;
    }
    out.append((char)(value & 0x7F));
}

void ProtoWriter::addKey(int field, int wireType)
{
    writeVarint(m_data, (quint64)((field << 3) | wireType));
}

void ProtoWriter::addVarint(int field, quint64 value)
{
    addKey(field, 0);
    writeVarint(m_data, value);
}

void ProtoWriter::addInt32(int field, qint32 value)
{
    addKey(field, 0);
    // int32 кодируется как 64-битный varint с sign extension
    writeVarint(m_data, (quint64)(qint64)value);
}

void ProtoWriter::addFixed64(int field, quint64 value)
{
    addKey(field, 1);
    for (int i = 0; i < 8; ++i)
        m_data.append((char)((value >> (i * 8)) & 0xFF));
}

void ProtoWriter::addFixed32(int field, quint32 value)
{
    addKey(field, 5);
    for (int i = 0; i < 4; ++i)
        m_data.append((char)((value >> (i * 8)) & 0xFF));
}

void ProtoWriter::addString(int field, const QString &value)
{
    addBytes(field, value.toUtf8());
}

void ProtoWriter::addBytes(int field, const QByteArray &value)
{
    addKey(field, 2);
    writeVarint(m_data, (quint64)value.size());
    m_data.append(value);
}

ProtoReader::ProtoReader(const QByteArray &data)
    : m_valid(true)
{
    int pos = 0;
    while (pos < data.size()) {
        quint64 key = 0;
        int shift = 0;
        while (true) {
            if (pos >= data.size() || shift > 63) {
                m_valid = false;
                return;
            }
            const quint8 b = (quint8)data.at(pos++);
            key |= (quint64)(b & 0x7F) << shift;
            if (!(b & 0x80))
                break;
            shift += 7;
        }
        const int field = (int)(key >> 3);
        const int wireType = (int)(key & 7);

        Field f;
        f.wireType = wireType;
        f.varint = 0;
        switch (wireType) {
        case 0: {
            quint64 value = 0;
            int vshift = 0;
            while (true) {
                if (pos >= data.size() || vshift > 63) {
                    m_valid = false;
                    return;
                }
                const quint8 b = (quint8)data.at(pos++);
                value |= (quint64)(b & 0x7F) << vshift;
                if (!(b & 0x80))
                    break;
                vshift += 7;
            }
            f.varint = value;
            break;
        }
        case 1: {
            if (pos + 8 > data.size()) {
                m_valid = false;
                return;
            }
            quint64 value = 0;
            for (int i = 0; i < 8; ++i)
                value |= (quint64)(quint8)data.at(pos++) << (i * 8);
            f.varint = value;
            break;
        }
        case 5: {
            if (pos + 4 > data.size()) {
                m_valid = false;
                return;
            }
            quint64 value = 0;
            for (int i = 0; i < 4; ++i)
                value |= (quint64)(quint8)data.at(pos++) << (i * 8);
            f.varint = value;
            break;
        }
        case 2: {
            quint64 len = 0;
            int lshift = 0;
            while (true) {
                if (pos >= data.size() || lshift > 63) {
                    m_valid = false;
                    return;
                }
                const quint8 b = (quint8)data.at(pos++);
                len |= (quint64)(b & 0x7F) << lshift;
                if (!(b & 0x80))
                    break;
                lshift += 7;
            }
            if (len > (quint64)(data.size() - pos)) {
                m_valid = false;
                return;
            }
            f.blob = data.mid(pos, (int)len);
            pos += (int)len;
            break;
        }
        default:
            m_valid = false;
            return;
        }
        m_fields[field].append(f);
    }
}

bool ProtoReader::hasVarint(int field) const
{
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i)
        if (list.at(i).wireType == 0 || list.at(i).wireType == 1 || list.at(i).wireType == 5)
            return true;
    return false;
}

quint64 ProtoReader::varint(int field, quint64 def) const
{
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i)
        if (list.at(i).wireType == 0 || list.at(i).wireType == 1 || list.at(i).wireType == 5)
            return list.at(i).varint;
    return def;
}

QList<quint64> ProtoReader::varints(int field) const
{
    QList<quint64> out;
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i) {
        const Field &f = list.at(i);
        if (f.wireType == 0 || f.wireType == 1 || f.wireType == 5) {
            out.append(f.varint);
        } else if (f.wireType == 2) {
            // packed: подряд идущие varint'ы
            int pos = 0;
            while (pos < f.blob.size()) {
                quint64 value = 0;
                int shift = 0;
                while (true) {
                    if (pos >= f.blob.size() || shift > 63)
                        return out;
                    const quint8 b = (quint8)f.blob.at(pos++);
                    value |= (quint64)(b & 0x7F) << shift;
                    if (!(b & 0x80))
                        break;
                    shift += 7;
                }
                out.append(value);
            }
        }
    }
    return out;
}

bool ProtoReader::boolean(int field, bool def) const
{
    if (!hasVarint(field))
        return def;
    return varint(field) != 0;
}

float ProtoReader::floatVal(int field, float def) const
{
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i) {
        if (list.at(i).wireType == 5) {
            const quint32 v = (quint32)list.at(i).varint;
            float f;
            memcpy(&f, &v, 4);
            return f;
        }
    }
    return def;
}

QString ProtoReader::string(int field) const
{
    return QString::fromUtf8(bytes(field));
}

QByteArray ProtoReader::bytes(int field) const
{
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i)
        if (list.at(i).wireType == 2)
            return list.at(i).blob;
    return QByteArray();
}

QList<ProtoReader> ProtoReader::messages(int field) const
{
    QList<ProtoReader> out;
    const QList<Field> list = m_fields.value(field);
    for (int i = 0; i < list.size(); ++i) {
        if (list.at(i).wireType == 2) {
            ProtoReader reader(list.at(i).blob);
            if (reader.isValid())
                out.append(reader);
        }
    }
    return out;
}
