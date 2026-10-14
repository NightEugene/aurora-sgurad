#include "qrscanner.h"

#include <QtGui/QRgb>
#include <QVideoFrame>
#include <QDebug>

#include <cstring>

extern "C" {
#include "3rdparty/quirc/quirc.h"
}

// Декодируем каждый N-й кадр: quirc на полном кадре камеры недёшев.
static const int FrameStride = 5;

QrScannerRunnable::QrScannerRunnable(QrScanner *scanner)
    : m_scanner(scanner)
    , m_quirc(quirc_new())
    , m_frameCounter(0)
    , m_width(0)
    , m_height(0)
{
}

QrScannerRunnable::~QrScannerRunnable()
{
    if (m_quirc)
        quirc_destroy(m_quirc);
}

QVideoFrame QrScannerRunnable::run(QVideoFrame *input,
                                   const QVideoSurfaceFormat &surfaceFormat,
                                   RunFlags flags)
{
    Q_UNUSED(surfaceFormat)
    Q_UNUSED(flags)

    if (m_scanner->m_active.load() != 0 && m_scanner->m_done.load() == 0
            && ++m_frameCounter % FrameStride == 0
            && m_quirc && input->isValid()) {
        if (input->map(QAbstractVideoBuffer::ReadOnly)) {
            processFrame(input);
            input->unmap();
        } else if (m_scanner->m_mapFailLogged.fetchAndStoreOrdered(1) == 0) {
            qWarning("QrScanner: не удалось отобразить кадр (format=%d) — "
                     "сканирование на этом устройстве недоступно",
                     (int)input->pixelFormat());
        }
    }
    return *input;
}

void QrScannerRunnable::processFrame(QVideoFrame *input)
{
    // YUV-форматы: плоскость 0 это Y (luma). RGB-форматы конвертируем в
    // grayscale (камера на устройстве отдаёт BGRA32).
    bool yuv = true;
    bool rgb24 = false;
    switch (input->pixelFormat()) {
    case QVideoFrame::Format_YUV420P:
    case QVideoFrame::Format_YV12:
    case QVideoFrame::Format_NV12:
    case QVideoFrame::Format_NV21:
    case QVideoFrame::Format_Y8:
        break;
    case QVideoFrame::Format_BGRA32:
    case QVideoFrame::Format_BGRA32_Premultiplied:
    case QVideoFrame::Format_ARGB32:
    case QVideoFrame::Format_ARGB32_Premultiplied:
    case QVideoFrame::Format_RGB32:
        yuv = false;
        break;
    case QVideoFrame::Format_RGB24:
        yuv = false;
        rgb24 = true;
        break;
    default:
        return;
    }

    const int w = input->width();
    const int h = input->height();
    if (w <= 0 || h <= 0)
        return;
    if (w != m_width || h != m_height) {
        if (quirc_resize(m_quirc, w, h) < 0)
            return;
        m_width = w;
        m_height = h;
    }

    int qw = 0, qh = 0;
    uint8_t *buffer = quirc_begin(m_quirc, &qw, &qh);
    if (!buffer || qw != w || qh != h)
        return;

    const uint8_t *plane = input->bits(0);
    const int stride = input->bytesPerLine(0);
    if (!plane || stride <= 0)
        return;
    if (yuv) {
        if (stride < w)
            return;
        for (int y = 0; y < h; ++y)
            memcpy(buffer + y * w, plane + y * stride, (size_t)w);
    } else {
        const int bytesPerPixel = rgb24 ? 3 : 4;
        if (stride < w * bytesPerPixel)
            return;
        // BGRA32/ARGB32/RGB32 в памяти little-endian совпадают с раскладкой QRgb.
        for (int y = 0; y < h; ++y) {
            const uint8_t *line = plane + y * stride;
            uint8_t *dst = buffer + y * w;
            if (rgb24) {
                for (int x = 0; x < w; ++x)
                    dst[x] = (uint8_t)qGray(line[x * 3], line[x * 3 + 1], line[x * 3 + 2]);
            } else {
                const QRgb *px = (const QRgb *)line;
                for (int x = 0; x < w; ++x)
                    dst[x] = (uint8_t)qGray(px[x]);
            }
        }
    }
    quirc_end(m_quirc);

    const int count = quirc_count(m_quirc);
    for (int i = 0; i < count; ++i) {
        struct quirc_code code;
        struct quirc_data data;
        quirc_extract(m_quirc, i, &code);
        if (quirc_decode(&code, &data) != QUIRC_SUCCESS)
            continue;
        m_scanner->m_done.store(1);
        // Сигнал уходит в GUI-поток через queued connection (QML AutoConnection).
        emit m_scanner->decoded(
            QString::fromUtf8((const char *)data.payload, data.payload_len));
        break;
    }
}

QrScanner::QrScanner(QObject *parent)
    : QAbstractVideoFilter(parent)
    , m_active(true)
    , m_done(false)
{
}

void QrScanner::setActive(bool active)
{
    if ((m_active.load() != 0) == active)
        return;
    m_active.store(active ? 1 : 0);
    if (active)
        m_done.store(0);
    emit activeChanged();
}

QVideoFilterRunnable *QrScanner::createFilterRunnable()
{
    return new QrScannerRunnable(this);
}
