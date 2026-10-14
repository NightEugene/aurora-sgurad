#ifndef QRSCANNER_H
#define QRSCANNER_H

#include <QAbstractVideoFilter>
#include <QAtomicInt>
#include <QVideoFilterRunnable>

struct quirc;

class QrScanner;

class QrScannerRunnable : public QVideoFilterRunnable
{
public:
    explicit QrScannerRunnable(QrScanner *scanner);
    ~QrScannerRunnable();

    QVideoFrame run(QVideoFrame *input, const QVideoSurfaceFormat &surfaceFormat,
                    RunFlags flags) Q_DECL_OVERRIDE;

private:
    void processFrame(QVideoFrame *input);

    QrScanner *m_scanner;
    struct quirc *m_quirc;
    int m_frameCounter;
    int m_width;
    int m_height;
};

class QrScanner : public QAbstractVideoFilter
{
    Q_OBJECT
    Q_PROPERTY(bool active READ active WRITE setActive NOTIFY activeChanged)

public:
    explicit QrScanner(QObject *parent = 0);

    bool active() const { return m_active.load() != 0; }
    void setActive(bool active);

    QVideoFilterRunnable *createFilterRunnable() Q_DECL_OVERRIDE;

signals:
    void activeChanged();
    void decoded(const QString &text);

private:
    friend class QrScannerRunnable;
    QAtomicInt m_active;
    QAtomicInt m_done;
    QAtomicInt m_mapFailLogged;
};

#endif
