/* Copyright (c) 2026 hors<horsicq@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "xscanengineprocess.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSettings>
#include <algorithm>

namespace {
const char *g_pszCollectionProgressFileName = "scan.ini";
const char *g_pszCollectionProgressCurrentFile = "CurrentFile";

QString getNormalizedPath(const QString &sFileName)
{
    QString sResult;

    if (!sFileName.isEmpty()) {
        sResult = QDir::cleanPath(QFileInfo(sFileName).absoluteFilePath());
    }

    return sResult;
}

bool isSameFileName(const QString &sFileName1, const QString &sFileName2)
{
    bool bResult = false;

    if (!sFileName1.isEmpty() && !sFileName2.isEmpty()) {
#ifdef Q_OS_WIN
        bResult = (QString::compare(getNormalizedPath(sFileName1), getNormalizedPath(sFileName2), Qt::CaseInsensitive) == 0);
#else
        bResult = (getNormalizedPath(sFileName1) == getNormalizedPath(sFileName2));
#endif
    }

    return bResult;
}

QString getCollectionDirectory(const QString &path)
{
    return path.isEmpty() ? QStringLiteral("collection") : path;
}

QString progressFileName(const QString &resultDirectory)
{
    return QDir(getCollectionDirectory(resultDirectory)).filePath(g_pszCollectionProgressFileName);
}

bool isCollectionProgress(const QString &path)
{
    const QFileInfo file(path);
    if (!file.isFile() || file.isSymLink()) return false;
    QSettings settings(path, QSettings::IniFormat);
    return settings.contains("CurrentFolder") && settings.contains(g_pszCollectionProgressCurrentFile) &&
           settings.allKeys().size() == 2 && settings.status() == QSettings::NoError;
}

bool writeCollectionProgress(const QString &path, const QString &folder, const QString &file)
{
    QSettings settings(path, QSettings::IniFormat);
    settings.setValue("CurrentFolder", QDir::toNativeSeparators(getNormalizedPath(folder)));
    settings.setValue(g_pszCollectionProgressCurrentFile, QDir::toNativeSeparators(getNormalizedPath(file)));
    settings.sync();
    return settings.status() == QSettings::NoError;
}

// XBinary::findFiles returns absolute paths and does not traverse symlinks.
void excludeNestedOutput(QList<QString> &files, const QString &input, const QString &output)
{
#ifdef Q_OS_WIN
    const Qt::CaseSensitivity sensitivity = Qt::CaseInsensitive;
#else
    const Qt::CaseSensitivity sensitivity = Qt::CaseSensitive;
#endif
    const QString inputPrefix = input.endsWith('/') ? input : input + '/';
    const QString outputPrefix = output.endsWith('/') ? output : output + '/';
    if (!outputPrefix.startsWith(inputPrefix, sensitivity)) return;

    files.erase(std::remove_if(files.begin(), files.end(), [&](const QString &file) {
        return file.startsWith(outputPrefix, sensitivity);
    }), files.end());
}
}  // namespace

XScanEngineProcess::XScanEngineProcess(XScanEngine *pScanEngine, QObject *pParent) : XThreadObject(pParent)
{
    m_pScanEngine = pScanEngine;
    m_pDevice = nullptr;
    m_pData = nullptr;
    m_nDataSize = 0;
    m_pScanOptions = nullptr;
    m_pScanResult = nullptr;
    m_scanType = SCAN_TYPE_UNKNOWN;
    m_pPdStruct = nullptr;

    if (m_pScanEngine) {
        connect(m_pScanEngine, SIGNAL(errorMessage(QString)), this, SIGNAL(errorMessage(QString)));
        connect(m_pScanEngine, SIGNAL(warningMessage(QString)), this, SIGNAL(warningMessage(QString)));
        connect(m_pScanEngine, SIGNAL(infoMessage(QString)), this, SIGNAL(infoMessage(QString)));
    }
}

QString XScanEngineProcess::getCollectionCurrentFile(const QString &sCollectionDirectory)
{
    QString sResult;
    // Also accept a direct path when reading a saved checkpoint.
    const QFileInfo info(sCollectionDirectory);
    const QString sProgressFileName = info.isFile() && info.fileName().compare(g_pszCollectionProgressFileName, Qt::CaseInsensitive) == 0
                                         ? sCollectionDirectory : progressFileName(sCollectionDirectory);

    if (isCollectionProgress(sProgressFileName)) {
        QSettings settings(sProgressFileName, QSettings::IniFormat);
        sResult = settings.value(g_pszCollectionProgressCurrentFile).toString();

        if (isSameFileName(sResult, sProgressFileName)) {
            sResult.clear();
        }
    }

    return sResult;
}

void XScanEngineProcess::setData(const QString &sFileName, XScanEngine::SCAN_OPTIONS *pScanOptions, XScanEngine::SCAN_RESULT *pScanResult, XBinary::PDSTRUCT *pPdStruct)
{
    this->m_sFileName = sFileName;
    this->m_pScanOptions = pScanOptions;
    this->m_pScanResult = pScanResult;
    this->m_scanType = SCAN_TYPE_FILE;
    this->m_pPdStruct = pPdStruct;
}

void XScanEngineProcess::setData(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pScanOptions, XScanEngine::SCAN_RESULT *pScanResult, XBinary::PDSTRUCT *pPdStruct)
{
    this->m_pDevice = pDevice;
    this->m_pScanOptions = pScanOptions;
    this->m_pScanResult = pScanResult;
    this->m_scanType = SCAN_TYPE_DEVICE;
    this->m_pPdStruct = pPdStruct;
}

void XScanEngineProcess::setData(char *pData, qint32 nDataSize, XScanEngine::SCAN_OPTIONS *pScanOptions, XScanEngine::SCAN_RESULT *pScanResult,
                                 XBinary::PDSTRUCT *pPdStruct)
{
    this->m_pData = pData;
    this->m_nDataSize = nDataSize;
    this->m_pScanOptions = pScanOptions;
    this->m_pScanResult = pScanResult;
    this->m_scanType = SCAN_TYPE_MEMORY;
    this->m_pPdStruct = pPdStruct;
}

void XScanEngineProcess::setData(const QString &sDirectoryName, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    this->m_sDirectoryName = sDirectoryName;
    this->m_pScanOptions = pScanOptions;
    this->m_scanType = SCAN_TYPE_DIRECTORY;
    this->m_pPdStruct = pPdStruct;
}

void XScanEngineProcess::process()
{
    emit scanStarted();
    QElapsedTimer elapsedTimer;
    elapsedTimer.start();

    if (m_pScanEngine) {
        XBinary::PDSTRUCT _pdStruct = {};
        XBinary::PDSTRUCT *pPdStruct = m_pPdStruct;

        if (!pPdStruct) {
            pPdStruct = &_pdStruct;
        }

        qint32 nFreeIndex = XBinary::getFreeIndex(pPdStruct);
        XBinary::setPdStructInit(pPdStruct, nFreeIndex, 0);

        if (m_scanType == SCAN_TYPE_FILE) {
            if ((m_pScanResult) && (m_pScanOptions) && (m_sFileName != "")) {
                XBinary::setPdStructStatus(pPdStruct, nFreeIndex, tr("File scan"));

                emit scanFileStarted(m_sFileName);

                *m_pScanResult = m_pScanEngine->scanFile(m_sFileName, m_pScanOptions, pPdStruct);

                emit scanResult(*m_pScanResult);
            }
        } else if (m_scanType == SCAN_TYPE_DEVICE) {
            if ((m_pDevice) && (m_pScanResult) && (m_pScanOptions)) {
                XBinary::setPdStructStatus(pPdStruct, nFreeIndex, tr("Device scan"));

                *m_pScanResult = m_pScanEngine->scanDevice(m_pDevice, m_pScanOptions, pPdStruct);

                emit scanResult(*m_pScanResult);
            }
        } else if (m_scanType == SCAN_TYPE_MEMORY) {
            if ((m_pData) && (m_nDataSize > 0) && (m_pScanResult) && (m_pScanOptions)) {
                XBinary::setPdStructStatus(pPdStruct, nFreeIndex, tr("Memory scan"));

                *m_pScanResult = m_pScanEngine->scanMemory(m_pData, m_nDataSize, m_pScanOptions, pPdStruct);

                emit scanResult(*m_pScanResult);
            }
        } else if (m_scanType == SCAN_TYPE_DIRECTORY && !m_sDirectoryName.isEmpty() && m_pScanOptions) {
            processDirectory(pPdStruct, nFreeIndex);
        }

        XBinary::setPdStructFinished(pPdStruct, nFreeIndex);
    }

    emit scanFinished(elapsedTimer.elapsed());
}

void XScanEngineProcess::processDirectory(XBinary::PDSTRUCT *pPdStruct, qint32 nFreeIndex)
{
    XBinary::setPdStructStatus(pPdStruct, nFreeIndex, tr("Directory scan"));
    const QString input = QFileInfo(m_sDirectoryName).canonicalFilePath();
    QString progressPath;
    QString output;
    if (m_pScanOptions->bCollection) {
        const QString result = getCollectionDirectory(m_pScanOptions->sCollectionResultDirectory);
        if (!QDir().mkpath(result)) {
            emit errorMessage(tr("Cannot create result directory: %1").arg(result));
            return;
        }

        output = QFileInfo(result).canonicalFilePath();
        if (output.isEmpty() || isSameFileName(input, output)) {
            emit errorMessage(tr("Select a result directory different from the source directory."));
            return;
        }

        progressPath = progressFileName(result);
        const QFileInfo existing(progressPath);
        if (existing.isSymLink() || (existing.exists() && !isCollectionProgress(progressPath))) {
            emit errorMessage(tr("Cannot replace an unrelated progress file: %1").arg(progressPath));
            return;
        }
    }

    QList<QString> files;
    XBinary::findFiles(m_sDirectoryName, &files, m_pScanOptions->bSubdirectories, 0, pPdStruct);
    if (!output.isEmpty()) excludeNestedOutput(files, input, output);
    if (!XBinary::isPdStructNotCanceled(pPdStruct)) return;

    int start = 0;
    const QString &resume = m_pScanOptions->sCollectionStartFile;
    if (!resume.isEmpty()) {
        while (start < files.size() && !isSameFileName(files.at(start), resume)) ++start;
        if (start == files.size()) {
            start = 0;
            emit warningMessage(tr("Cannot resume from the file, scanning all files"));
        }
    }

    XBinary::setPdStructTotal(pPdStruct, nFreeIndex, files.size());
    XHandler handler;
    QString firstError;
    int transferErrors = 0;
    // A batch can encounter many collisions. Report a single summary to the GUI.
    connect(&handler, &XHandler::errorMessage, this, [&](const QString &message) {
        if (transferErrors++ == 0) firstError = message;
    }, Qt::DirectConnection);

    for (int i = start; i < files.size() && XBinary::isPdStructNotCanceled(pPdStruct); ++i) {
        const QString &fileName = files.at(i);
        XBinary::setPdStructCurrent(pPdStruct, nFreeIndex, i);
        XBinary::setPdStructStatus(pPdStruct, nFreeIndex, fileName);
        if (!progressPath.isEmpty() && !writeCollectionProgress(progressPath, m_sDirectoryName, fileName)) {
            emit errorMessage(tr("Cannot save scan progress: %1").arg(progressPath));
            return;
        }

        emit scanFileStarted(fileName);
        QFile file(fileName);
        if (!file.open(QIODevice::ReadOnly)) continue;

        XScanEngine::SCAN_RESULT result = _scanDevice(&file, m_pScanOptions, pPdStruct);
        file.close();
        if (m_pScanOptions->bCollection) {
            handler.processCollectionRecords(result.listHandlers, pPdStruct);
        } else {
            handler.processRecords(&result.listHandlers, pPdStruct);
        }
    }

    if (transferErrors > 0) {
        emit errorMessage(transferErrors == 1 ? firstError : tr("File transfer errors: %1\n%2").arg(transferErrors).arg(firstError));
    }
    if (!progressPath.isEmpty() && XBinary::isPdStructNotCanceled(pPdStruct) && isCollectionProgress(progressPath)) {
        QFile::remove(progressPath);
    }
}

XScanEngine::SCAN_RESULT XScanEngineProcess::_scanDevice(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XScanEngine::SCAN_RESULT _scanResult = m_pScanEngine->scanDevice(pDevice, m_pScanOptions, pPdStruct);
    emit scanResult(_scanResult);

    // A move already consumes its input. Only append a removal for a real copy batch.
    if (pScanOptions->bCollection && pScanOptions->bCollectionCopyFiles && pScanOptions->bCollectionCopyRemove &&
        !pScanOptions->bCollectionCopyMoveToFirst && !pDevice->property("IsArchiveRecord").toBool() && !_scanResult.listHandlers.isEmpty()) {
        XHandler::addRecord_Remove(&_scanResult.listHandlers, XBinary::getDeviceFileName(pDevice));
    }

    if (m_pScanOptions->bCollection) {
        QSet<XBinary::FT> stFT = XFormats::getFileTypes(pDevice, XBinary::FT_FLAG_FORMATS, pPdStruct);

        if (m_pScanOptions->bIsArchivesScan) {
            bool bScanableArchive = false;

            if (stFT.contains(XBinary::FT_ZIP) || stFT.contains(XBinary::FT_7Z) || stFT.contains(XBinary::FT_RAR) || stFT.contains(XBinary::FT_CAB) ||
                stFT.contains(XBinary::FT_ISO9660)) {
                bScanableArchive = true;
            }

            if (bScanableArchive) {
                XBinary::FT _fileType = XBinary::_getPrefFileType(&stFT);

                XBinary *pArchive = XFormats::createClass(_fileType, pDevice, false, -1);

                XBinary::UNPACK_STATE state = {};
                QMap<XBinary::UNPACK_PROP, QVariant> mapProperties;

                QString sError;

                if (pArchive->initUnpack(&state, mapProperties, pPdStruct)) {
                    qint32 nFreeIndex = XBinary::getFreeIndex(pPdStruct);
                    XBinary::setPdStructInit(pPdStruct, nFreeIndex, state.nNumberOfRecords);

                    qint32 nCurrentIndex = 0;
                    for (qint32 i = 0; (i < 100000) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                        XBinary::ARCHIVERECORD archiveRecord = pArchive->infoCurrent(&state, pPdStruct);

                        if (!(archiveRecord.mapProperties.value(XBinary::FPART_PROP_ISFOLDER, false).toBool())) {
                            QIODevice *pArchiveRecord =
                                XBinary::createFileBuffer(archiveRecord.mapProperties.value(XBinary::FPART_PROP_UNCOMPRESSEDSIZE).toLongLong(), pPdStruct);

                            if (pArchiveRecord) {
                                if (pArchive->unpackCurrent(&state, pArchiveRecord, pPdStruct)) {
                                    QString sOriginalName = archiveRecord.mapProperties.value(XBinary::FPART_PROP_ORIGINALNAME).toString();

                                    XBinary::setPdStructStatus(pPdStruct, nFreeIndex, sOriginalName);

                                    pArchiveRecord->setProperty("IsArchiveRecord", true);
                                    pArchiveRecord->setProperty("FileName", XBinary::getDeviceDirectory(pDevice) + QDir::separator() +
                                                                                XBinary::getDeviceFileBaseName(pDevice) + "_ARCHIVE_RECORD_" + sOriginalName);

                                    _scanDevice(pArchiveRecord, pScanOptions, pPdStruct);

                                    nCurrentIndex++;
                                } else {
                                    sError = "Cannot unpack the current record";
                                }
                            }

                            XBinary::freeFileBuffer(&pArchiveRecord);
                        }

                        if (!pArchive->moveToNext(&state, pPdStruct)) {
                            break;
                        }

                        XBinary::setPdStructCurrentIncrement(pPdStruct, nFreeIndex);
                    }

                    pArchive->finishUnpack(&state, pPdStruct);

                    XBinary::setPdStructFinished(pPdStruct, nFreeIndex);
                } else {
                    sError = "Cannot open archive";
                }

                if (pArchive) {
                    delete pArchive;
                }

                if (sError != "") {
                    QString sLogFile = getCollectionDirectory(pScanOptions->sCollectionResultDirectory) + QDir::separator() + "error.log";
                    XBinary::appendToFile(sLogFile, XBinary::getDeviceFileName(pDevice));
                    XBinary::appendToFile(sLogFile, sError.toUtf8());
                }
            }
        }
    }

    return _scanResult;
}
