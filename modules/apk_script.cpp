/* Copyright (c) 2019-2026 hors<horsicq@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "apk_script.h"

#if defined(QT_SCRIPT_LIB)
#include <QScriptEngine>
#elif defined(QT_QML_LIB)
#include <QJSEngine>
#endif

APK_Script::APK_Script(XAPK *pAPK, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct)
    : JAR_Script(pAPK, filePart, scanOptions, pPdStruct)
{
    this->m_pAPK = pAPK;

    XArchive::RECORD record = pAPK->getArchiveRecord("AndroidManifest.xml", getArchiveRecords(), pPdStruct);

    QByteArray baAndroidManifest = XArchives::decompress(pAPK->getDevice(), &record, pPdStruct);
    if (baAndroidManifest.size() > 0) {
        m_sAndroidManifest = XAndroidBinary::getDecoded(&baAndroidManifest, pPdStruct);
    }
}

APK_Script::~APK_Script()
{
}

QString APK_Script::getAndroidManifest()
{
    return m_sAndroidManifest;
}

QString APK_Script::getAndroidManifestRecord(const QString &sRecord)
{
    QString sResult;
    QString sRegex = sRecord + "=\"(.*?)\"";

    sResult = XBinary::regExp(sRegex, m_sAndroidManifest, 1);

    return sResult;
}

#if defined(QT_SCRIPT_LIB) || defined(QT_QML_LIB)
namespace {
#if defined(QT_SCRIPT_LIB)
using ApkScriptValue = QScriptValue;
using ApkScriptEngine = QScriptEngine;
#else
using ApkScriptValue = QJSValue;
using ApkScriptEngine = QJSEngine;
#endif

constexpr qint32 APK_SCRIPT_MAX_BYTES = 4 * 1024 * 1024;

bool boundedNumber(const ApkScriptValue &value, qint32 nLimit, qint32 *pNumber)
{
    if (!value.isNumber()) return false;
    const double n = value.toNumber();
    if (!(n >= 0 && n <= nLimit)) return false;
    *pNumber = (qint32)n;
    return n == *pNumber;
}

ApkScriptValue scriptBytes(ApkScriptEngine *pEngine, const QByteArray &baBytes)
{
    ApkScriptValue result = pEngine->newArray((quint32)baBytes.size());
    for (qint32 i = 0; i < baBytes.size(); ++i) result.setProperty((quint32)i, ApkScriptValue((int)(quint8)baBytes.at(i)));
    return result;
}
}  // namespace

ApkScriptEngine *APK_Script::scriptEngine()
{
#if defined(QT_SCRIPT_LIB)
    return QScriptable::engine();
#else
    return qjsEngine(this);
#endif
}

bool APK_Script::readMember(const QString &sName, qint32 nMaxOutput, qint32 nMaxInput, bool bPrefix, QByteArray *pBytes)
{
    XBinary::PDSTRUCT *pPdStruct = getPdStruct();
    const XArchive::RECORD record = XArchive::getArchiveRecord(sName, getArchiveRecords(), pPdStruct);
    const qint64 nPacked = record.nDataSize, nUnpacked = record.spInfo.nUncompressedSize;
    if (record.spInfo.sRecordName.isEmpty() || record.mapProperties.value(XBinary::FPART_PROP_ISFOLDER).toBool() || nPacked < 0 || nUnpacked < 0 ||
        !XBinary::isPdStructNotCanceled(pPdStruct) || (bPrefix && (!nPacked || !nUnpacked)) ||
        (!bPrefix && (nPacked > nMaxInput || nUnpacked > nMaxOutput))) return false;

    const XZip::ZIP_DIRECTORY directory = m_pAPK->readDirectory(m_pAPK->findECDOffset(pPdStruct), pPdStruct);
    const qint64 nLocalLimit = directory.nCentralDirectoryOffset;
    const qint32 nMethod = record.mapProperties.value(XBinary::FPART_PROP_TYPE, -1).toInt();
    const quint16 nFlags = (quint16)record.mapProperties.value(XBinary::FPART_PROP_FLAGS).toUInt();
    // XZip has already checked that the central and local headers agree.
    if (!directory.bValid || directory.bZip64 || record.nDataOffset < (qint64)sizeof(XZip::LOCALFILEHEADER) || record.nDataOffset > nLocalLimit ||
        nPacked > nLocalLimit - record.nDataOffset || (nFlags & 0x41U) || (nMethod != XZip::CMETHOD_STORE && nMethod != XZip::CMETHOD_DEFLATE) ||
        !XBinary::isPdStructNotCanceled(pPdStruct)) return false;

    const qint32 nOutput = bPrefix ? (qint32)qMin((qint64)nMaxOutput, nUnpacked) : nMaxOutput;
    qint64 nRead = qMin((qint64)nMaxInput, nPacked);
    if (bPrefix && nMethod == XZip::CMETHOD_STORE) nRead = qMin(nRead, (qint64)nOutput);
    const QByteArray baPacked = nRead ? m_pAPK->read_array(record.nDataOffset, nRead) : QByteArray();
    if (baPacked.size() != nRead) return false;
    if (nMethod == XZip::CMETHOD_DEFLATE) return XDeflateDecoder::decompressRaw(baPacked, nOutput, bPrefix, pBytes, pPdStruct);
    *pBytes = baPacked;
    return true;
}

ApkScriptValue APK_Script::readArchiveMember(const QString &sName, const ApkScriptValue &maxSize)
{
    ApkScriptEngine *pEngine = scriptEngine();
    QByteArray baBytes;
    qint32 nMaxSize;
    if (!pEngine || !boundedNumber(maxSize, APK_SCRIPT_MAX_BYTES, &nMaxSize) || !readMember(sName, nMaxSize, nMaxSize, false, &baBytes))
        return ApkScriptValue(ApkScriptValue::NullValue);
    return scriptBytes(pEngine, baBytes);
}

ApkScriptValue APK_Script::readArchiveMemberPart(const QString &sName, const ApkScriptValue &maxOutput, const ApkScriptValue &maxInput)
{
    ApkScriptEngine *pEngine = scriptEngine();
    QByteArray baBytes;
    qint32 nMaxOutput, nMaxInput;
    if (!pEngine || !boundedNumber(maxOutput, APK_SCRIPT_MAX_BYTES, &nMaxOutput) || !boundedNumber(maxInput, APK_SCRIPT_MAX_BYTES, &nMaxInput) ||
        !readMember(sName, nMaxOutput, nMaxInput, true, &baBytes)) return ApkScriptValue(ApkScriptValue::NullValue);
    return scriptBytes(pEngine, baBytes);
}

ApkScriptValue APK_Script::inflateRaw(const ApkScriptValue &bytes, const ApkScriptValue &maxOutput, bool bPrefix)
{
    const ApkScriptValue nullValue(ApkScriptValue::NullValue);
    ApkScriptEngine *pEngine = scriptEngine();
    qint32 nMaxOutput, nInputSize;
    if (!pEngine || !bytes.isArray() || !boundedNumber(maxOutput, APK_SCRIPT_MAX_BYTES, &nMaxOutput) ||
        !boundedNumber(bytes.property(QStringLiteral("length")), APK_SCRIPT_MAX_BYTES, &nInputSize)) return nullValue;

    QByteArray baInput(nInputSize, Qt::Uninitialized);
    for (qint32 i = 0; i < nInputSize; ++i) {
        qint32 nByte;
        if (!boundedNumber(bytes.property((quint32)i), 255, &nByte)) return nullValue;
        baInput[i] = (char)nByte;
    }
    QByteArray baOutput;
    if (!XDeflateDecoder::decompressRaw(baInput, nMaxOutput, bPrefix, &baOutput, getPdStruct())) return nullValue;
    return scriptBytes(pEngine, baOutput);
}

ApkScriptValue APK_Script::getSigningBlockIDs()
{
    ApkScriptEngine *pEngine = scriptEngine();
    if (!pEngine) return ApkScriptValue(ApkScriptValue::NullValue);
    const QList<quint32> listIDs = m_pAPK->getAPKSigningBlockIDs(getPdStruct());
    ApkScriptValue result = pEngine->newArray((quint32)listIDs.size());
    for (qint32 i = 0; i < listIDs.size(); ++i) result.setProperty((quint32)i, ApkScriptValue((double)listIDs.at(i)));
    return result;
}
#endif
