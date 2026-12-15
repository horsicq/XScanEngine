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
#include "zip_script.h"

#include "xdeflatedecoder.h"

ZIP_Script::ZIP_Script(XZip *pZip, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct)
    : Archive_Script(pZip, filePart, scanOptions, pPdStruct), m_pZip(pZip)
{
}


QString ZIP_Script::getArchiveXmlFields(const QString &sMember, const QString &sNamespace, const QString &sParentPath, const QString &sFieldList)
{
    // Both compressed and uncompressed bytes are capped before allocation or decompression.
    constexpr qint64 MAX_BYTES = 4 * 1024 * 1024;
    const QStringList path = sParentPath.split('/', Qt::SkipEmptyParts);
    const QStringList fields = sFieldList.split(',', Qt::SkipEmptyParts);
    if (sMember.isEmpty() || sMember.size() > 256 || path.isEmpty() || path.size() > 16 || fields.isEmpty() || fields.size() > 32 ||
        sNamespace.size() > 512 || sParentPath.size() > 512 || sFieldList.size() > 1024) return QString();

    XBinary::PDSTRUCT *pd = getPdStruct();
    const QList<XArchive::RECORD> *records = getArchiveRecords();
    XArchive::RECORD record;
    int matches = 0;
    for (const XArchive::RECORD &item : *records) {
        const QString name = item.spInfo.sRecordName;
        const bool match = sMember.startsWith('.') ? name.endsWith(sMember, Qt::CaseInsensitive) : (name == sMember);
        if (match && !item.mapProperties.value(XBinary::FPART_PROP_ISFOLDER).toBool()) {
            record = item;
            if (++matches > 1) return QString();
        }
    }
    if (matches != 1 || !XBinary::isPdStructNotCanceled(pd)) return QString();
    const qint64 packed = record.nDataSize, unpacked = record.spInfo.nUncompressedSize;
    const qint32 method = record.mapProperties.value(XBinary::FPART_PROP_TYPE, -1).toInt();
    const quint16 flags = (quint16)record.mapProperties.value(XBinary::FPART_PROP_FLAGS).toUInt();
    const XZip::ZIP_DIRECTORY directory = m_pZip->readDirectory(m_pZip->findECDOffset(pd), pd);
    const qint64 localLimit = directory.nCentralDirectoryOffset;
    if (!directory.bValid || directory.bZip64 || directory.nNumberOfRecords != records->size() || packed < 0 || packed > MAX_BYTES || unpacked <= 0 || unpacked > MAX_BYTES ||
        record.nDataOffset < (qint64)sizeof(XZip::LOCALFILEHEADER) || record.nDataOffset > localLimit || packed > localLimit - record.nDataOffset ||
        (flags & 0x41U) || (method != XZip::CMETHOD_STORE && method != XZip::CMETHOD_DEFLATE)) return QString();
    QByteArray input = m_pZip->read_array(record.nDataOffset, packed);
    if (input.size() != packed) return QString();
    QByteArray xml;
    if (method == XZip::CMETHOD_STORE) {
        if (packed != unpacked) return QString();
        xml = input;
    } else if (!XDeflateDecoder::decompressRaw(input, (qint32)unpacked, false, &xml, pd) || xml.size() != unpacked) {
        return QString();
    }

    if (!record.mapProperties.contains(XBinary::FPART_PROP_RESULTCRC)) return QString();
    const quint32 crc = XBinary::_getCRC32(xml, 0xFFFFFFFF, XBinary::_getCRC32Table_EDB88320()) ^ 0xFFFFFFFF;
    if (crc != record.mapProperties.value(XBinary::FPART_PROP_RESULTCRC).toUInt()) return QString();
    return parseXmlFields(xml, sNamespace, sParentPath, sFieldList);
}
