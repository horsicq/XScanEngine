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
#include "pe_script.h"
#include "native_scan_helpers.h"
#include "native_dotnet_helpers.h"
#include "xlzmadecoder.h"
#include "native_quicklz.h"
#include <QBuffer>
#include <QtEndian>
#include <zlib.h>

namespace {
class DevicePositionGuard {
public:
    explicit DevicePositionGuard(QIODevice *device) : m_device(device), m_position(device ? device->pos() : -1) {}
    ~DevicePositionGuard()
    {
        if (m_device && m_position >= 0) m_device->seek(m_position);
    }

    bool isValid() const { return m_device && !m_device->isSequential() && m_position >= 0; }

private:
    QIODevice *m_device;
    qint64 m_position;
};
}  // namespace

PE_Script::PE_Script(XPE *pPE, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct) : MSDOS_Script(pPE, filePart, scanOptions, pPdStruct)
{
    m_pPE = pPE;
    m_nMapDeviceGeneration = pPE->getDeviceGeneration();

    m_nNumberOfSections = m_pPE->getFileHeader_NumberOfSections();
    m_listSectionHeaders = m_pPE->getSectionHeaders(getPdStruct());
    m_listEpSections.reserve(m_listSectionHeaders.count());
    for (qint32 i = 0; i < m_listSectionHeaders.count(); i++) {
        m_listEpSections.append({getSectionVirtualAddress(i), getSectionFileSize(i), getSectionFileOffset(i), getSectionCharacteristics(i)});
    }
    m_listSectionRecords = m_pPE->getSectionRecords(&m_listSectionHeaders, getPdStruct());
    m_listSectionNameStrings = m_pPE->getSectionNames(&m_listSectionRecords, getPdStruct());

    // Obsolete: .NET/CLI analysis has moved to the DOTNET class (XCLIAssembly).
    // Kept for backward compatibility with existing signatures.
    m_pCliAssembly = m_pPE->getCliAssembly(getPdStruct());
    m_cliInfo = {};
    m_bNetGlobalCctorPresent = false;

    if (m_pCliAssembly) {
        m_cliInfo = m_pCliAssembly->getCliInfo(true, getPdStruct());
        m_bNetGlobalCctorPresent = m_pCliAssembly->isNetGlobalCctorPresent(&m_cliInfo, getPdStruct());

        if (m_cliInfo.bValid) {
            m_listNetAnsiStrings = m_pCliAssembly->getAnsiStrings(&m_cliInfo, getPdStruct());
            m_listNetUnicodeStrings = m_pCliAssembly->getUnicodeStrings(&m_cliInfo, getPdStruct());
            m_sNetModuleName = m_pCliAssembly->getMetadataModuleName(&m_cliInfo, 0);
            m_sNetAssemblyName = m_pCliAssembly->getMetadataAssemblyName(&m_cliInfo, 0);
        }
    }

    m_listResourceRecords = m_pPE->getResources(getMemoryMap(), 10000, getPdStruct());
    m_resourcesVersion = m_pPE->getResourcesVersion(&m_listResourceRecords, getPdStruct());
    m_nNumberOfResources = m_listResourceRecords.count();
    m_listImportHeaders = m_pPE->getImports(getMemoryMap(), getPdStruct());
    m_listImportRecords = m_pPE->getImportRecords(getMemoryMap(), getPdStruct());

    m_nNumberOfImports = m_listImportHeaders.count();

    m_bIsNETPresent = (m_pPE->isNETPresent()) && (m_cliInfo.bValid);
    m_bIs32 = m_pPE->is32(getMemoryMap());
    m_bIs64 = m_pPE->is64(getMemoryMap());
    m_bIsDll = m_pPE->isDll();
    m_bIsDriver = m_pPE->isDriver();
    m_bIsConsole = m_pPE->isConsole();
    m_bIsSignPresent = m_pPE->isSignPresent();
    m_bIsExportPresent = m_pPE->isExportPresent();
    m_bIsTLSPresent = m_pPE->isTLSPresent();
    m_bIsImportPresent = m_pPE->isImportPresent();
    m_bIsResourcesPresent = m_pPE->isResourcesPresent();

    m_nImportSection = m_pPE->getImageDirectoryEntrySection(getMemoryMap(), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IMPORT);
    m_nExportSection = m_pPE->getImageDirectoryEntrySection(getMemoryMap(), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT);
    m_nResourcesSection = m_pPE->getImageDirectoryEntrySection(getMemoryMap(), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_RESOURCE);
    m_nEntryPointSection = m_pPE->getEntryPointSection(getMemoryMap());
    m_nRelocsSection = m_pPE->getImageDirectoryEntrySection(getMemoryMap(), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_BASERELOC);
    m_nTLSSection = m_pPE->getImageDirectoryEntrySection(getMemoryMap(), XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_TLS);

    m_nMajorLinkerVersion = m_pPE->getOptionalHeader_MajorLinkerVersion();
    m_nMinorLinkerVersion = m_pPE->getOptionalHeader_MinorLinkerVersion();
    m_nSizeOfCode = m_pPE->getOptionalHeader_SizeOfCode();
    m_nSizeOfUninitializedData = m_pPE->getOptionalHeader_SizeOfUninitializedData();

    m_sCompilerVersion = QString("%1.%2").arg(QString::number(m_nMajorLinkerVersion)).arg(QString::number(m_nMinorLinkerVersion));
    m_sGeneralOptions = QString("%1%2").arg(m_pPE->getTypeAsString()).arg(m_bIs64 ? ("64") : ("32"));

    m_sFileVersion = m_pPE->getFileVersion(&m_resourcesVersion);
    m_sFileVersionMS = m_pPE->getFileVersionMS(&m_resourcesVersion);

    m_nCalculateSizeOfHeaders = m_pPE->calculateHeadersSize();

    m_exportHeader = m_pPE->getExport(false, getPdStruct());
    m_nNumberOfExportFunctions = m_exportHeader.listPositions.count();

    m_listExportFunctionNameStrings = m_pPE->getExportFunctionsList(&m_exportHeader, getPdStruct());

    m_nImportHash64 = m_pPE->getImportHash64(&m_listImportRecords, getPdStruct());
    m_nImportHash32 = m_pPE->getImportHash32(&m_listImportRecords, getPdStruct());
    m_listImportPositionHashes = m_pPE->getImportPositionHashes(&m_listImportHeaders);

    m_listDebugRecords = m_pPE->getDebugList(getPdStruct());

    m_imageFileHeader = m_pPE->getFileHeader();
    m_imageOptionalHeader32 = {};
    m_imageOptionalHeader64 = {};

    if (!m_bIs64) {
        m_imageOptionalHeader32 = m_pPE->getOptionalHeader32();
    } else {
        m_imageOptionalHeader64 = m_pPE->getOptionalHeader64();
    }
}

PE_Script::~PE_Script()
{
    delete m_pCliAssembly;
}

// Obsolete: .NET/CLI analysis has moved to the DOTNET class (XCLIAssembly).
// The functions below are kept for backward compatibility with existing signatures.
bool PE_Script::isNETStringPresent(const QString &sString)
{
    return XBinary::isStringInListPresent(&m_listNetAnsiStrings, sString, getPdStruct());
}

bool PE_Script::isNetObjectPresent(const QString &sString)
{
    return XBinary::isStringInListPresent(&m_listNetAnsiStrings, sString, getPdStruct());
}

bool PE_Script::isNETUnicodeStringPresent(const QString &sString)
{
    return XBinary::isStringInListPresent(&m_listNetUnicodeStrings, sString, getPdStruct());
}

bool PE_Script::isNetUStringPresent(const QString &sString)
{
    return XBinary::isStringInListPresent(&m_listNetUnicodeStrings, sString, getPdStruct());
}

bool PE_Script::isCompressedBat2Exe()
{
    const qint64 limit = 4 * 1024 * 1024;
    if (!m_bIsNETPresent || !m_pCliAssembly || !m_pPE->getDevice() || getSize() > 64 * 1024 * 1024) return false;
    DevicePositionGuard guard(m_pPE->getDevice());
    if (!guard.isValid()) return false;
    const QVector<XBinary::XRESOURCE_STRUCT> resources = m_pCliAssembly->getResourceStructs();
    XBinary::XRESOURCE_STRUCT found = {};
    int count = 0;
    for (const auto &r : resources) if (r.sName == QLatin1String("data")) { found = r; ++count; }
    if (count != 1 || found.nOffset < 0 || found.nSize < 21 || found.nSize > limit || found.nOffset > getSize() - found.nSize) return false;
    const quint64 resourceRva = m_cliInfo.header.Resources.VirtualAddress;
    const quint64 resourceSize = m_cliInfo.header.Resources.Size;
    qint64 resourceBase = -1;
    for (const auto &section : m_listSectionHeaders) {
        const quint64 va = section.VirtualAddress, rawSize = section.SizeOfRawData;
        if (resourceRva >= va && resourceRva - va <= rawSize && resourceSize <= rawSize - (resourceRva - va)) {
            resourceBase = qint64(section.PointerToRawData) + qint64(resourceRva - va);
            break;
        }
    }
    if (resourceBase < 0 || resourceSize < 4 || resourceBase > getSize() || resourceSize > quint64(getSize() - resourceBase) ||
        found.nOffset < resourceBase + 4 || quint64(found.nOffset - resourceBase) > resourceSize ||
        quint64(found.nSize) > resourceSize - quint64(found.nOffset - resourceBase)) return false;
    QIODevice *dev = m_pPE->getDevice();
    const auto &meta = m_cliInfo.metaData;
    const qint64 rowSize = meta.Tables_TableElementSizes[XCLIASSEMBLY_DEF::metadata_ManifestResource];
    const qint64 rowStart = meta.Tables_TablesOffsets[XCLIASSEMBLY_DEF::metadata_ManifestResource];
    const int implSize = meta.nImplementationSize;
    if (!found.nID || rowSize < 8 + meta.nStringIndexSize + implSize || (implSize != 2 && implSize != 4) ||
        found.nID > meta.Tables_TablesNumberOfIndexes[XCLIASSEMBLY_DEF::metadata_ManifestResource] || rowStart < 0 ||
        qint64(found.nID - 1) > (getSize() - rowStart) / rowSize) return false;
    const qint64 implOffset = rowStart + qint64(found.nID - 1) * rowSize + 8 + meta.nStringIndexSize;
    if (implOffset < 0 || implOffset > getSize() - implSize || !dev->seek(implOffset)) return false;
    const QByteArray implementation = dev->read(implSize);
    if (implementation.size() != implSize || (implSize == 2 ? qFromLittleEndian<quint16>(reinterpret_cast<const uchar *>(implementation.constData())) :
        qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(implementation.constData()))) != 0) return false;
    if (!dev->seek(found.nOffset)) return false;
    const QByteArray payload = dev->read(found.nSize);
    if (payload.size() != found.nSize) return false;
    const uchar *b = reinterpret_cast<const uchar *>(payload.constData());
    QByteArray output;
    size_t quickSize = 0;
    if (b[0] == 0x1f && b[1] == 0x8b && b[2] == 8) {
        output.resize(int(limit));
        z_stream z = {};
        z.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(payload.constData()));
        z.avail_in = uInt(payload.size());
        z.next_out = reinterpret_cast<Bytef *>(output.data());
        z.avail_out = uInt(output.size());
        if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) return false;
        const int status = inflate(&z, Z_FINISH);
        const bool ok = status == Z_STREAM_END && z.avail_in == 0 && z.total_out <= uLong(limit);
        const int size = int(z.total_out);
        inflateEnd(&z);
        if (!ok) return false;
        output.resize(size);
    } else if (xscan_quicklz_size(payload.constData(), size_t(payload.size()), &quickSize)) {
        size_t written = 0;
        if (quickSize < 128 || quickSize > size_t(limit)) return false;
        output.resize(int(quickSize));
        if (!xscan_quicklz_decompress(payload.constData(), size_t(payload.size()), output.data(), quickSize, &written) || written != quickSize) return false;
    } else {
        const quint32 dict = qFromLittleEndian<quint32>(b + 1);
        const quint64 outSize = qFromLittleEndian<quint64>(b + 5), packed = qFromLittleEndian<quint64>(b + 13);
        if (b[0] >= 225 || dict > 8 * 1024 * 1024 || outSize < 128 || outSize > quint64(limit) || packed != quint64(payload.size() - 21)) return false;
        QByteArray compressed = payload.mid(21);
        QBuffer input(&compressed), result(&output);
        if (!input.open(QIODevice::ReadOnly) || !result.open(QIODevice::WriteOnly)) return false;
        XBinary::DATAPROCESS_STATE state = {};
        state.pDeviceInput = &input; state.pDeviceOutput = &result;
        state.nInputLimit = compressed.size(); state.nProcessedLimit = outSize;
        state.mapProperties.insert(XBinary::FPART_PROP_UNCOMPRESSEDSIZE, qint64(outSize));
        if (!XLZMADecoder::decompress(&state, payload.left(5), getPdStruct()) || output.size() != qint64(outSize)) return false;
    }
    QBuffer innerDevice(&output);
    if (!innerDevice.open(QIODevice::ReadOnly)) return false;
    XCLIAssembly inner(&innerDevice);
    XCLIAssembly::CLI_INFO info = inner.getCliInfo(true, getPdStruct());
    if (!info.bValid) return false;
    const auto names = inner.getAnsiStrings(&info, getPdStruct());
    if (!names.contains(QStringLiteral("official_bat2exe_github"))) return false;
    const QByteArray &heap = info.metaData.baUS;
    const QString needle = QStringLiteral("https://github.com/dehoisted/Bat2Exe");
    quint32 pos = 1, total = quint32(heap.size());
    const uchar *h = reinterpret_cast<const uchar *>(heap.constData());
    while (pos < total) {
        quint32 n = 0, c = h[pos++];
        if (!(c & 0x80)) n = c;
        else if ((c & 0xc0) == 0x80) { if (pos >= total) return false; n = ((c & 0x3f) << 8) | h[pos++]; if (n < 0x80) return false; }
        else if ((c & 0xe0) == 0xc0) { if (total - pos < 3) return false; n = ((c & 0x1f) << 24) | (quint32(h[pos]) << 16) | (quint32(h[pos+1]) << 8) | h[pos+2]; pos += 3; if (n < 0x4000) return false; }
        else return false;
        if (!n) continue;
        if (n > total - pos || !(n & 1) || h[pos+n-1] > 1) return false;
        if (n == quint32(needle.size() * 2 + 1)) {
            bool equal = true;
            for (int j = 0; j < needle.size(); ++j) if (qFromLittleEndian<quint16>(h + pos + 2*j) != needle.at(j).unicode()) { equal = false; break; }
            if (equal) return true;
        }
        pos += n;
    }
    return false;
}

namespace {
std::function<bool()> netQueryAlive(XPE *pe, quint64 generation, XBinary::PDSTRUCT *progress)
{
    const QPointer<XPE> guarded(pe);
    const QPointer<QIODevice> device(pe ? pe->getDevice() : nullptr);
    const XBinary::PDSTRUCTLIFETIME lifetime = XBinary::retainPdStructLifetime(progress);
    return [guarded, device, generation, progress, lifetime]() {
        return guarded && device && guarded->getDevice() == device && guarded->getDeviceGeneration() == generation &&
            (!progress || XBinary::isPdStructLifetimeAlive(lifetime)) && XBinary::isPdStructNotCanceled(progress);
    };
}
}

quint32 PE_Script::getNumberOfNetMethods()
{
    if (!m_bIsNETPresent || m_pPE->isImage()) return 0;
    XScanNative::DotNetQueries query(m_cliInfo, m_pPE->getDevice(), getSize(), m_bIs64 ? m_imageOptionalHeader64.SizeOfHeaders : m_imageOptionalHeader32.SizeOfHeaders, m_listSectionHeaders,
                                    netQueryAlive(m_pPE, m_nMapDeviceGeneration, getPdStruct()));
    return query.methodCount();
}

QVariant PE_Script::getNetMethodInfo(const QVariant &ridInput)
{
    quint64 rid;
    if (!m_bIsNETPresent || m_pPE->isImage() || !XScanNative::unsignedValue(ridInput, &rid, 0xffffff) || !rid) return XScanNative::nullResult();
    XScanNative::DotNetQueries query(m_cliInfo, m_pPE->getDevice(), getSize(), m_bIs64 ? m_imageOptionalHeader64.SizeOfHeaders : m_imageOptionalHeader32.SizeOfHeaders, m_listSectionHeaders,
                                    netQueryAlive(m_pPE, m_nMapDeviceGeneration, getPdStruct()));
    return query.methodInfo(quint32(rid));
}

QVariant PE_Script::getNetUserString(const QVariant &tokenInput)
{
    quint64 token;
    if (!m_bIsNETPresent || m_pPE->isImage() || !XScanNative::unsignedValue(tokenInput, &token, 0xffffffffu) || !token) return XScanNative::nullResult();
    XScanNative::DotNetQueries query(m_cliInfo, m_pPE->getDevice(), getSize(), m_bIs64 ? m_imageOptionalHeader64.SizeOfHeaders : m_imageOptionalHeader32.SizeOfHeaders, m_listSectionHeaders,
                                    netQueryAlive(m_pPE, m_nMapDeviceGeneration, getPdStruct()));
    return query.userString(quint32(token));
}

bool PE_Script::isNetMethodCalledBy(const QVariant &calleeInput, const QVariant &callerInput)
{
    quint64 callee, caller;
    if (!m_bIsNETPresent || m_pPE->isImage() || !XScanNative::unsignedValue(calleeInput, &callee, 0xffffff) || !callee ||
        !XScanNative::unsignedValue(callerInput, &caller, 0xffffff) || !caller) return false;
    XScanNative::DotNetQueries query(m_cliInfo, m_pPE->getDevice(), getSize(), m_bIs64 ? m_imageOptionalHeader64.SizeOfHeaders : m_imageOptionalHeader32.SizeOfHeaders, m_listSectionHeaders,
                                    netQueryAlive(m_pPE, m_nMapDeviceGeneration, getPdStruct()));
    return query.calledBy(quint32(callee), quint32(caller));
}

qint64 PE_Script::findSignatureInBlob_NET(const QString &sSignature)
{
    return m_pCliAssembly->findSignatureInBlob_NET(sSignature, getPdStruct());
}

bool PE_Script::isSignatureInBlobPresent_NET(const QString &sSignature)
{
    return m_pCliAssembly->isSignatureInBlobPresent_NET(sSignature, getPdStruct());
}

bool PE_Script::isNetGlobalCctorPresent()
{
    return m_bNetGlobalCctorPresent;
}

bool PE_Script::isNetTypePresent(const QString &sTypeNamespace, const QString &sTypeName)
{
    return m_pCliAssembly->isNetTypePresent(&m_cliInfo, sTypeNamespace, sTypeName, getPdStruct());
}

bool PE_Script::isNetMethodPresent(const QString &sTypeNamespace, const QString &sTypeName, const QString &sMethodName)
{
    return m_pCliAssembly->isNetMethodPresent(&m_cliInfo, sTypeNamespace, sTypeName, sMethodName, getPdStruct());
}

bool PE_Script::isNetFieldPresent(const QString &sTypeNamespace, const QString &sTypeName, const QString &sFieldName)
{
    return m_pCliAssembly->isNetFieldPresent(&m_cliInfo, sTypeNamespace, sTypeName, sFieldName, getPdStruct());
}

QString PE_Script::getNetModuleName()
{
    return m_sNetModuleName;
}

QString PE_Script::getNetAssemblyName()
{
    return m_sNetAssemblyName;
}

QString PE_Script::getNETVersion()
{
    return m_cliInfo.metaData.header.sVersion;
}

bool PE_Script::compareEP_NET(const QString &sSignature, qint64 nOffset)
{
    return m_pPE->compareSignatureOnAddress(getMemoryMap(), sSignature, getBaseAddress() + m_cliInfo.metaData.nEntryPoint + nOffset);
}

QVariant PE_Script::mapVirtualRange(const QVariant &address, const QVariant &size, const QVariant &requiredFlags, const QVariant &fileBacked)
{
    const QVariant vaInput = XScanNative::plainValue(address), sizeInput = XScanNative::plainValue(size), flagInput = XScanNative::plainValue(requiredFlags),
                   backedInput = XScanNative::plainValue(fileBacked);
    if (!XBinary::isPdStructNotCanceled(getPdStruct()) || !XScanNative::numeric(vaInput) || !XScanNative::numeric(sizeInput) || !XScanNative::numeric(flagInput) ||
        backedInput.type() != QVariant::Bool || m_pPE->getDeviceGeneration() != m_nMapDeviceGeneration)
        return XScanNative::nullResult();
    QVector<XScanNative::Section> sections;
    sections.reserve(m_listSectionHeaders.size());
    for (int i = 0; i < m_listSectionHeaders.size(); ++i) {
        sections.append({getSectionVirtualAddress(i), getSectionVirtualSize(i), getSectionFileSize(i), getSectionFileOffset(i), getSectionCharacteristics(i)});
    }
    return XScanNative::mapRange(vaInput.toDouble(), sizeInput.toDouble(), flagInput.toDouble(), backedInput.toBool(), (quint64)getImageBase(), getSize(), sections,
                                 [&](quint64 va) { return VAToOffset((qint64)va); });
}

qint32 PE_Script::advanceEpZeroFlag(const QString &sInstruction, const QString &sOpCode, qint32 nFlag)
{
    return XScanNativeEp::advanceZeroFlag(sInstruction, sOpCode, nFlag);
}

qint32 PE_Script::advanceEpCarryFlag(const QString &sInstruction, const QString &sOpCode, qint32 nFlag)
{
    return XScanNativeEp::advanceCarryFlag(sInstruction, sOpCode, nFlag);
}

qint32 PE_Script::getEpKnownBranchResult(const QString &sOpCode, qint32 nZeroFlag, qint32 nCarryFlag)
{
    return XScanNativeEp::knownBranchResult(sOpCode, nZeroFlag, nCarryFlag);
}

QString PE_Script::getAsmOpCode(const QString &sInstruction)
{
    return XScanNativeEp::asmOpCode(sInstruction);
}

bool PE_Script::isVirtualAddressRangeFileBacked(double dAddress, double dSize, quint32 nFlags)
{
    return XScanNativeEp::isRangeFileBacked(dAddress, dSize, nFlags, (double)getImageBase(), (double)getSize(), m_listEpSections,
                                            [this](qint64 nAddress) { return VAToOffset(nAddress); });
}

bool PE_Script::isEpNativeNearTransfer(double dAddress, const QString &sInstruction, double dLength)
{
    const XScanNativeEp::TRANSFER transfer = XScanNativeEp::nearTransfer(sInstruction);

    if (transfer == XScanNativeEp::TRANSFER_NONE || !(dLength >= 1 && dLength <= 15) ||
        !isVirtualAddressRangeFileBacked(dAddress, dLength, XPE_DEF::S_IMAGE_SCN_MEM_EXECUTE)) {
        return false;
    }
    if (m_imageFileHeader.Machine != XPE_DEF::S_IMAGE_FILE_MACHINE_I386) return true;

    const qint64 nOffset = VAToOffset((qint64)dAddress);
    return XScanNativeEp::isNearEncoding(transfer, dLength, [this, nOffset](qint32 nIndex) { return readByte(nOffset + nIndex); });
}

QVariant PE_Script::quickEpProvenFaulting(const QString &sInstruction, const QString &sOpCode, bool bStackPointerZero, bool bKnownValues)
{
    return XScanNativeEp::quickProvenFaulting(sInstruction, sOpCode, bStackPointerZero, bKnownValues);
}

QVariant PE_Script::quickEpStackPointerZero(const QString &sInstruction, const QString &sOpCode, bool bZero, bool bKnownValues)
{
    return XScanNativeEp::quickStackPointerZero(sInstruction, sOpCode, bZero, bKnownValues);
}

quint16 PE_Script::getNumberOfSections()
{
    return m_nNumberOfSections;
}

QString PE_Script::getSectionName(quint32 nNumber)
{
    return m_pPE->getSection_NameAsString(nNumber, &m_listSectionNameStrings);
}

quint32 PE_Script::getSectionVirtualSize(quint32 nNumber)
{
    return m_pPE->getSection_VirtualSize(nNumber, &m_listSectionHeaders);
}

quint32 PE_Script::getSectionVirtualAddress(quint32 nNumber)
{
    return m_pPE->getSection_VirtualAddress(nNumber, &m_listSectionHeaders);
}

quint32 PE_Script::getSectionFileSize(quint32 nNumber)
{
    return m_pPE->getSection_SizeOfRawData(nNumber, &m_listSectionHeaders);
}

quint32 PE_Script::getSectionFileOffset(quint32 nNumber)
{
    return m_pPE->getSection_PointerToRawData(nNumber, &m_listSectionHeaders);
}

quint32 PE_Script::getSectionCharacteristics(quint32 nNumber)
{
    return m_pPE->getSection_Characteristics(nNumber, &m_listSectionHeaders);
}

quint32 PE_Script::getNumberOfResources()
{
    return m_nNumberOfResources;
}

bool PE_Script::isSectionNamePresent(const QString &sSectionName)
{
    return XBinary::isStringInListPresent(&m_listSectionNameStrings, sSectionName, getPdStruct());
}

bool PE_Script::_isSectionNamePresentExp(const QString &sSectionName)
{
    return XBinary::isStringInListPresentExp(&m_listSectionNameStrings, sSectionName, getPdStruct());
}

bool PE_Script::isNet()
{
    return m_bIsNETPresent;
}

bool PE_Script::isPE32()
{
    return is32();
}

bool PE_Script::isPEPlus()
{
    return is64();
}

QString PE_Script::getGeneralOptions()
{
    return m_sGeneralOptions;
}

quint32 PE_Script::getResourceIdByNumber(quint32 nNumber)
{
    return m_pPE->getResourceIdByNumber(nNumber, &m_listResourceRecords);
}

QString PE_Script::getResourceNameByNumber(quint32 nNumber)
{
    return m_pPE->getResourceNameByNumber(nNumber, &m_listResourceRecords);
}

qint64 PE_Script::getResourceOffsetByNumber(quint32 nNumber)
{
    return m_pPE->getResourceOffsetByNumber(nNumber, &m_listResourceRecords);
}

qint64 PE_Script::getResourceSizeByNumber(quint32 nNumber)
{
    return m_pPE->getResourceSizeByNumber(nNumber, &m_listResourceRecords);
}

quint32 PE_Script::getResourceTypeByNumber(quint32 nNumber)
{
    return m_pPE->getResourceTypeByNumber(nNumber, &m_listResourceRecords);
}

qint32 PE_Script::getNumberOfImports()
{
    return m_nNumberOfImports;
}

QString PE_Script::getImportLibraryName(quint32 nNumber)
{
    return m_pPE->getImportLibraryName(nNumber, &m_listImportHeaders);
}

bool PE_Script::isLibraryPresent(const QString &sLibraryName, bool bCheckCase)
{
    bool bResult = false;

    if (bCheckCase) {
        bResult = m_pPE->isImportLibraryPresent(sLibraryName, &m_listImportHeaders, getPdStruct());
    } else {
        bResult = m_pPE->isImportLibraryPresentI(sLibraryName, &m_listImportHeaders, getPdStruct());
    }

    return bResult;
}

bool PE_Script::isLibraryFunctionPresent(const QString &sLibraryName, const QString &sFunctionName)
{
    return m_pPE->isImportFunctionPresentI(sLibraryName, sFunctionName, &m_listImportHeaders, getPdStruct());
}

bool PE_Script::isFunctionPresent(const QString &sFunctionName)
{
    return m_pPE->isFunctionPresent(sFunctionName, &m_listImportHeaders, getPdStruct());
}

QString PE_Script::getImportFunctionName(quint32 nImport, quint32 nFunctionNumber)
{
    return m_pPE->getImportFunctionName(nImport, nFunctionNumber, &m_listImportHeaders);
}

qint32 PE_Script::getImportSection()
{
    return m_nImportSection;
}

qint32 PE_Script::getExportSection()
{
    return m_nExportSection;
}

qint32 PE_Script::getResourceSection()
{
    return m_nResourcesSection;
}

qint32 PE_Script::getEntryPointSection()
{
    return m_nEntryPointSection;
}

qint32 PE_Script::getRelocsSection()
{
    return m_nRelocsSection;
}

qint32 PE_Script::getTLSSection()
{
    return m_nTLSSection;
}

quint8 PE_Script::getMajorLinkerVersion()
{
    return m_nMajorLinkerVersion;
}

quint8 PE_Script::getMinorLinkerVersion()
{
    return m_nMinorLinkerVersion;
}

QString PE_Script::getManifest()
{
    return m_pPE->getResourceManifest(&m_listResourceRecords);
}

QString PE_Script::getVersionStringInfo(const QString &sKey)
{
    return m_pPE->getResourcesVersionValue(sKey, &m_resourcesVersion);
}

qint32 PE_Script::getNumberOfImportThunks(quint32 nNumber)
{
    return m_pPE->getNumberOfImportThunks(nNumber, &m_listImportHeaders);
}

qint64 PE_Script::getResourceNameOffset(const QString &sName)
{
    return m_pPE->getResourceNameOffset(sName, &m_listResourceRecords);
}

bool PE_Script::isResourceNamePresent(const QString &sName)
{
    return m_pPE->isResourceNamePresent(sName, &m_listResourceRecords);
}

bool PE_Script::isResourceGroupNamePresent(const QString &sName)
{
    return m_pPE->isResourceGroupNamePresent(sName, &m_listResourceRecords);
}

bool PE_Script::isResourceGroupIdPresent(quint32 nID)
{
    return m_pPE->isResourceGroupIdPresent(nID, &m_listResourceRecords);
}

QString PE_Script::getCompilerVersion()
{
    return m_sCompilerVersion;
}

bool PE_Script::isConsole()
{
    return m_bIsConsole;
}

bool PE_Script::isSignedFile()
{
    return m_bIsSignPresent;
}

QString PE_Script::getSectionNameCollision(const QString &sString1, const QString &sString2)
{
    return m_pPE->getStringCollision(&m_listSectionNameStrings, sString1, sString2);
}

qint32 PE_Script::getSectionNumber(const QString &sSectionName)
{
    return XBinary::getStringNumberFromList(&m_listSectionNameStrings, sSectionName, getPdStruct());
}

qint32 PE_Script::getSectionNumberExp(const QString &sSectionName)
{
    return XBinary::getStringNumberFromListExp(&m_listSectionNameStrings, sSectionName, getPdStruct());
}

bool PE_Script::isDll()
{
    return m_bIsDll;
}

bool PE_Script::isDriver()
{
    return m_bIsDriver;
}

quint32 PE_Script::getSizeOfCode()
{
    return m_nSizeOfCode;
}

quint32 PE_Script::getSizeOfUninitializedData()
{
    return m_nSizeOfUninitializedData;
}

QString PE_Script::getPEFileVersion(const QString &sFileName)
{
    QString sResult;

    QFile file;
    file.setFileName(sFileName);

    if (file.open(QIODevice::ReadOnly)) {
        XPE pe(&file);
        sResult = pe.getFileVersion();
        file.close();
    }

    return sResult;
}

QString PE_Script::getFileVersion()
{
    return m_sFileVersion;
}

QString PE_Script::getFileVersionMS()
{
    return m_sFileVersionMS;
}

qint64 PE_Script::calculateSizeOfHeaders()
{
    return m_nCalculateSizeOfHeaders;
}

bool PE_Script::isExportFunctionPresent(const QString &sFunctionName)
{
    if (sFunctionName.isEmpty()) {
        return false;
    }

    return XBinary::isStringInListPresent(&m_listExportFunctionNameStrings, sFunctionName, getPdStruct());
}

// bool PE_Script::isExportFunctionPresentExp(const QString &sFunctionName)
// {
//     return XBinary::isStringInListPresentExp(&m_listExportFunctionNameStrings, sFunctionName, getPdStruct());
// }

qint32 PE_Script::getNumberOfExportFunctions()
{
    return m_nNumberOfExportFunctions;
}

qint32 PE_Script::getNumberOfExports()
{
    return getNumberOfExportFunctions();
}

QString PE_Script::getExportFunctionName(quint32 nNumber)
{
    return m_pPE->getStringByIndex(&m_listExportFunctionNameStrings, nNumber, -1);
}

QString PE_Script::getExportNameByNumber(quint32 nNumber)
{
    return getExportFunctionName(nNumber);
}

qint32 PE_Script::getNextNamedExportFunctionIndex(qint32 nPrevious)
{
    const qint32 nCount = m_listExportFunctionNameStrings.count();

    if (nPrevious < -1) {
        nPrevious = -1;
    }

    if (nPrevious >= nCount - 1) {
        return -1;
    }

    for (qint32 i = nPrevious + 1; i < nCount; i++) {
        if (!m_listExportFunctionNameStrings.at(i).isEmpty()) {
            return i;
        }
    }

    return -1;
}

bool PE_Script::isExportPresent()
{
    return m_bIsExportPresent;
}

bool PE_Script::isTLSPresent()
{
    return m_bIsTLSPresent;
}

bool PE_Script::isImportPresent()
{
    return m_bIsImportPresent;
}

bool PE_Script::isResourcesPresent()
{
    return m_bIsResourcesPresent;
}

quint32 PE_Script::getImportHash32()
{
    return m_nImportHash32;
}

quint64 PE_Script::getImportHash64()
{
    return m_nImportHash64;
}

bool PE_Script::isImportPositionHashPresent(qint32 nIndex, quint32 nHash)
{
    return XPE::isImportPositionHashPresent(&m_listImportPositionHashes, nIndex, nHash, getPdStruct());
}

quint64 PE_Script::getImageFileHeader(const QString &sString)
{
    return m_pPE->getImageFileHeader(&m_imageFileHeader, sString);
}

quint64 PE_Script::getImageOptionalHeader(const QString &sString)
{
    if (!m_bIs64) {
        return m_pPE->getImageOptionalHeader32(&m_imageOptionalHeader32, sString);
    } else {
        return m_pPE->getImageOptionalHeader64(&m_imageOptionalHeader64, sString);
    }
}

qint32 PE_Script::getNumberOfDebugDataRecords()
{
    return m_listDebugRecords.count();
}

QString PE_Script::getDebugDataType(quint32 nNumber)
{
    QString sResult;

    if (nNumber < (quint32)m_listDebugRecords.count()) {
        QMap<quint64, QString> mapDebugTypes = XPE::getDebugTypesS();
        quint32 nType = m_listDebugRecords.at(nNumber).Type;
        sResult = mapDebugTypes.value(nType);
    }

    return sResult;
}

qint64 PE_Script::getDebugDataOffset(quint32 nNumber)
{
    qint64 nResult = -1;

    if (nNumber < (quint32)m_listDebugRecords.count()) {
        nResult = m_listDebugRecords.at(nNumber).PointerToRawData;
    }

    return nResult;
}

qint64 PE_Script::getDebugDataSize(quint32 nNumber)
{
    qint64 nResult = -1;

    if (nNumber < (quint32)m_listDebugRecords.count()) {
        nResult = m_listDebugRecords.at(nNumber).SizeOfData;
    }

    return nResult;
}

bool PE_Script::isAmd64UnwindMetadataValid()
{
    return m_pPE->isAmd64UnwindMetadataValid(&m_sAmd64UnwindError);
}

QString PE_Script::getAmd64UnwindError()
{
    return m_sAmd64UnwindError;
}

QVariant PE_Script::validateGuardCfFunctionTable(const QVariant &tableRvaInput, const QVariant &entryCountInput, const QVariant &entrySizeInput)
{
    const QVariant tableValue = XScanNative::plainValue(tableRvaInput), countValue = XScanNative::plainValue(entryCountInput),
                   sizeValue = XScanNative::plainValue(entrySizeInput);
    quint64 tableRva, entryCount, entrySize;
    const quint64 imageBase = (quint64)getImageBase();
    const qint64 fileSize = getSize();
    QVector<XScanNative::Section> sections;
    QVariant tableMapping;
    qint64 tableOffset;
    quint64 entryIndex = 0;
    quint32 previousRva = 0;
    bool havePrevious = false;

    if (!XBinary::isPdStructNotCanceled(getPdStruct()) || m_pPE->getDeviceGeneration() != m_nMapDeviceGeneration ||
        !XScanNative::numeric(tableValue) || !XScanNative::numeric(countValue) || !XScanNative::numeric(sizeValue) ||
        !XScanNative::safeUnsigned(tableValue.toDouble(), &tableRva, Q_UINT64_C(0xffffffff)) ||
        !XScanNative::safeUnsigned(countValue.toDouble(), &entryCount, Q_UINT64_C(0xffffffff)) || !entryCount ||
        !XScanNative::safeUnsigned(sizeValue.toDouble(), &entrySize, 19) || entrySize < 4 ||
        imageBase > XScanNative::MaxSafeInteger - Q_UINT64_C(0xffffffff) || fileSize < 0 ||
        entryCount > XScanNative::MaxSafeInteger / entrySize)
        return XScanNative::nullResult();

    sections.reserve(m_listSectionHeaders.size());
    for (int i = 0; i < m_listSectionHeaders.size(); ++i) {
        sections.append({getSectionVirtualAddress(i), getSectionVirtualSize(i), getSectionFileSize(i), getSectionFileOffset(i), getSectionCharacteristics(i)});
    }
    tableMapping = XScanNative::mapRange((double)(imageBase + tableRva), (double)(entryCount * entrySize), 0, true, imageBase, fileSize, sections,
                                         [&](quint64 va) { return VAToOffset((qint64)va); });
    if (tableMapping.type() != QVariant::Map) return XScanNative::nullResult();
    tableOffset = (qint64)tableMapping.toMap().value(QStringLiteral("fileOffset")).toDouble();

    DevicePositionGuard devicePosition(m_pPE->getDevice());
    if (!devicePosition.isValid()) return XScanNative::nullResult();
    const quint64 entriesPerChunk = 49152 / entrySize;
    while (entryIndex < entryCount) {
        const quint64 chunkEntries = qMin(entryCount - entryIndex, entriesPerChunk);
        const qint64 chunkSize = (qint64)(chunkEntries * entrySize);
        const QByteArray data = m_pPE->read_array_process(tableOffset + (qint64)(entryIndex * entrySize), chunkSize, getPdStruct());
        if (data.size() != chunkSize || !XBinary::isPdStructNotCanceled(getPdStruct()) || m_pPE->getDeviceGeneration() != m_nMapDeviceGeneration)
            return XScanNative::nullResult();

        const unsigned char *bytes = reinterpret_cast<const unsigned char *>(data.constData());
        for (quint64 localIndex = 0; localIndex < chunkEntries; ++localIndex) {
            const unsigned char *entry = bytes + localIndex * entrySize;
            const quint32 functionRva = (quint32)entry[0] | ((quint32)entry[1] << 8) | ((quint32)entry[2] << 16) | ((quint32)entry[3] << 24);
            const quint64 absoluteIndex = entryIndex + localIndex;

            if ((absoluteIndex & 4095) == 0 && !XBinary::isPdStructNotCanceled(getPdStruct())) return XScanNative::nullResult();
            if (havePrevious && functionRva < previousRva) {
                QVariantMap result;
                result.insert(QStringLiteral("status"), 1);
                result.insert(QStringLiteral("entryIndex"), (double)absoluteIndex);
                result.insert(QStringLiteral("functionRva"), (double)functionRva);
                return result;
            }

            bool fileBackedExecutable = false;
            for (const XScanNative::Section &section : sections) {
                if ((section.flags & quint32(0x20000000u)) == 0 || functionRva < section.rva) continue;
                const quint64 relative = (quint64)functionRva - section.rva;
                if (relative >= section.rawSize) continue;
                const quint64 fileOffset = (quint64)section.rawOffset + relative;
                fileBackedExecutable = fileOffset < (quint64)fileSize && fileOffset <= XScanNative::MaxSafeInteger &&
                                       VAToOffset((qint64)(imageBase + functionRva)) == (qint64)fileOffset;
                break;
            }
            if (!fileBackedExecutable) {
                QVariantMap result;
                result.insert(QStringLiteral("status"), 2);
                result.insert(QStringLiteral("entryIndex"), (double)absoluteIndex);
                result.insert(QStringLiteral("functionRva"), (double)functionRva);
                return result;
            }
            previousRva = functionRva;
            havePrevious = true;
        }
        entryIndex += chunkEntries;
    }

    QVariantMap result;
    result.insert(QStringLiteral("status"), 0);
    result.insert(QStringLiteral("entryIndex"), 0);
    result.insert(QStringLiteral("functionRva"), 0);
    return result;
}
