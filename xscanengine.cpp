/* Copyright (c) 2024-2026 hors<horsicq@gmail.com>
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
#include "xscanengine.h"
#include <QCryptographicHash>
#include <QScopedPointer>
#include <algorithm>
#include <limits>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QDataStream>
#include <QStandardPaths>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFileInfo>
#include <QHash>

bool sort_signature_prio(const XScanEngine::SIGNATURE_RECORD &sr1, const XScanEngine::SIGNATURE_RECORD &sr2)
{
    if (sr1.fileType != sr2.fileType) {
        return (sr1.fileType < sr2.fileType);
    }

    // if ((sr1.sName == "_init") && (sr2.sName == "_init")) {
    //     return false;
    // }

    // if (sr1.sName == "_init") {
    //     return true;
    // } else if (sr2.sName == "_init") {
    //     return false;
    // }

    QString sPrio1 = "9";
    QString sPrio2 = "9";

    qint32 nPos1 = sr1.sName.count(".");
    qint32 nPos2 = sr2.sName.count(".");

    if ((nPos1 > 1) && (nPos2 > 1)) {
        sPrio1 = sr1.sName.section(".", nPos1 - 1, nPos1 - 1);
        sPrio2 = sr2.sName.section(".", nPos2 - 1, nPos2 - 1);
    }

    if ((sPrio1 != "") && (sPrio2 != "")) {
        if (sPrio1 > sPrio2) {
            return false;
        } else if (sPrio1 < sPrio2) {
            return true;
        }
    }

    return (sr1.sName < sr2.sName);
}

bool sort_signature_name(const XScanEngine::SIGNATURE_RECORD &sr1, const XScanEngine::SIGNATURE_RECORD &sr2)
{
    if ((sr1.sName == "_init") && (sr2.sName == "_init")) {
        return false;
    }

    if (sr1.sName == "_init") {
        return true;
    } else if (sr2.sName == "_init") {
        return false;
    }

    return (sr1.sName < sr2.sName);
}

static bool sortTagName(const QString &sString1, const QString &sString2)
{
    qint32 nResult = QString::compare(sString1, sString2, Qt::CaseInsensitive);

    if (nResult == 0) {
        nResult = QString::compare(sString1, sString2, Qt::CaseSensitive);
    }

    return nResult < 0;
}

static void appendTagFilter(const QString &sTags, QSet<QString> *pResult)
{
    const QStringList listTags = sTags.split(QChar(';'), Qt::SkipEmptyParts);

    for (qint32 i = 0; i < listTags.count(); i++) {
        const QString sTag = listTags.at(i).trimmed().toCaseFolded();

        if (!sTag.isEmpty()) {
            pResult->insert(sTag);
        }
    }
}

static bool isCollectionFileTypeAllowed(const XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::FT fileType)
{
    bool bResult = pScanOptions->bCollectionAllFileTypes || pScanOptions->stCollectionFileTypes.isEmpty();

    if (!bResult) {
        QSet<XBinary::FT>::const_iterator iter = pScanOptions->stCollectionFileTypes.constBegin();

        while (iter != pScanOptions->stCollectionFileTypes.constEnd()) {
            if (XBinary::checkFileType(*iter, fileType)) {
                bResult = true;
                break;
            }

            ++iter;
        }
    }

    return bResult;
}

static bool isCollectionRecordAllowed(const XScanEngine::SCAN_OPTIONS *pScanOptions, const XScanEngine::SCANSTRUCT &scanStruct)
{
    bool bResult = isCollectionFileTypeAllowed(pScanOptions, scanStruct.id.fileType);

    if (bResult && !(pScanOptions->bCollectionAllTypes) && !(pScanOptions->stCollectionTypes.isEmpty())) {
        bResult = pScanOptions->stCollectionTypes.contains(scanStruct.type);
    } else if (pScanOptions->bCollectionUnknown) {
        bResult = scanStruct.bIsUnknown;
    }

    return bResult;
}

static bool hasNonGenericCOMRecords(const QList<XScanEngine::SCANSTRUCT> &listRecords)
{
    bool bResult = false;

    for (qint32 i = 0; i < listRecords.count(); i++) {
        XScanEngine::RECORD_TYPE type = listRecords.at(i).type;

        if ((type != XScanEngine::RECORD_TYPE_OPERATIONSYSTEM) && (type != XScanEngine::RECORD_TYPE_FORMAT)) {
            bResult = true;
            break;
        }
    }

    return bResult;
}

QString XScanEngine::heurTypeIdToString(qint32 nId)
{
    // Values are defined in global DETECTTYPE enum (nfd_binary.h). We use constants to avoid include cycles.
    // Keep this mapping synchronized with DETECTTYPE.
    enum {
        DETECTTYPE_UNKNOWN = 0,
        DETECTTYPE_ARCHIVE,
        DETECTTYPE_CODESECTION,
        DETECTTYPE_DEXSTRING,
        DETECTTYPE_DEXTYPE,
        DETECTTYPE_ENTRYPOINT,
        DETECTTYPE_ENTRYPOINTSECTION,
        DETECTTYPE_HEADER,
        DETECTTYPE_IMPORTHASH,
        DETECTTYPE_NETANSISTRING,
        DETECTTYPE_NETUNICODESTRING,
        DETECTTYPE_OVERLAY,
        DETECTTYPE_DEBUGDATA,
        DETECTTYPE_RESOURCES,
        DETECTTYPE_RICH,
        DETECTTYPE_SECTIONNAME
    };

    QString sResult = QObject::tr("Unknown");

    switch (nId) {
        case DETECTTYPE_UNKNOWN: sResult = QObject::tr("Unknown"); break;
        case DETECTTYPE_HEADER: sResult = QObject::tr("Header"); break;
        case DETECTTYPE_OVERLAY: sResult = QObject::tr("Overlay"); break;
        case DETECTTYPE_DEBUGDATA: sResult = QObject::tr("Debug data"); break;
        case DETECTTYPE_ENTRYPOINT: sResult = QObject::tr("Entry point"); break;
        case DETECTTYPE_SECTIONNAME: sResult = QObject::tr("Section name"); break;
        case DETECTTYPE_IMPORTHASH: sResult = QObject::tr("Import hash"); break;
        case DETECTTYPE_CODESECTION: sResult = QObject::tr("Code section"); break;
        case DETECTTYPE_ENTRYPOINTSECTION: sResult = QObject::tr("Entry point section"); break;
        case DETECTTYPE_NETANSISTRING: sResult = QString(".NET ANSI %1").arg(QObject::tr("String")); break;
        case DETECTTYPE_NETUNICODESTRING: sResult = QString(".NET Unicode %1").arg(QObject::tr("String")); break;
        case DETECTTYPE_RICH: sResult = QString("Rich"); break;
        case DETECTTYPE_ARCHIVE: sResult = QObject::tr("Archive"); break;
        case DETECTTYPE_RESOURCES: sResult = QObject::tr("Resources"); break;
        case DETECTTYPE_DEXSTRING: sResult = QString("DEX %1").arg(QObject::tr("String")); break;
        case DETECTTYPE_DEXTYPE: sResult = QString("DEX %1").arg(QObject::tr("Type")); break;
        default: break;
    }

    return sResult;
}

XBinary::XCONVERT _TABLE_XScanEngine_SCANENGINETYPE[] = {
    {XScanEngine::SCANENGINETYPE_UNKNOWN, "Unknown", QObject::tr("Unknown")},
    {XScanEngine::SCANENGINETYPE_AUTO, "Auto", QObject::tr("Auto")},
    {XScanEngine::SCANENGINETYPE_DIE, "DiE", QString("DiE")},
    {XScanEngine::SCANENGINETYPE_NFD, "Nauz File Detector", QString("Nauz File Detector")},
    {XScanEngine::SCANENGINETYPE_YARA, "YARA", QString("YARA")},
#ifdef USE_PEID
    {XScanEngine::SCANENGINETYPE_PEID, "PEiD", QString("PEiD")},
#endif
};

XBinary::XCONVERT _TABLE_XScanEngine_RECORD_TYPE[] = {
    {XScanEngine::RECORD_TYPE_UNKNOWN, "Unknown", QObject::tr("Unknown")},
    {XScanEngine::RECORD_TYPE_APKOBFUSCATOR, "APK obfuscator", QString("APK %1").arg(QObject::tr("Obfuscator"))},
    {XScanEngine::RECORD_TYPE_APKTOOL, "APK Tool", QString("APK %1").arg(QObject::tr("Tool"))},
    {XScanEngine::RECORD_TYPE_ARCHIVE, "Archive", QObject::tr("Archive")},
    {XScanEngine::RECORD_TYPE_AUTHOR, "Author", QObject::tr("Author")},
    {XScanEngine::RECORD_TYPE_CERTIFICATE, "Certificate", QObject::tr("Certificate")},
    {XScanEngine::RECORD_TYPE_COMPILER, "Compiler", QObject::tr("Compiler")},
    {XScanEngine::RECORD_TYPE_COMPRESSOR, "Compressor", QObject::tr("Compressor")},
    {XScanEngine::RECORD_TYPE_CONVERTER, "Converter", QObject::tr("Converter")},
    {XScanEngine::RECORD_TYPE_CORRUPTEDDATA, "Corrupted data", QObject::tr("Corrupted data")},
    {XScanEngine::RECORD_TYPE_CREATOR, "Creator", QObject::tr("Creator")},
    {XScanEngine::RECORD_TYPE_CRYPTER, "Crypter", QObject::tr("Crypter")},
    {XScanEngine::RECORD_TYPE_CRYPTOR, "Cryptor", QObject::tr("Cryptor")},
    {XScanEngine::RECORD_TYPE_DATA, "Data", QObject::tr("Data")},
    {XScanEngine::RECORD_TYPE_DATABASE, "Database", QObject::tr("Database")},
    {XScanEngine::RECORD_TYPE_DEBUGDATA, "Debug data", QObject::tr("Debug data")},
    {XScanEngine::RECORD_TYPE_DOCUMENT, "Document", QObject::tr("Document")},
    {XScanEngine::RECORD_TYPE_DONGLEPROTECTION, "Dongle protection", QString("Dongle %1").arg(QObject::tr("Protection"))},
    {XScanEngine::RECORD_TYPE_DOSEXTENDER, "DOS extender", QString("DOS %1").arg(QObject::tr("Extender"))},
    {XScanEngine::RECORD_TYPE_FORMAT, "Format", QObject::tr("Format")},
    {XScanEngine::RECORD_TYPE_GENERIC, "Generic", QObject::tr("Generic")},
    {XScanEngine::RECORD_TYPE_IMAGE, "Image", QObject::tr("Image")},
    {XScanEngine::RECORD_TYPE_INSTALLER, "Installer", QObject::tr("Installer")},
    {XScanEngine::RECORD_TYPE_INSTALLERDATA, "Installer data", QObject::tr("Installer data")},
    {XScanEngine::RECORD_TYPE_JAROBFUSCATOR, "JAR obfuscator", QString("JAR %1").arg(QObject::tr("Obfuscator"))},
    {XScanEngine::RECORD_TYPE_JOINER, "Joiner", QObject::tr("Joiner")},
    {XScanEngine::RECORD_TYPE_LANGUAGE, "Language", QObject::tr("Language")},
    {XScanEngine::RECORD_TYPE_LIBRARY, "Library", QObject::tr("Library")},
    {XScanEngine::RECORD_TYPE_LICENSING, "Licensing", QObject::tr("Licensing")},
    {XScanEngine::RECORD_TYPE_LINKER, "Linker", QObject::tr("Linker")},
    {XScanEngine::RECORD_TYPE_LOADER, "Loader", QObject::tr("Loader")},
    {XScanEngine::RECORD_TYPE_MALWARE, "Malware", QObject::tr("Malware")},
    {XScanEngine::RECORD_TYPE_NETCOMPRESSOR, ".NET compressor", QString(".NET %1").arg(QObject::tr("Compressor"))},
    {XScanEngine::RECORD_TYPE_NETOBFUSCATOR, ".NET obfuscator", QString(".NET %1").arg(QObject::tr("Obfuscator"))},
    {XScanEngine::RECORD_TYPE_OBFUSCATOR, "Obfuscator", QObject::tr("Obfuscator")},
    {XScanEngine::RECORD_TYPE_OPERATIONSYSTEM, "Operation system", QObject::tr("Operation system")},
    {XScanEngine::RECORD_TYPE_OVERLAY, "Overlay", QObject::tr("Overlay")},
    {XScanEngine::RECORD_TYPE_PACKAGE, "Package", QObject::tr("Package")},
    {XScanEngine::RECORD_TYPE_PACKER, "Packer", QObject::tr("Packer")},
    {XScanEngine::RECORD_TYPE_PERSONALDATA, "Personal data", QObject::tr("Personal data")},
    {XScanEngine::RECORD_TYPE_PETOOL, "PE Tool", QString("PE %1").arg(QObject::tr("Tool"))},
    {XScanEngine::RECORD_TYPE_PLATFORM, "Platform", QObject::tr("Platform")},
    {XScanEngine::RECORD_TYPE_PLAYER, "Player", QObject::tr("Player")},
    {XScanEngine::RECORD_TYPE_PRODUCER, "Producer", QObject::tr("Producer")},
    {XScanEngine::RECORD_TYPE_PROTECTION, "Protection", QObject::tr("Protection")},
    {XScanEngine::RECORD_TYPE_PROTECTOR, "Protector", QObject::tr("Protector")},
    {XScanEngine::RECORD_TYPE_PROTECTORDATA, "Protector data", QObject::tr("Protector data")},
    {XScanEngine::RECORD_TYPE_ROM, "ROM", QString("ROM")},
    {XScanEngine::RECORD_TYPE_SFX, "SFX", QString("SFX")},
    {XScanEngine::RECORD_TYPE_SFXDATA, "SFX data", QString("SFX %1").arg(QObject::tr("data"))},
    {XScanEngine::RECORD_TYPE_SIGNTOOL, "Sign tool", QObject::tr("Sign tool")},
    {XScanEngine::RECORD_TYPE_SOURCECODE, "Source code", QObject::tr("Source code")},
    {XScanEngine::RECORD_TYPE_STUB, "Stub", QObject::tr("Stub")},
    {XScanEngine::RECORD_TYPE_TOOL, "Tool", QObject::tr("Tool")},
    {XScanEngine::RECORD_TYPE_TROJAN, "Trojan", QObject::tr("Trojan")},
    {XScanEngine::RECORD_TYPE_VIRTUALMACHINE, "Virtual machine", QObject::tr("Virtual machine")},
    {XScanEngine::RECORD_TYPE_VIRUS, "Virus", QObject::tr("Virus")},
};

XBinary::XIDSTRING _TABLE_XScanEngine_RECORD_NAME[] = {
    {XScanEngine::RECORD_NAME_UNKNOWN, QString("Unknown")},
    {XScanEngine::RECORD_NAME_12311134, QString("12311134")},
    {XScanEngine::RECORD_NAME_1337EXECRYPTER, QString("1337 Exe Crypter")},
    {XScanEngine::RECORD_NAME_32LITE, QString("32Lite")},
    {XScanEngine::RECORD_NAME_624, QString("624")},
    {XScanEngine::RECORD_NAME_7Z, QString("7-Zip")},
    {XScanEngine::RECORD_NAME_AASE, QString("Aase")},
    {XScanEngine::RECORD_NAME_ABCCRYPTOR, QString("ABC Cryptor")},
    {XScanEngine::RECORD_NAME_ACPROTECT, QString("ACProtect")},
    {XScanEngine::RECORD_NAME_ACTIVEMARK, QString("ActiveMARK")},
    {XScanEngine::RECORD_NAME_ACTUALINSTALLER, QString("Actual Installer")},
    {XScanEngine::RECORD_NAME_ADVANCEDINSTALLER, QString("Advanced Installer")},
    {XScanEngine::RECORD_NAME_ADVANCEDUPXSCRAMMBLER, QString("Advanced UPX Scrammbler")},
    {XScanEngine::RECORD_NAME_AESOBFUSCATOR, QString("AESObfuscator")},
    {XScanEngine::RECORD_NAME_AFFILLIATEEXE, QString("AffilliateEXE")},
    {XScanEngine::RECORD_NAME_AGAINNATIVITYCRYPTER, QString("Again Nativity Crypter")},
    {XScanEngine::RECORD_NAME_AGILENET, QString("Agile .NET")},
    {XScanEngine::RECORD_NAME_AHPACKER, QString("AHPacker")},
    {XScanEngine::RECORD_NAME_AHTEAMEPPROTECTOR, QString("AHTeam EP Protector")},
    {XScanEngine::RECORD_NAME_AINEXE, QString("AINEXE")},
    {XScanEngine::RECORD_NAME_AIX, QString("AIX")},
    {XScanEngine::RECORD_NAME_ALCHEMYMINDWORKS, QString("Alchemy Mindworks")},
    {XScanEngine::RECORD_NAME_ALEXPROTECTOR, QString("Alex Protector")},
    {XScanEngine::RECORD_NAME_ALIASOBJ, QString("ALIASOBJ")},
    {XScanEngine::RECORD_NAME_ALIBABACLANG, QString("Alibaba clang")},
    {XScanEngine::RECORD_NAME_ALIBABAPROTECTION, QString("Alibaba Protection")},
    {XScanEngine::RECORD_NAME_ALIENYZE, QString("Alienyze")},
    {XScanEngine::RECORD_NAME_ALIPAYCLANG, QString("Alipay clang")},
    {XScanEngine::RECORD_NAME_ALIPAYOBFUSCATOR, QString("Alipay Obfuscator")},
    {XScanEngine::RECORD_NAME_ALLATORIOBFUSCATOR, QString("Allatori Obfuscator")},
    {XScanEngine::RECORD_NAME_ALLOY, QString("Alloy")},
    {XScanEngine::RECORD_NAME_ALPINECLANG, QString("Alpine clang")},
    {XScanEngine::RECORD_NAME_ALPINELINUX, QString("Alpine Linux")},
    {XScanEngine::RECORD_NAME_ALUWAIN, QString("Aluwain")},
    {XScanEngine::RECORD_NAME_AMIGA, QString("Amiga")},
    {XScanEngine::RECORD_NAME_ANDPAKK2, QString("ANDpakk2")},
    {XScanEngine::RECORD_NAME_ANDROID, QString("Android")},
    {XScanEngine::RECORD_NAME_ANDROIDAPKSIGNER, QString("Android apksigner")},
    {XScanEngine::RECORD_NAME_ANDROIDARSC, QString("Android ARSC")},
    {XScanEngine::RECORD_NAME_ANDROIDCLANG, QString("Android clang")},
    {XScanEngine::RECORD_NAME_ANDROIDGRADLE, QString("Android Gradle")},
    {XScanEngine::RECORD_NAME_ANDROIDJETPACK, QString("Android Jetpack")},
    {XScanEngine::RECORD_NAME_ANDROIDMAVENPLUGIN, QString("Android Maven Plugin")},
    {XScanEngine::RECORD_NAME_ANDROIDNDK, QString("Android NDK")},
    {XScanEngine::RECORD_NAME_ANDROIDSDK, QString("Android SDK")},
    {XScanEngine::RECORD_NAME_ANDROIDSIGNAPK, QString("Android SignApk")},
    {XScanEngine::RECORD_NAME_ANDROIDXML, QString("Android XML")},
    {XScanEngine::RECORD_NAME_ANSKYAPOLYMORPHICPACKER, QString("Anskya Polymorphic Packer")},
    {XScanEngine::RECORD_NAME_ANSLYMPACKER, QString("AnslymPacker")},
    {XScanEngine::RECORD_NAME_ANTIDOTE, QString("AntiDote")},
    {XScanEngine::RECORD_NAME_ANTILAME, QString("Anti-LAME")},
    {XScanEngine::RECORD_NAME_ANTILVL, QString("AntiLVL")},
    {XScanEngine::RECORD_NAME_APACHEANT, QString("Apache Ant")},
    {XScanEngine::RECORD_NAME_APACK, QString("aPACK")},
    {XScanEngine::RECORD_NAME_APKEDITOR, QString("ApkEditor")},
    {XScanEngine::RECORD_NAME_APKENCRYPTOR, QString("ApkEncryptor")},
    {XScanEngine::RECORD_NAME_APKMODIFIERSIGNAPK, QString("ApkModifier SignApk")},
    {XScanEngine::RECORD_NAME_APKPROTECT, QString("APKProtect")},
    {XScanEngine::RECORD_NAME_APKPROTECTOR, QString("ApkProtector")},
    {XScanEngine::RECORD_NAME_APKS, QString("APKS")},
    {XScanEngine::RECORD_NAME_APKSIGNATURESCHEME, QString("APK Signature Scheme")},
    {XScanEngine::RECORD_NAME_APKSIGNER, QString("ApkSigner")},
    {XScanEngine::RECORD_NAME_APKTOOLPLUS, QString("ApkToolPlus")},
    {XScanEngine::RECORD_NAME_APK_SIGNER, QString("apk-signer")},
    {XScanEngine::RECORD_NAME_APPGUARD, QString("AppGuard")},
    {XScanEngine::RECORD_NAME_APPIMAGE, QString("AppImage")},
    {XScanEngine::RECORD_NAME_APPLEJDK, QString("Apple JDK")},
    {XScanEngine::RECORD_NAME_APPLELLVM, QString("Apple LLVM")},
    {XScanEngine::RECORD_NAME_APPORTABLECLANG, QString("Apportable clang")},
    {XScanEngine::RECORD_NAME_APPSOLID, QString("AppSolid")},
    {XScanEngine::RECORD_NAME_AR, QString("ar")},
    {XScanEngine::RECORD_NAME_ARCRYPT, QString("AR Crypt")},
    {XScanEngine::RECORD_NAME_ARJ, QString("ARJ")},
    {XScanEngine::RECORD_NAME_ARMADILLO, QString("Armadillo")},
    {XScanEngine::RECORD_NAME_ARMASSEMBLER, QString("ARM Assembler")},
    {XScanEngine::RECORD_NAME_ARMC, QString("ARM C")},
    {XScanEngine::RECORD_NAME_ARMCCPP, QString("ARM C/C++")},
    {XScanEngine::RECORD_NAME_ARMLINKER, QString("ARM Linker")},
    {XScanEngine::RECORD_NAME_ARMNEONCCPP, QString("ARM NEON C/C++")},
    {XScanEngine::RECORD_NAME_ARMPROTECTOR, QString("ARM Protector")},
    {XScanEngine::RECORD_NAME_ARMTHUMBCCPP, QString("ARM/Thumb C/C++")},
    {XScanEngine::RECORD_NAME_ARMTHUMBMACROASSEMBLER, QString("ARM/Thumb Macro Assembler")},
    {XScanEngine::RECORD_NAME_ARNORBCPL, QString("Arnor BCPL")},
    {XScanEngine::RECORD_NAME_AROS, QString("AROS")},
    {XScanEngine::RECORD_NAME_ARTEKADA, QString("Artek Ada")},
    {XScanEngine::RECORD_NAME_ARXAN, QString("Arxan")},
    {XScanEngine::RECORD_NAME_ASDPACK, QString("ASDPack")},
    {XScanEngine::RECORD_NAME_ASMGUARD, QString("ASM Guard")},
    {XScanEngine::RECORD_NAME_ASPACK, QString("ASPack")},
    {XScanEngine::RECORD_NAME_ASPLINUX, QString("ASPLinux")},
    {XScanEngine::RECORD_NAME_ASPROTECT, QString("ASProtect")},
    {XScanEngine::RECORD_NAME_ASSCRYPTER, QString("Ass Crypter")},
    {XScanEngine::RECORD_NAME_ASSEMBLER, QString("Assembler")},
    {XScanEngine::RECORD_NAME_ASSEMBLYINVOKE, QString("AssemblyInvoke")},
    {XScanEngine::RECORD_NAME_AU, QString("AU")},
    {XScanEngine::RECORD_NAME_AUTOIT, QString("AutoIt")},
    {XScanEngine::RECORD_NAME_AVASTANTIVIRUS, QString("Avast Antivirus")},
    {XScanEngine::RECORD_NAME_AVERCRYPTOR, QString("AverCryptor")},
    {XScanEngine::RECORD_NAME_AVI, QString("AVI")},
    {XScanEngine::RECORD_NAME_AVPACK, QString("AVPACK")},
    {XScanEngine::RECORD_NAME_AXE, QString("AXE")},
    {XScanEngine::RECORD_NAME_AZPROTECT, QString("AZProtect")},
    {XScanEngine::RECORD_NAME_AZTECC80, QString("Aztec C80")},
    {XScanEngine::RECORD_NAME_AZTECC86, QString("Aztec C86")},
    {XScanEngine::RECORD_NAME_BABELNET, QString("Babel .NET")},
    {XScanEngine::RECORD_NAME_BACKDOORPECOMPRESSPROTECTOR, QString("Backdoor PE Compress Protector")},
    {XScanEngine::RECORD_NAME_BAIDUPROTECTION, QString("Baidu Protection")},
    {XScanEngine::RECORD_NAME_BAIDUSIGNATUREPLATFORM, QString("Baidu Signature platform")},
    {XScanEngine::RECORD_NAME_BAMBAM, QString("bambam")},
    {XScanEngine::RECORD_NAME_BANGCLEPROTECTION, QString("Bangcle Protection")},
    {XScanEngine::RECORD_NAME_BASIC4ANDROID, QString("Basic4Android")},
    {XScanEngine::RECORD_NAME_BASIC, QString("BASIC")},
    {XScanEngine::RECORD_NAME_BAT2EXEC, QString("BAT2EXEC")},
    {XScanEngine::RECORD_NAME_BDSC, QString("BDS C")},
    {XScanEngine::RECORD_NAME_BEAWEBLOGIC, QString("BEA WebLogic")},
    {XScanEngine::RECORD_NAME_BEROEXEPACKER, QString("BeRoEXEPacker")},
    {XScanEngine::RECORD_NAME_BESTPROTECTIONKIT, QString("Best Protection Kit")},
    {XScanEngine::RECORD_NAME_BIOHAZARDCRYPTER, QString("Biohazard Crypter")},
    {XScanEngine::RECORD_NAME_BITMAPINFOHEADER, QString("Bitmap Info Header")},
    {XScanEngine::RECORD_NAME_BITROCKINSTALLER, QString("BitRock Installer")},
    {XScanEngine::RECORD_NAME_BITSHAPEPECRYPT, QString("BitShape PE Crypt")},
    {XScanEngine::RECORD_NAME_BLADEJOINER, QString("Blade Joiner")},
    {XScanEngine::RECORD_NAME_BORLANDCCPP, QString("Borland C/C++")},
    {XScanEngine::RECORD_NAME_BORLANDCPP, QString("Borland C++")},
    {XScanEngine::RECORD_NAME_BORLANDCPPBUILDER, QString("Borland C++ Builder")},
    {XScanEngine::RECORD_NAME_BORLANDDEBUGINFO, QString("Borland Debug Info")},
    {XScanEngine::RECORD_NAME_BORLANDDELPHI, QString("Borland Delphi")},
    {XScanEngine::RECORD_NAME_BORLANDDELPHIDOTNET, QString("Borland Delphi .NET")},
    {XScanEngine::RECORD_NAME_BORLANDOBJECTPASCALDELPHI, QString("Borland Object Pascal(Delphi)")},
    {XScanEngine::RECORD_NAME_BORLANDOSSERVICES, QString("Borland OS Services")},
    {XScanEngine::RECORD_NAME_BOXEDAPPPACKER, QString("BoxedApp Packer")},
    {XScanEngine::RECORD_NAME_BREAKINTOPATTERN, QString("Break Into Pattern")},
    {XScanEngine::RECORD_NAME_BRIDGEOS, QString("bridgeOS")},
    {XScanEngine::RECORD_NAME_BRIDGEOSSDK, QString("bridgeOS SDK")},
    {XScanEngine::RECORD_NAME_BTWORKSCODEGUARD, QString("Btworks CodeGuard")},
    {XScanEngine::RECORD_NAME_BUNDLETOOL, QString("BundleTool")},
    {XScanEngine::RECORD_NAME_BURNEYE, QString("Burneye")},
    {XScanEngine::RECORD_NAME_BYTEDANCESECCOMPILER, QString("ByteDance-SecCompiler")},
    {XScanEngine::RECORD_NAME_BYTEGUARD, QString("ByteGuard")},
    {XScanEngine::RECORD_NAME_BZIP2, QString("bzip2")},
    {XScanEngine::RECORD_NAME_C, QString("C")},
    {XScanEngine::RECORD_NAME_CAB, QString("CAB")},
    {XScanEngine::RECORD_NAME_CARBON, QString("Carbon")},
    {XScanEngine::RECORD_NAME_CAUSEWAY, QString("CauseWay")},
    {XScanEngine::RECORD_NAME_CB80, QString("CB80")},
    {XScanEngine::RECORD_NAME_CBASIC, QString("CBASIC")},
    {XScanEngine::RECORD_NAME_CCBYUNIHACKERS, QString("CC by UniHackers")},
    {XScanEngine::RECORD_NAME_CCBYVORONTSOV, QString("CC by Vorontsov")},
    {XScanEngine::RECORD_NAME_CCPP, QString("C/C++")},
    {XScanEngine::RECORD_NAME_CELESTYFILEBINDER, QString("Celesty File Binder")},
    {XScanEngine::RECORD_NAME_CEXE, QString("CExe")},
    {XScanEngine::RECORD_NAME_CHROMIUMCRASHPAD, QString("Chromium Crashpad")},
    {XScanEngine::RECORD_NAME_CIGICIGICRYPTER, QString("Cigicigi Crypter")},
    {XScanEngine::RECORD_NAME_CIL, QString("cil")},
    {XScanEngine::RECORD_NAME_CLANG, QString("clang")},
    {XScanEngine::RECORD_NAME_CLICKTEAM, QString("ClickTeam")},
    {XScanEngine::RECORD_NAME_CLISECURE, QString("CliSecure")},
    {XScanEngine::RECORD_NAME_CLIVEPARTRIDGEBCPL, QString("Clive Partridge BCPL")},
    {XScanEngine::RECORD_NAME_COCOA, QString("Cocoa")},
    {XScanEngine::RECORD_NAME_CODEGEARCPP, QString("CodeGear C++")},
    {XScanEngine::RECORD_NAME_CODEGEARCPPBUILDER, QString("CodeGear C++ Builder")},
    {XScanEngine::RECORD_NAME_CODEGEARDELPHI, QString("CodeGear Delphi")},
    {XScanEngine::RECORD_NAME_CODEGEAROBJECTPASCALDELPHI, QString("Codegear Object Pascal(Delphi)")},
    {XScanEngine::RECORD_NAME_CODESIGN, QString("codesign")},
    {XScanEngine::RECORD_NAME_CODEVEIL, QString("CodeVeil")},
    {XScanEngine::RECORD_NAME_CODEVIEWDEBUGINFO, QString("CodeView Debug Info")},
    {XScanEngine::RECORD_NAME_CODEWALL, QString("CodeWall")},
    {XScanEngine::RECORD_NAME_COFF, QString("COFF")},
    {XScanEngine::RECORD_NAME_COMEXSIGNAPK, QString("COMEX SignApk")},
    {XScanEngine::RECORD_NAME_COMICBOOKARCHIVE, QString("Comic Book Archive")},
    {XScanEngine::RECORD_NAME_COMPACK, QString("COMPACK")},
    {XScanEngine::RECORD_NAME_COMPOUNDFILEBINARYFORMAT, QString("Compound File Binary Format")},
    {XScanEngine::RECORD_NAME_CONFUSER, QString("Confuser")},
    {XScanEngine::RECORD_NAME_CONFUSEREX, QString("ConfuserEx")},
    {XScanEngine::RECORD_NAME_COPYMINDER, QString("CopyMinder")},
    {XScanEngine::RECORD_NAME_CPM, QString("CP/M")},
    {XScanEngine::RECORD_NAME_CPP, QString("C++")},
    {XScanEngine::RECORD_NAME_CREATEINSTALL, QString("CreateInstall")},
    {XScanEngine::RECORD_NAME_CRINKLER, QString("Crinkler")},
    {XScanEngine::RECORD_NAME_CRUNCH, QString("Crunch")},
    {XScanEngine::RECORD_NAME_CRYEXE, QString("CryEXE")},
    {XScanEngine::RECORD_NAME_CRYPACK, QString("CRYPACK")},
    {XScanEngine::RECORD_NAME_CRYPTABLESEDUCATION, QString("Cryptable Seduction")},
    {XScanEngine::RECORD_NAME_CRYPTBYALEX, QString("Crypt(Alex)")},
    {XScanEngine::RECORD_NAME_CRYPTCOM, QString("CryptCom")},
    {XScanEngine::RECORD_NAME_CRYPTDISMEMBER, QString("Crypt(Dismember)")},
    {XScanEngine::RECORD_NAME_CRYPTER, QString("Crypter")},
    {XScanEngine::RECORD_NAME_CRYPTEXE, QString("CryptExe")},
    {XScanEngine::RECORD_NAME_CRYPTIC, QString("Cryptic")},
    {XScanEngine::RECORD_NAME_CRYPTOCRACKPEPROTECTOR, QString("CrypToCrack Pe Protector")},
    {XScanEngine::RECORD_NAME_CRYPTOOBFUSCATORFORNET, QString("Crypto Obfuscator For .Net")},
    {XScanEngine::RECORD_NAME_CRYPTORBYDISMEMBER, QString("Cryptor by Dismember")},
    {XScanEngine::RECORD_NAME_CRYPTORBYEVILGENIUS, QString("Cryptor by Evil Genius")},
    {XScanEngine::RECORD_NAME_CRYPTOZ, QString("CRyptOZ")},
    {XScanEngine::RECORD_NAME_CRYPTRROADS, QString("Crypt R.roads")},
    {XScanEngine::RECORD_NAME_CSCRYPTPRO, QString("CSCRYPT Pro")},
    {XScanEngine::RECORD_NAME_CSHARP, QString("C#")},
    {XScanEngine::RECORD_NAME_CVTOMF, QString("CVTOMF")},
    {XScanEngine::RECORD_NAME_CVTPGD, QString("Cvtpgd")},
    {XScanEngine::RECORD_NAME_CVTRES, QString("CVTRES")},
    {XScanEngine::RECORD_NAME_CWSDPMI, QString("CWSDPMI")},
    {XScanEngine::RECORD_NAME_CYGWIN, QString("Cygwin")},
    {XScanEngine::RECORD_NAME_D2JAPKSIGN, QString("d2j-apk-sign")},
    {XScanEngine::RECORD_NAME_D, QString("D")},
    {XScanEngine::RECORD_NAME_DALKRYPT, QString("DalKrypt")},
    {XScanEngine::RECORD_NAME_DALVIK, QString("Dalvik")},
    {XScanEngine::RECORD_NAME_DARKSTOP, QString("DaRKSToP")},
    {XScanEngine::RECORD_NAME_DBPE, QString("DBPE")},
    {XScanEngine::RECORD_NAME_DCRYPTPRIVATE, QString("DCrypt Private")},
    {XScanEngine::RECORD_NAME_DEB, QString("DEB")},
    {XScanEngine::RECORD_NAME_DEBIANCLANG, QString("Debian clang")},
    {XScanEngine::RECORD_NAME_DEBIANLINUX, QString("Debian Linux")},
    {XScanEngine::RECORD_NAME_DEEPSEA, QString("DeepSea")},
    {XScanEngine::RECORD_NAME_DEPACK, QString("dePack")},
    {XScanEngine::RECORD_NAME_DEPLOYMASTER, QString("DeployMaster")},
    {XScanEngine::RECORD_NAME_DESMETC, QString("DeSmet C")},
    {XScanEngine::RECORD_NAME_DEX2JAR, QString("dex2jar")},
    {XScanEngine::RECORD_NAME_DEX, QString("DEX")},
    {XScanEngine::RECORD_NAME_DEXGUARD, QString("DexGuard")},
    {XScanEngine::RECORD_NAME_DEXLIB2, QString("dexlib2")},
    {XScanEngine::RECORD_NAME_DEXLIB, QString("dexlib")},
    {XScanEngine::RECORD_NAME_DEXMERGE, QString("DexMerge")},
    {XScanEngine::RECORD_NAME_DEXPROTECTOR, QString("DexProtector")},
    {XScanEngine::RECORD_NAME_DIET, QString("DIET")},
    {XScanEngine::RECORD_NAME_DIGITALRESEARCH, QString("Digital Research")},
    {XScanEngine::RECORD_NAME_DIGITALRESEARCHC, QString("Digital Research C")},
    {XScanEngine::RECORD_NAME_DIGITALRESEARCHMTPASCAL, QString("Digital Research Pascal/MT+86")},
    {XScanEngine::RECORD_NAME_DIGITALRESEARCHPLI80, QString("Digital Research PL/I-80")},
    {XScanEngine::RECORD_NAME_DIGITALRESEARCHPLI86, QString("Digital Research PL/I-86")},
    {XScanEngine::RECORD_NAME_DIGPAK, QString("DIGPAK")},
    {XScanEngine::RECORD_NAME_DINGBAOZENGNATIVEOBFUSCATOR, QString("Dingbaozeng native obfuscator")},
    {XScanEngine::RECORD_NAME_DIRTYCRYPTOR, QString("DirTy Cryptor")},
    {XScanEngine::RECORD_NAME_DJVU, QString("DjVu")},
    {XScanEngine::RECORD_NAME_DMD, QString("DMD")},
    {XScanEngine::RECORD_NAME_DMD32, QString("DMD32")},
    {XScanEngine::RECORD_NAME_DNGUARD, QString("DNGuard")},
    {XScanEngine::RECORD_NAME_DOS16M, QString("DOS/16M")},
    {XScanEngine::RECORD_NAME_DOS4G, QString("DOS/4G")},
    {XScanEngine::RECORD_NAME_DOTBJFNT, QString(".BJFnt")},
    {XScanEngine::RECORD_NAME_DOTFIXNICEPROTECT, QString("DotFix Nice Protect")},
    {XScanEngine::RECORD_NAME_DOTFUSCATOR, QString("Dotfuscator")},
    {XScanEngine::RECORD_NAME_DOTNET, QString(".NET")},
    {XScanEngine::RECORD_NAME_DOTNETREACTOR, QString(".NET Reactor")},
    {XScanEngine::RECORD_NAME_DOTNETSHRINK, QString(".netshrink")},
    {XScanEngine::RECORD_NAME_DOTNETSPIDER, QString(".NET Spider")},
    {XScanEngine::RECORD_NAME_DOTNETZ, QString(".NETZ")},
    {XScanEngine::RECORD_NAME_DOTOOLSSIGNAPK, QString("dotools sign apk")},
    {XScanEngine::RECORD_NAME_DRACO, QString("Draco")},
    {XScanEngine::RECORD_NAME_DRAGONARMOR, QString("DragonArmor")},
    {XScanEngine::RECORD_NAME_DROPBOX, QString("Dropbox")},
    {XScanEngine::RECORD_NAME_DVCLAL, QString("DVCLAL")},
    {XScanEngine::RECORD_NAME_DWARFDEBUGINFO, QString("DWARF Debug Info")},
    {XScanEngine::RECORD_NAME_DX, QString("dx")},
    {XScanEngine::RECORD_NAME_DXSHIELD, QString("DxShield")},
    {XScanEngine::RECORD_NAME_DYAMAR, QString("DYAMAR")},
    {XScanEngine::RECORD_NAME_DYNASM, QString("DynASM")},
    {XScanEngine::RECORD_NAME_EASYPROTECTOR, QString("EasyProtector")},
    {XScanEngine::RECORD_NAME_EAZFUSCATOR, QString("Eazfuscator")},
    {XScanEngine::RECORD_NAME_ECLIPSE, QString("Eclipse")},
    {XScanEngine::RECORD_NAME_ECMASCRIPT, QString("ECMAScript")},
    {XScanEngine::RECORD_NAME_ELECKEY, QString("ElecKey")},
    {XScanEngine::RECORD_NAME_EMBARCADEROCPP, QString("Embarcadero C++")},
    {XScanEngine::RECORD_NAME_EMBARCADEROCPPBUILDER, QString("Embarcadero C++ Builder")},
    {XScanEngine::RECORD_NAME_EMBARCADERODELPHI, QString("Embarcadero Delphi")},
    {XScanEngine::RECORD_NAME_EMBARCADERODELPHIDOTNET, QString("Embarcadero Delphi .NET")},
    {XScanEngine::RECORD_NAME_EMBARCADEROOBJECTPASCALDELPHI, QString("Embarcadero Object Pascal(Delphi)")},
    {XScanEngine::RECORD_NAME_EMPTYFILE, QString("Empty File")},
    {XScanEngine::RECORD_NAME_ENCRYPTPE, QString("EncryptPE")},
    {XScanEngine::RECORD_NAME_ENIGMA, QString("ENIGMA")},
    {XScanEngine::RECORD_NAME_ENIGMAVIRTUALBOX, QString("Enigma Virtual Box")},
    {XScanEngine::RECORD_NAME_EPACK, QString("EPACK")},
    {XScanEngine::RECORD_NAME_EPEXEPACK, QString("!EP(EXE Pack)")},
    {XScanEngine::RECORD_NAME_EPROT, QString("!EProt")},
    {XScanEngine::RECORD_NAME_EPW, QString("EPW")},
    {XScanEngine::RECORD_NAME_EXCELSIORJET, QString("Excelsior JET")},
    {XScanEngine::RECORD_NAME_EXE2COM, QString("EXE2COM")},
    {XScanEngine::RECORD_NAME_EXE32PACK, QString("exe32pack")},
    {XScanEngine::RECORD_NAME_EXECOMCONVERTERS, QString("EXE-COM Converters")},
    {XScanEngine::RECORD_NAME_EXECRYPT, QString("EXECrypt")},
    {XScanEngine::RECORD_NAME_EXECRYPTOR, QString("EXECryptor")},
    {XScanEngine::RECORD_NAME_EXECUTRIX, QString("Executrix Compressor")},
    {XScanEngine::RECORD_NAME_EXEFOG, QString("ExeFog")},
    {XScanEngine::RECORD_NAME_EXEGUARD, QString("EXEGUARD")},
    {XScanEngine::RECORD_NAME_EXEJOINER, QString("ExeJoiner")},
    {XScanEngine::RECORD_NAME_EXELITE, QString("ExeLITE")},
    {XScanEngine::RECORD_NAME_EXELOCK, QString("EXELOCK")},
    {XScanEngine::RECORD_NAME_EXELOCK666, QString("EXELOCK 666")},
    {XScanEngine::RECORD_NAME_EXEMPLARINSTALLER, QString("Exemplar Installer")},
    {XScanEngine::RECORD_NAME_EXEPACK, QString("EXEPACK")},
    {XScanEngine::RECORD_NAME_EXEPASSWORDPROTECTOR, QString("EXE Password Protector")},
    {XScanEngine::RECORD_NAME_EXESAX, QString("ExeSax")},
    {XScanEngine::RECORD_NAME_EXESHIELD, QString("Exe Shield")},
    {XScanEngine::RECORD_NAME_EXESTEALTH, QString("ExeStealth")},
    {XScanEngine::RECORD_NAME_EXPORT, QString("Export")},
    {XScanEngine::RECORD_NAME_EXPRESSOR, QString("eXPressor")},
    {XScanEngine::RECORD_NAME_EXPRESSOR_KERNEL32, QString("eXPressor[Kernel32]")},
    {XScanEngine::RECORD_NAME_EXPRESSOR_USER32, QString("eXPressor[User32]")},
    {XScanEngine::RECORD_NAME_EZIP, QString("EZIP")},
    {XScanEngine::RECORD_NAME_FAKESIGNATURE, QString("Fake signature")},
    {XScanEngine::RECORD_NAME_FAKUSCRYPTOR, QString("Fakus Cryptor")},
    {XScanEngine::RECORD_NAME_FASM, QString("FASM")},
    {XScanEngine::RECORD_NAME_FASTFILECRYPT, QString("Fast File Crypt")},
    {XScanEngine::RECORD_NAME_FASTPROXY, QString("fast-proxy")},
    {XScanEngine::RECORD_NAME_FEARZCRYPTER, QString("fEaRz Crypter")},
    {XScanEngine::RECORD_NAME_FEARZPACKER, QString("fEaRz Packer")},
    {XScanEngine::RECORD_NAME_FENIXOS, QString("FenixOS")},
    {XScanEngine::RECORD_NAME_FILESHIELD, QString("FileShield")},
    {XScanEngine::RECORD_NAME_FISHNET, QString("FISH .NET")},
    {XScanEngine::RECORD_NAME_FISHPEPACKER, QString("Fish PE Packer")},
    {XScanEngine::RECORD_NAME_FISHPESHIELD, QString("FishPE Shield")},
    {XScanEngine::RECORD_NAME_FLASHVIDEO, QString("Flash Video")},
    {XScanEngine::RECORD_NAME_FLEXLM, QString("Flex License Manager")},
    {XScanEngine::RECORD_NAME_FLEXNET, QString("FlexNet Licensing")},
    {XScanEngine::RECORD_NAME_FORTRAN, QString("Fortran")},
    {XScanEngine::RECORD_NAME_FOUNDATION, QString("Foundation")},
    {XScanEngine::RECORD_NAME_FPC, QString("Free Pascal")},
    {XScanEngine::RECORD_NAME_FREEBSD, QString("FreeBSD")},
    {XScanEngine::RECORD_NAME_FREECRYPTOR, QString("FreeCryptor")},
    {XScanEngine::RECORD_NAME_FSG, QString("FSG")},
    {XScanEngine::RECORD_NAME_FTLMODULA2, QString("FTL Modula-2")},
    {XScanEngine::RECORD_NAME_GCC, QString("GCC")},
    {XScanEngine::RECORD_NAME_GENERIC, QString("Generic")},
    {XScanEngine::RECORD_NAME_GENERICLINKER, QString("Generic Linker")},
    {XScanEngine::RECORD_NAME_GENTEEINSTALLER, QString("Gentee Installer")},
    {XScanEngine::RECORD_NAME_GENTOOLINUX, QString("Gentoo Linux")},
    {XScanEngine::RECORD_NAME_GHAZZACRYPTER, QString("GhaZza CryPter")},  // st
    {XScanEngine::RECORD_NAME_GHOSTINSTALLER, QString("Ghost Installer")},
    {XScanEngine::RECORD_NAME_GIF, QString("GIF")},
    {XScanEngine::RECORD_NAME_GIXPROTECTOR, QString("G!X Protector")},
    {XScanEngine::RECORD_NAME_GKRIPTO, QString("GKripto")},
    {XScanEngine::RECORD_NAME_GKSETUPSFX, QString("GkSetup SFX")},
    {XScanEngine::RECORD_NAME_GNUASSEMBLER, QString("GNU Assembler")},
    {XScanEngine::RECORD_NAME_GNULINKER, QString("GNU ld")},
    {XScanEngine::RECORD_NAME_GO, QString("Go")},
    {XScanEngine::RECORD_NAME_GO32STUB, QString("Go32 Stub")},
    {XScanEngine::RECORD_NAME_GOASM, QString("GoAsm")},
    {XScanEngine::RECORD_NAME_GOATSPEMUTILATOR, QString("Goat's PE Mutilator")},
    {XScanEngine::RECORD_NAME_GOLD, QString("gold")},
    {XScanEngine::RECORD_NAME_GOLIATHNET, QString("Goliath .NET")},
    {XScanEngine::RECORD_NAME_GOLINK, QString("GoLink")},
    {XScanEngine::RECORD_NAME_GOOGLE, QString("Google")},
    {XScanEngine::RECORD_NAME_GOOGLEPLAY, QString("Google Play")},
    {XScanEngine::RECORD_NAME_GPATCH, QString("GPatch")},
    {XScanEngine::RECORD_NAME_GPINSTALL, QString("GP-Install")},
    {XScanEngine::RECORD_NAME_GUARDIANSTEALTH, QString("Guardian Stealth")},
    {XScanEngine::RECORD_NAME_GZIP, QString("GZIP")},
    {XScanEngine::RECORD_NAME_H4CKY0UORGCRYPTER, QString("H4ck-y0u.org Crypter")},
    {XScanEngine::RECORD_NAME_HACCREWCRYPTER, QString("HAC Crew Crypter")},
    {XScanEngine::RECORD_NAME_HACKSTOP, QString("HackStop")},
    {XScanEngine::RECORD_NAME_HALVCRYPTER, QString("HaLV Crypter")},
    {XScanEngine::RECORD_NAME_HANCOMLINUX, QString("Hancom Linux")},
    {XScanEngine::RECORD_NAME_HDUS_WJUS, QString("Hdus-Wjus")},
    {XScanEngine::RECORD_NAME_HIAPKCOM, QString("www.HiAPK.com")},
    {XScanEngine::RECORD_NAME_HIDEANDPROTECT, QString("Hide&Protect")},
    {XScanEngine::RECORD_NAME_HIDEPE, QString("HidePE")},
    {XScanEngine::RECORD_NAME_HIKARIOBFUSCATOR, QString("HikariObfuscator")},
    {XScanEngine::RECORD_NAME_HISOFTPASCAL, QString("HiSoft Pascal")},
    {XScanEngine::RECORD_NAME_HITECHC, QString("HI-TECH C")},
    {XScanEngine::RECORD_NAME_HMIMYSPACKER, QString("Hmimys Packer")},
    {XScanEngine::RECORD_NAME_HMIMYSPROTECTOR, QString("Hmimys's Protector")},
    {XScanEngine::RECORD_NAME_HOCHSTRASSERMODULA2, QString("Hochstrasser Modula-2")},
    {XScanEngine::RECORD_NAME_HOODLUM, QString("HOODLUM")},
    {XScanEngine::RECORD_NAME_HOUNDHACKCRYPTER, QString("Hound Hack Crypter")},
    {XScanEngine::RECORD_NAME_HPUX, QString("HP-UX")},
    {XScanEngine::RECORD_NAME_HTML, QString("HTML")},
    {XScanEngine::RECORD_NAME_HXS, QString("HXS")},
    {XScanEngine::RECORD_NAME_HYPERTECHCRACKPROOF, QString("HyperTech Crackproof")},
    {XScanEngine::RECORD_NAME_IBMJDK, QString("IBM JDK")},
    {XScanEngine::RECORD_NAME_IBMPCBASIC, QString("IBM PC BASIC Compiler")},
    {XScanEngine::RECORD_NAME_IBMPCFORTRAN, QString("IBM PC Fortran")},
    {XScanEngine::RECORD_NAME_IBMPCPASCAL, QString("IBM PC Pascal")},
    {XScanEngine::RECORD_NAME_ICE, QString("ICE")},
    {XScanEngine::RECORD_NAME_ICRYPT, QString("ICrypt")},
    {XScanEngine::RECORD_NAME_IJIAMI, QString("iJiami")},
    {XScanEngine::RECORD_NAME_IJIAMILLVM, QString("iJiami LLVM")},
    {XScanEngine::RECORD_NAME_IKVMDOTNET, QString("IKVM.NET")},
    {XScanEngine::RECORD_NAME_IL2CPP, QString("IL2CPP")},
    {XScanEngine::RECORD_NAME_ILASM, QString("ILAsm")},
    {XScanEngine::RECORD_NAME_IMPORT, QString("Import")},
    {XScanEngine::RECORD_NAME_INFCRYPTOR, QString("INF Cryptor")},
    {XScanEngine::RECORD_NAME_INNOSETUP, QString("Inno Setup")},
    {XScanEngine::RECORD_NAME_IEXPRESS, QString("IExpress")},
    {XScanEngine::RECORD_NAME_INQUARTOSOBFUSCATOR, QString("Inquartos Obfuscator")},
    {XScanEngine::RECORD_NAME_INSTALL4J, QString("install4j")},
    {XScanEngine::RECORD_NAME_INSTALLANYWHERE, QString("InstallAnywhere")},
    {XScanEngine::RECORD_NAME_INSTALLAWARE, QString("InstallAware")},
    {XScanEngine::RECORD_NAME_INSTALLFORGE, QString("InstallForge")},
    {XScanEngine::RECORD_NAME_INSTALLSHIELD, QString("InstallShield")},
    {XScanEngine::RECORD_NAME_INSTALLSIMPLE, QString("Install Simple")},
    {XScanEngine::RECORD_NAME_INTELIC86, QString("Intel iC-86")},
    {XScanEngine::RECORD_NAME_INTERSYSTEMSPASCALZ, QString("InterSystems Pascal-Z")},
    {XScanEngine::RECORD_NAME_IOS, QString("iOS")},
    {XScanEngine::RECORD_NAME_IOSSDK, QString("iOS SDK")},
    {XScanEngine::RECORD_NAME_IPA, QString("iOS App Store Package")},
    {XScanEngine::RECORD_NAME_IPADOS, QString("iPadOS")},
    {XScanEngine::RECORD_NAME_IPHONEOS, QString("iPhoneOS")},
    {XScanEngine::RECORD_NAME_IPBPROTECT, QString("iPB Protect")},
    {XScanEngine::RECORD_NAME_IRIX, QString("IRIX")},
    {XScanEngine::RECORD_NAME_ISO9660, QString("ISO 9660")},
    {XScanEngine::RECORD_NAME_JACK, QString("Jack")},
    {XScanEngine::RECORD_NAME_JAM, QString("JAM")},
    {XScanEngine::RECORD_NAME_JANUSADA, QString("Janus Ada")},
    {XScanEngine::RECORD_NAME_JAR, QString("JAR")},
    {XScanEngine::RECORD_NAME_JAVA, QString("Java")},
    {XScanEngine::RECORD_NAME_JAVACOMPILEDCLASS, QString("Java compiled class")},
    {XScanEngine::RECORD_NAME_JDK, QString("JDK")},
    {XScanEngine::RECORD_NAME_JDPACK, QString("JDPack")},
    {XScanEngine::RECORD_NAME_JETBRAINS, QString("JetBrains")},
    {XScanEngine::RECORD_NAME_JIAGU, QString("jiagu")},
    {XScanEngine::RECORD_NAME_JMCE, QString("JMCE")},
    {XScanEngine::RECORD_NAME_JPEG, QString("JPEG")},
    {XScanEngine::RECORD_NAME_JSCRIPT, QString("JScript")},
    {XScanEngine::RECORD_NAME_JVM, QString("JVM")},
    {XScanEngine::RECORD_NAME_KAOSPEDLLEXECUTABLEUNDETECTER, QString("KaOs PE-DLL eXecutable Undetecter")},
    {XScanEngine::RECORD_NAME_KBYS, QString("KByS")},
    {XScanEngine::RECORD_NAME_KCRYPTOR, QString("K!Cryptor")},
    {XScanEngine::RECORD_NAME_KGBCRYPTER, QString("KGB Crypter")},
    {XScanEngine::RECORD_NAME_KIAMSCRYPTOR, QString("KiAms Cryptor")},
    {XScanEngine::RECORD_NAME_KIRO, QString("Kiro")},
    {XScanEngine::RECORD_NAME_KIWIVERSIONOBFUSCATOR, QString("Kiwi Version Obfuscator")},
    {XScanEngine::RECORD_NAME_KKRUNCHY, QString("kkrunchy")},
    {XScanEngine::RECORD_NAME_KOTLIN, QString("Kotlin")},
    {XScanEngine::RECORD_NAME_KRATOSCRYPTER, QString("Kratos Crypter")},
    {XScanEngine::RECORD_NAME_KRYPTON, QString("Krypton")},
    {XScanEngine::RECORD_NAME_KUR0KX2TO, QString("Kur0k.X2.to")},
    {XScanEngine::RECORD_NAME_LAMECRYPT, QString("LameCrypt")},
    {XScanEngine::RECORD_NAME_LARP64, QString("lARP64")},
    {XScanEngine::RECORD_NAME_LATTICEC, QString("Lattice C")},
    {XScanEngine::RECORD_NAME_LAYHEYFORTRAN90, QString("Lahey Fortran 90")},
    {XScanEngine::RECORD_NAME_LAZARUS, QString("Lazarus")},
    {XScanEngine::RECORD_NAME_LCCLNK, QString("lcclnk")},
    {XScanEngine::RECORD_NAME_LCCWIN, QString("lcc-win")},
    {XScanEngine::RECORD_NAME_LDC, QString("ldc")},
    {XScanEngine::RECORD_NAME_LGLZ, QString("LGLZ")},
    {XScanEngine::RECORD_NAME_LHA, QString("LHA")},
    {XScanEngine::RECORD_NAME_LHASSFX, QString("LHA's SFX")},
    {XScanEngine::RECORD_NAME_LIAPP, QString("LIAPP")},
    {XScanEngine::RECORD_NAME_LIGHTNINGCRYPTERPRIVATE, QString("Lightning Crypter Private")},
    {XScanEngine::RECORD_NAME_LIGHTNINGCRYPTERSCANTIME, QString("Lightning Crypter ScanTime")},
    {XScanEngine::RECORD_NAME_LINUX, QString("Linux")},
    {XScanEngine::RECORD_NAME_LLD, QString("LLD")},
    {XScanEngine::RECORD_NAME_LOCKTITE, QString("LockTite+")},
    {XScanEngine::RECORD_NAME_LOGITECHMODULA2, QString("Logitech Modula-2")},
    {XScanEngine::RECORD_NAME_LSCRYPRT, QString("LSCRYPT")},
    {XScanEngine::RECORD_NAME_LUACOMPILED, QString("Lua compiled")},
    {XScanEngine::RECORD_NAME_LUCYPHER, QString("LuCypher")},
    {XScanEngine::RECORD_NAME_LZEXE, QString("LZEXE")},
    {XScanEngine::RECORD_NAME_LZFSE, QString("LZFSE")},
    {XScanEngine::RECORD_NAME_MACHOFAT, QString("Mach-O FAT")},
    {XScanEngine::RECORD_NAME_MAC_OS, QString("Mac OS")},
    {XScanEngine::RECORD_NAME_MAC_OS_X, QString("Mac OS X")},
    {XScanEngine::RECORD_NAME_MACCATALYST, QString("Mac Catalyst")},
    {XScanEngine::RECORD_NAME_MACDRIVERKIT, QString("Mac DriverKit")},
    {XScanEngine::RECORD_NAME_MACFIRMWARE, QString("Mac Firmware")},
    {XScanEngine::RECORD_NAME_MACOS, QString("macOS")},
    {XScanEngine::RECORD_NAME_MACOSSDK, QString("macOS SDK")},
    {XScanEngine::RECORD_NAME_MACROBJECT, QString("Macrobject")},
    {XScanEngine::RECORD_NAME_MALPACKER, QString("Mal Packer")},
    {XScanEngine::RECORD_NAME_MANDRAKELINUX, QString("Mandrake Linux")},
    {XScanEngine::RECORD_NAME_MARKWILLIAMSC, QString("Mark Williams C")},
    {XScanEngine::RECORD_NAME_MASK, QString("MASK")},
    {XScanEngine::RECORD_NAME_MASKPE, QString("MaskPE")},
    {XScanEngine::RECORD_NAME_MASM32, QString("MASM32")},
    {XScanEngine::RECORD_NAME_MASM, QString("MASM")},
    {XScanEngine::RECORD_NAME_MAXTOCODE, QString("MaxtoCode")},
    {XScanEngine::RECORD_NAME_MCLINUX, QString("mClinux")},
    {XScanEngine::RECORD_NAME_MEDUSAH, QString("Medusah")},
    {XScanEngine::RECORD_NAME_MEW10, QString("MEW10")},
    {XScanEngine::RECORD_NAME_MEW11SE, QString("MEW11 SE")},
    {XScanEngine::RECORD_NAME_MFC, QString("MFC")},
    {XScanEngine::RECORD_NAME_MIC, QString("MI-C")},
    {XScanEngine::RECORD_NAME_MICROC, QString("DDS MICRO-C")},
    {XScanEngine::RECORD_NAME_MICROSOFTACCESS, QString("Microsoft Access")},
    {XScanEngine::RECORD_NAME_MICROSOFTBASIC, QString("Microsoft BASIC Compiler")},
    {XScanEngine::RECORD_NAME_MICROSOFTC, QString("Microsoft C")},
    {XScanEngine::RECORD_NAME_MICROSOFTCOBOL, QString("Microsoft COBOL")},
    {XScanEngine::RECORD_NAME_MICROSOFTCOMPILEDHTMLHELP, QString("Microsoft Compiled HTML Help")},
    {XScanEngine::RECORD_NAME_MICROSOFTCOMPOUND, QString("Microsoft Compound")},
    {XScanEngine::RECORD_NAME_MICROSOFTCPP, QString("Microsoft C++")},
    {XScanEngine::RECORD_NAME_MICROSOFTDOTNETFRAMEWORK, QString("Microsoft .NET Framework")},
    {XScanEngine::RECORD_NAME_MICROSOFTEXCEL, QString("Microsoft Excel")},
    {XScanEngine::RECORD_NAME_MICROSOFTFORTRAN, QString("Microsoft Fortran")},
    {XScanEngine::RECORD_NAME_MICROSOFTINSTALLER, QString("Microsoft Installer(MSI)")},
    {XScanEngine::RECORD_NAME_MICROSOFTLINKER, QString("Microsoft linker")},
    {XScanEngine::RECORD_NAME_MICROSOFTLINKERDATABASE, QString("Microsoft Linker Database")},
    {XScanEngine::RECORD_NAME_MICROSOFTOFFICE, QString("Microsoft Office")},
    {XScanEngine::RECORD_NAME_MICROSOFTOFFICEWORD, QString("Microsoft Office Word")},
    {XScanEngine::RECORD_NAME_MICROSOFTPASCAL, QString("Microsoft Pascal")},
    {XScanEngine::RECORD_NAME_MICROSOFTPHOENIX, QString("Microsoft Phoenix")},
    {XScanEngine::RECORD_NAME_MICROSOFTQUICKBASIC, QString("Microsoft QuickBASIC")},
    {XScanEngine::RECORD_NAME_MICROSOFTQUICKC, QString("Microsoft QuickC")},
    {XScanEngine::RECORD_NAME_MICROSOFTVISIO, QString("Microsoft Visio")},
    {XScanEngine::RECORD_NAME_MICROSOFTVISUALSTUDIO, QString("Microsoft Visual Studio")},
    {XScanEngine::RECORD_NAME_MICROSOFTWINHELP, QString("Microsoft WinHelp")},
    {XScanEngine::RECORD_NAME_MIDPAK, QString("MIDPAK")},
    {XScanEngine::RECORD_NAME_MINGW, QString("MinGW")},
    {XScanEngine::RECORD_NAME_MINIX, QString("Minix")},
    {XScanEngine::RECORD_NAME_MINKE, QString("Minke")},
    {XScanEngine::RECORD_NAME_MIXC, QString("Mix C")},
    {XScanEngine::RECORD_NAME_MKFPACK, QString("MKFPack")},
    {XScanEngine::RECORD_NAME_MOBILETENCENTPROTECT, QString("Mobile Tencent Protect")},
    {XScanEngine::RECORD_NAME_MODESTO, QString("Modesto")},
    {XScanEngine::RECORD_NAME_MODGUARD, QString("ModGuard")},
    {XScanEngine::RECORD_NAME_MOLD, QString("mold")},
    {XScanEngine::RECORD_NAME_MOLEBOX, QString("MoleBox")},
    {XScanEngine::RECORD_NAME_MOLEBOXULTRA, QString("MoleBox Ultra")},
    {XScanEngine::RECORD_NAME_MONEYCRYPTER, QString("Money Crypter")},
    {XScanEngine::RECORD_NAME_MORPHNAH, QString("Morphnah")},
    {XScanEngine::RECORD_NAME_MORTALTEAMCRYPTER2, QString("Mortal Team Crypter 2")},
    {XScanEngine::RECORD_NAME_MORTALTEAMCRYPTER, QString("Mortal Team Crypter")},
    {XScanEngine::RECORD_NAME_MORUKCREWCRYPTERPRIVATE, QString("MoruK creW Crypter Private")},
    {XScanEngine::RECORD_NAME_MOTODEVSTUDIOFORANDROID, QString("MOTODEV Studio for Android")},
    {XScanEngine::RECORD_NAME_MP3, QString("MP3")},
    {XScanEngine::RECORD_NAME_MP4, QString("MP4")},
    {XScanEngine::RECORD_NAME_MPACK, QString("mPack")},
    {XScanEngine::RECORD_NAME_MPRESS, QString("MPRESS")},
    {XScanEngine::RECORD_NAME_MRUNDECTETABLE, QString("Mr Undectetable")},
    {XScanEngine::RECORD_NAME_MSDOS, QString("MS-DOS")},
    {XScanEngine::RECORD_NAME_MSLRH, QString("MSLRH")},
    {XScanEngine::RECORD_NAME_MSYS2, QString("MSYS2")},
    {XScanEngine::RECORD_NAME_MSYS, QString("Msys")},
    {XScanEngine::RECORD_NAME_MZ0OPE, QString("MZ0oPE")},
    {XScanEngine::RECORD_NAME_NAGAINLLVM, QString("Nagain LLVM")},
    {XScanEngine::RECORD_NAME_NAGAPTPROTECTION, QString("Nagapt Protection")},
    {XScanEngine::RECORD_NAME_NAKEDPACKER, QString("NakedPacker")},
    {XScanEngine::RECORD_NAME_NASM, QString("NASM")},
    {XScanEngine::RECORD_NAME_NATIVECRYPTORBYDOSX, QString("NativeCryptor by DosX")},
    {XScanEngine::RECORD_NAME_NCODE, QString("N-Code")},
    {XScanEngine::RECORD_NAME_NEOLITE, QString("NeoLite")},
    {XScanEngine::RECORD_NAME_NETBSD, QString("NetBSD")},
    {XScanEngine::RECORD_NAME_NETEASEAPKSIGNER, QString("NetEase ApkSigner")},
    {XScanEngine::RECORD_NAME_NEVADAFORTRAN, QString("Nevada Fortran")},
    {XScanEngine::RECORD_NAME_NIDHOGG, QString("Nidhogg")},
    {XScanEngine::RECORD_NAME_NIM, QString("Nim")},
    {XScanEngine::RECORD_NAME_NJOINER, QString("N-Joiner")},
    {XScanEngine::RECORD_NAME_NJOY, QString("N-Joy")},
    {XScanEngine::RECORD_NAME_NME, QString("NME")},
    {XScanEngine::RECORD_NAME_NOOBYPROTECT, QString("NoobyProtect")},
    {XScanEngine::RECORD_NAME_NOODLECRYPT, QString("NoodleCrypt")},
    {XScanEngine::RECORD_NAME_NORTHSTARPESHRINKER, QString("North Star PE Shrinker")},
    {XScanEngine::RECORD_NAME_NOSINSTALLER, QString("NOS Installer")},
    {XScanEngine::RECORD_NAME_NOSTUBLINKER, QString("NOSTUBLINKER")},
    {XScanEngine::RECORD_NAME_NOXCRYPT, QString("noX Crypt")},
    {XScanEngine::RECORD_NAME_NPACK, QString("nPack")},
    {XScanEngine::RECORD_NAME_NQSHIELD, QString("NQ Shield")},
    {XScanEngine::RECORD_NAME_NSIS, QString("Nullsoft Scriptable Install System")},
    {XScanEngine::RECORD_NAME_NSK, QString("NSK")},
    {XScanEngine::RECORD_NAME_NSPACK, QString("NsPack")},
    {XScanEngine::RECORD_NAME_OBERONM, QString("Oberon-M")},
    {XScanEngine::RECORD_NAME_OBFUSCAR, QString("Obfuscar")},
    {XScanEngine::RECORD_NAME_OBFUSCATORLLVM, QString("Obfuscator-LLVM")},
    {XScanEngine::RECORD_NAME_OBFUSCATORNET2009, QString("Obfuscator.NET 2009")},
    {XScanEngine::RECORD_NAME_OBJECTIVEC, QString("Objective-C")},
    {XScanEngine::RECORD_NAME_OBJECTPASCAL, QString("Object Pascal")},
    {XScanEngine::RECORD_NAME_OBJECTPASCALDELPHI, QString("Object Pascal(Delphi)")},
    {XScanEngine::RECORD_NAME_OBSIDIUM, QString("Obsidium")},
    {XScanEngine::RECORD_NAME_OLLVMTLL, QString("ollvm-tll(LLVM 6.0+Ollvm+Armariris)")},
    {XScanEngine::RECORD_NAME_ONESPANPROTECTION, QString("OneSpan Protection")},
    {XScanEngine::RECORD_NAME_OPENBSD, QString("OpenBSD")},
    {XScanEngine::RECORD_NAME_OPENDOCUMENT, QString("Open Document")},
    {XScanEngine::RECORD_NAME_OPENJDK, QString("OpenJDK")},
    {XScanEngine::RECORD_NAME_OPENSOURCECODECRYPTER, QString("Open Source Code Crypter")},
    {XScanEngine::RECORD_NAME_OPENVMS, QString("Open VMS")},
    {XScanEngine::RECORD_NAME_OPENVOS, QString("Open VOS")},
    {XScanEngine::RECORD_NAME_OPENWATCOMCCPP, QString("Open Watcom C/C++")},
    {XScanEngine::RECORD_NAME_OPERA, QString("Opera")},
    {XScanEngine::RECORD_NAME_OPTLINK, QString("Optlink")},
    {XScanEngine::RECORD_NAME_ORACLESOLARISLINKEDITORS, QString("Oracle Solaris Link Editors")},
    {XScanEngine::RECORD_NAME_OREANSCODEVIRTUALIZER, QString("Oreans CodeVirtualizer")},
    {XScanEngine::RECORD_NAME_ORIEN, QString("ORiEN")},
    {XScanEngine::RECORD_NAME_OS2, QString("OS/2")},
    {XScanEngine::RECORD_NAME_OSCCRYPTER, QString("OSC-Crypter")},
    {XScanEngine::RECORD_NAME_OS_X, QString("OS X")},
    {XScanEngine::RECORD_NAME_OXFORDPASCAL, QString("Oxford Pascal")},
    {XScanEngine::RECORD_NAME_P0KESCRAMBLER, QString("p0ke Scrambler")},
    {XScanEngine::RECORD_NAME_PACK, QString("PACK")},
    {XScanEngine::RECORD_NAME_PACKMAN, QString("Packman")},
    {XScanEngine::RECORD_NAME_PACKWIN, QString("PACKWIN")},
    {XScanEngine::RECORD_NAME_PANDORA, QString("Pandora")},
    {XScanEngine::RECORD_NAME_PANGXIE, QString("PangXie")},
    {XScanEngine::RECORD_NAME_PCGUARD, QString("PC Guard")},
    {XScanEngine::RECORD_NAME_PCOM, QString("PCOM")},
    {XScanEngine::RECORD_NAME_PCSHRINK, QString("PCShrink")},
    {XScanEngine::RECORD_NAME_PDB, QString("PDB")},
    {XScanEngine::RECORD_NAME_PDBFILELINK, QString("PDB file link")},
    {XScanEngine::RECORD_NAME_PDF, QString("PDF")},
    {XScanEngine::RECORD_NAME_PEARMOR, QString("PE-Armor")},
    {XScanEngine::RECORD_NAME_PEBUNDLE, QString("PEBundle")},
    {XScanEngine::RECORD_NAME_PECOMPACT, QString("PECompact")},
    {XScanEngine::RECORD_NAME_PECRYPT32, QString("PECRYPT32")},
    {XScanEngine::RECORD_NAME_PEDIMINISHER, QString("PE Diminisher")},
    {XScanEngine::RECORD_NAME_PEENCRYPT, QString("PE Encrypt")},
    {XScanEngine::RECORD_NAME_PELOCK, QString("PELock")},
    {XScanEngine::RECORD_NAME_PELOCKNT, QString("PELOCKnt")},
    {XScanEngine::RECORD_NAME_PENGUINCRYPT, QString("PEnguinCrypt")},  // TODO Check name
    {XScanEngine::RECORD_NAME_PEPACK, QString("PE-PACK")},
    {XScanEngine::RECORD_NAME_PEPACKSPROTECT, QString("pepack's Protect")},
    {XScanEngine::RECORD_NAME_PEQUAKE, QString("PE Quake")},
    {XScanEngine::RECORD_NAME_PERL, QString("Perl")},
    {XScanEngine::RECORD_NAME_PESHIELD, QString("PE-SHiELD")},  // TODO Check name
    {XScanEngine::RECORD_NAME_PESPIN, QString("PESpin")},
    {XScanEngine::RECORD_NAME_PETITE, QString("Petite")},
    {XScanEngine::RECORD_NAME_PETITE_KERNEL32, QString("Petite.kernel32")},
    {XScanEngine::RECORD_NAME_PETITE_USER32, QString("Petite.user32")},
    {XScanEngine::RECORD_NAME_PEX, QString("PeX")},
    {XScanEngine::RECORD_NAME_PFECX, QString("PFE CX")},
    {XScanEngine::RECORD_NAME_PGMPAK, QString("PGMPAK")},
    {XScanEngine::RECORD_NAME_PHARLAP, QString("Phar Lap")},
    {XScanEngine::RECORD_NAME_PHOENIXPROTECTOR, QString("Phoenix Protector")},
    {XScanEngine::RECORD_NAME_PHP, QString("PHP")},
    {XScanEngine::RECORD_NAME_PICRYPTOR, QString("PI Cryptor")},
    {XScanEngine::RECORD_NAME_PKLITE32, QString("PKLITE32")},
    {XScanEngine::RECORD_NAME_PKSFX, QString("PKSFX")},
    {XScanEngine::RECORD_NAME_PKTINY, QString("PKTINY")},
    {XScanEngine::RECORD_NAME_PKLITE, QString("PKLITE")},
    {XScanEngine::RECORD_NAME_PKZIPMINISFX, QString("PKZIP mini-sfx")},
    {XScanEngine::RECORD_NAME_PLAIN, QString("Plain")},
    {XScanEngine::RECORD_NAME_PLEXCLANG, QString("Plex clang")},
    {XScanEngine::RECORD_NAME_PLMX, QString("PLMX")},
    {XScanEngine::RECORD_NAME_PMODEW, QString("PMODE/W")},
    {XScanEngine::RECORD_NAME_PNG, QString("PNG")},
    {XScanEngine::RECORD_NAME_POKECRYPTER, QString("Poke Crypter")},
    {XScanEngine::RECORD_NAME_POLYCRYPTPE, QString("PolyCrypt PE")},
    {XScanEngine::RECORD_NAME_POSIX, QString("POSIX")},
    {XScanEngine::RECORD_NAME_POWERBASIC, QString("PowerBASIC")},
    {XScanEngine::RECORD_NAME_POWERC, QString("Mix Power C")},
    {XScanEngine::RECORD_NAME_PRIVATEEXEPROTECTOR, QString("Private EXE Protector")},
    {XScanEngine::RECORD_NAME_PROGUARD, QString("ProGuard")},
    {XScanEngine::RECORD_NAME_PROPACK, QString("PRO-PACK")},
    {XScanEngine::RECORD_NAME_PROPASCAL, QString("Pro Pascal")},
    {XScanEngine::RECORD_NAME_PROTECTEXE, QString("PROTECT! EXE")},
    {XScanEngine::RECORD_NAME_PSEUDOAPKSIGNER, QString("PseudoApkSigner")},
    {XScanEngine::RECORD_NAME_PUBCRYPTER, QString("Pub Crypter")},
    {XScanEngine::RECORD_NAME_PUNISHER, QString("PUNiSHER")},
    {XScanEngine::RECORD_NAME_PUREBASIC, QString("PureBasic")},
    {XScanEngine::RECORD_NAME_PUSSYCRYPTER, QString("PussyCrypter")},
    {XScanEngine::RECORD_NAME_PYINSTALLER, QString("PyInstaller")},
    {XScanEngine::RECORD_NAME_PYTHON, QString("Python")},
    {XScanEngine::RECORD_NAME_QCCOMPILER, QString("QC Compiler")},
    {XScanEngine::RECORD_NAME_QDBH, QString("qdbh")},
    {XScanEngine::RECORD_NAME_QIHOO360PROTECTION, QString("Qihoo 360 Protection")},
    {XScanEngine::RECORD_NAME_QML, QString("QML")},
    {XScanEngine::RECORD_NAME_QNX, QString("QNX")},
    {XScanEngine::RECORD_NAME_QRYPT0R, QString("QrYPt0r")},
    {XScanEngine::RECORD_NAME_QT, QString("Qt")},
    {XScanEngine::RECORD_NAME_QTINSTALLER, QString("Qt Installer")},
    {XScanEngine::RECORD_NAME_QUICKPACKNT, QString("QuickPack NT")},
    {XScanEngine::RECORD_NAME_QUICKPASCAL, QString("Microsoft QuickPascal")},
    {XScanEngine::RECORD_NAME_R8, QString("R8")},
    {XScanEngine::RECORD_NAME_RADIALIX, QString("Radialix")},
    {XScanEngine::RECORD_NAME_RAR, QString("RAR")},
    {XScanEngine::RECORD_NAME_RCRYPTOR, QString("RCryptor(Russian Cryptor)")},
    {XScanEngine::RECORD_NAME_RDGTEJONCRYPTER, QString("RDG Tejon Crypter")},
    {XScanEngine::RECORD_NAME_REC, QString("REC")},
    {XScanEngine::RECORD_NAME_REDHATLINUX, QString("Red Hat Linux")},
    {XScanEngine::RECORD_NAME_RELPACK, QString("Relpack")},
    {XScanEngine::RECORD_NAME_RENETPACK, QString("ReNET-pack")},
    {XScanEngine::RECORD_NAME_RESOURCE, QString("Resource")},
    {XScanEngine::RECORD_NAME_RESOURCE_CURSOR, QString("Resource Cursor")},
    {XScanEngine::RECORD_NAME_RESOURCE_DIALOG, QString("Resource Dialog")},
    {XScanEngine::RECORD_NAME_RESOURCE_ICON, QString("Resource Icon")},
    {XScanEngine::RECORD_NAME_RESOURCE_MENU, QString("Resource Menu")},
    {XScanEngine::RECORD_NAME_RESOURCE_STRINGTABLE, QString("Resource String Table")},
    {XScanEngine::RECORD_NAME_RESOURCE_VERSIONINFO, QString("Resource Version Info")},
    {XScanEngine::RECORD_NAME_REVPROT, QString("REVProt")},
    {XScanEngine::RECORD_NAME_RJCRUSH, QString("RJcrush")},
    {XScanEngine::RECORD_NAME_RLP, QString("RLP")},
    {XScanEngine::RECORD_NAME_RLPACK, QString("RLPack")},
    {XScanEngine::RECORD_NAME_ROGUEPACK, QString("RoguePack")},
    {XScanEngine::RECORD_NAME_ROSASM, QString("RosAsm")},
    {XScanEngine::RECORD_NAME_RTF, QString("Rich Text Format")},
    {XScanEngine::RECORD_NAME_RTLINK, QString("RTLink")},
    {XScanEngine::RECORD_NAME_RTPATCH, QString("RTPatch")},
    {XScanEngine::RECORD_NAME_RUBY, QString("Ruby")},
    {XScanEngine::RECORD_NAME_RUST, QString("Rust")},
    {XScanEngine::RECORD_NAME_SAFEENGINELLVM, QString("Safengine LLVM")},
    {XScanEngine::RECORD_NAME_SAFEENGINESHIELDEN, QString("Safengine Shielden")},
    {XScanEngine::RECORD_NAME_SANDHOOK, QString("SandHook")},
    {XScanEngine::RECORD_NAME_SBASIC, QString("S-BASIC")},
    {XScanEngine::RECORD_NAME_SCOBFUSCATOR, QString("SC Obfuscator")},
    {XScanEngine::RECORD_NAME_SCPACK, QString("SC Pack")},
    {XScanEngine::RECORD_NAME_SCRNCH, QString("SCRNCH")},
    {XScanEngine::RECORD_NAME_SDPROTECTORPRO, QString("SDProtector Pro")},
    {XScanEngine::RECORD_NAME_SECNEO, QString("SecNeo")},
    {XScanEngine::RECORD_NAME_SECSHELL, QString("SecShell")},
    {XScanEngine::RECORD_NAME_SECURESHADE, QString("Secure Shade")},
    {XScanEngine::RECORD_NAME_SECUROM, QString("SecuROM")},
    {XScanEngine::RECORD_NAME_SEPOS, QString("sepOS")},
    {XScanEngine::RECORD_NAME_SERGREENAPPACKER, QString("SerGreen Appacker")},
    {XScanEngine::RECORD_NAME_SETUPFACTORY, QString("Setup Factory")},
    {XScanEngine::RECORD_NAME_SETUPSPECIALIST, QString("Setup-Specialist")},
    {XScanEngine::RECORD_NAME_SEXECRYPTER, QString("Sexe Crypter")},
    {XScanEngine::RECORD_NAME_SHELL, QString("Shell")},
    {XScanEngine::RECORD_NAME_SHRINKER, QString("Shrinker")},
    {XScanEngine::RECORD_NAME_SIGNATORY, QString("signatory")},
    {XScanEngine::RECORD_NAME_SIGNUPDATE, QString("signupdate")},
    {XScanEngine::RECORD_NAME_SIMBIOZ, QString("SimbiOZ")},
    {XScanEngine::RECORD_NAME_SIMCRYPTER, QString("Sim Crypter")},
    {XScanEngine::RECORD_NAME_SIMPLECRYPTER, QString("Simple Crypter")},
    {XScanEngine::RECORD_NAME_SIMPLEPACK, QString("Simple Pack")},
    {XScanEngine::RECORD_NAME_SINGLEJAR, QString("SingleJar")},
    {XScanEngine::RECORD_NAME_SIXXPACK, QString("Sixxpack")},
    {XScanEngine::RECORD_NAME_SKATER, QString("Skater")},
    {XScanEngine::RECORD_NAME_SMALLC, QString("small-c")},
    {XScanEngine::RECORD_NAME_SMARTASSEMBLY, QString("Smart Assembly")},
    {XScanEngine::RECORD_NAME_SMARTINSTALLMAKER, QString("Smart Install Maker")},
    {XScanEngine::RECORD_NAME_SMOKESCREENCRYPTER, QString("SmokeScreen Crypter")},
    {XScanEngine::RECORD_NAME_SNAPDRAGONLLVMARM, QString("Snapdragon LLVM ARM")},
    {XScanEngine::RECORD_NAME_SNAPPROTECT, QString("SnapProtect")},
    {XScanEngine::RECORD_NAME_SNOOPCRYPT, QString("Snoop Crypt")},
    {XScanEngine::RECORD_NAME_SOFTDEFENDER, QString("Soft Defender")},
    {XScanEngine::RECORD_NAME_SOFTSENTRY, QString("SoftSentry")},
    {XScanEngine::RECORD_NAME_SOFTWARECOMPRESS, QString("Software Compress")},
    {XScanEngine::RECORD_NAME_SOFTWARETOOLWORKSC80, QString("Software Toolworks C/80")},
    {XScanEngine::RECORD_NAME_SOFTWAREZATOR, QString("SoftwareZator")},
    {XScanEngine::RECORD_NAME_SOLARIS, QString("Solaris")},
    {XScanEngine::RECORD_NAME_SOURCERYCODEBENCH, QString("Sourcery CodeBench")},
    {XScanEngine::RECORD_NAME_SOURCERYCODEBENCHLITE, QString("Sourcery CodeBench Lite")},
    {XScanEngine::RECORD_NAME_SPICESNET, QString("Spices.Net")},
    {XScanEngine::RECORD_NAME_SPIRIT, QString("$pirit")},
    {XScanEngine::RECORD_NAME_SPOONINSTALLER, QString("Spoon Installer")},
    {XScanEngine::RECORD_NAME_SPOONSTUDIO2011, QString("Spoon Studio 2011")},
    {XScanEngine::RECORD_NAME_SPOONSTUDIO, QString("Spoon Studio")},
    {XScanEngine::RECORD_NAME_SQUIRRELINSTALLER, QString("Squirrel Installer")},
    {XScanEngine::RECORD_NAME_SQUEEZSFX, QString("Squeez Self Extractor")},
    {XScanEngine::RECORD_NAME_STABSDEBUGINFO, QString("STABS Debug Info")},
    {XScanEngine::RECORD_NAME_STARFORCE, QString("StarForce")},
    {XScanEngine::RECORD_NAME_STARTOSLINUX, QString("StartOS Linux")},
    {XScanEngine::RECORD_NAME_STASFODIDOCRYPTOR, QString("StasFodidoCryptor")},
    {XScanEngine::RECORD_NAME_STONESPEENCRYPTOR, QString("Stone's PE Encryptor")},
    {XScanEngine::RECORD_NAME_STONYBROOKPASCAL, QString("Stony Brook Pascal+")},
    {XScanEngine::RECORD_NAME_SUNOS, QString("SunOS")},
    {XScanEngine::RECORD_NAME_SUNWORKSHOP, QString("Sun WorkShop")},
    {XScanEngine::RECORD_NAME_SUNWORKSHOPCOMPILERS, QString("Sun WorkShop Compilers")},
    {XScanEngine::RECORD_NAME_SUPERSOFTADA, QString("SuperSoft Ada")},
    {XScanEngine::RECORD_NAME_SUPERSOFTC, QString("SuperSoft C")},
    {XScanEngine::RECORD_NAME_SUPERSOFTFORTRAN, QString("SuperSoft Fortran")},
    {XScanEngine::RECORD_NAME_SUSELINUX, QString("SUSE Linux")},
    {XScanEngine::RECORD_NAME_SVKPROTECTOR, QString("SVK Protector")},
    {XScanEngine::RECORD_NAME_SYLLABLE, QString("Syllable")},
    {XScanEngine::RECORD_NAME_SYMBOLTABLE, QString("Symbol Table")},
    {XScanEngine::RECORD_NAME_SWF, QString("SWF")},
    {XScanEngine::RECORD_NAME_SWIFT, QString("Swift")},
    {XScanEngine::RECORD_NAME_TAR, QString("tar")},
    {XScanEngine::RECORD_NAME_TARMAINSTALLER, QString("Tarma Installer")},
    {XScanEngine::RECORD_NAME_TCLPASCAL, QString("TCL Pascal")},
    {XScanEngine::RECORD_NAME_TELOCK, QString("tElock")},
    {XScanEngine::RECORD_NAME_TENCENTLEGU, QString("Tencent Legu")},
    {XScanEngine::RECORD_NAME_TENCENTPROTECTION, QString("Tencent Protection")},
    {XScanEngine::RECORD_NAME_TGRCRYPTER, QString("TGR Crypter")},
    {XScanEngine::RECORD_NAME_THEBESTCRYPTORBYFSK, QString("The Best Cryptor [by FsK]")},
    {XScanEngine::RECORD_NAME_THEMIDAWINLICENSE, QString("Themida/Winlicense")},
    {XScanEngine::RECORD_NAME_THEZONECRYPTER, QString("The Zone Crypter")},
    {XScanEngine::RECORD_NAME_THINSTALL, QString("Thinstall(VMware ThinApp)")},
    {XScanEngine::RECORD_NAME_THUMBC, QString("Thumb C")},
    {XScanEngine::RECORD_NAME_TIFF, QString("TIFF")},
    {XScanEngine::RECORD_NAME_TINYC, QString("Tiny C")},
    {XScanEngine::RECORD_NAME_TINYPROG, QString("TinyProg")},
    {XScanEngine::RECORD_NAME_TINYSIGN, QString("tiny-sign")},
    {XScanEngine::RECORD_NAME_TOPSPEED, QString("TopSpeed")},
    {XScanEngine::RECORD_NAME_TOTALCOMMANDERINSTALLER, QString("Total Commander Installer")},
    {XScanEngine::RECORD_NAME_TPPPACK, QString("TTP Pack")},
    {XScanEngine::RECORD_NAME_TRU64, QString("Tru64")},
    {XScanEngine::RECORD_NAME_TSTCRYPTER, QString("TsT Crypter")},
    {XScanEngine::RECORD_NAME_TTF, QString("True Type Font")},
    {XScanEngine::RECORD_NAME_TTPROTECT, QString("TTprotect")},
    {XScanEngine::RECORD_NAME_TURBOBASIC, QString("Turbo Basic")},
    {XScanEngine::RECORD_NAME_TURBOC, QString("Turbo C")},
    {XScanEngine::RECORD_NAME_TURBOCPP, QString("Turbo C++")},
    {XScanEngine::RECORD_NAME_TURBOLINKER, QString("Turbo linker")},
    {XScanEngine::RECORD_NAME_TURBOLINUX, QString("Turbo Linux")},
    {XScanEngine::RECORD_NAME_TURBOPASCAL, QString("Turbo Pascal")},
    {XScanEngine::RECORD_NAME_TURBOSTUDIO, QString("Turbo Studio")},
    {XScanEngine::RECORD_NAME_TURKISHCYBERSIGNATURE, QString("Turkish Cyber Signature")},
    {XScanEngine::RECORD_NAME_TURKOJANCRYPTER, QString("Turkojan Crypter")},
    {XScanEngine::RECORD_NAME_TVOS, QString("tvOS")},
    {XScanEngine::RECORD_NAME_TVOSSDK, QString("tvOS SDK")},
    {XScanEngine::RECORD_NAME_UBUNTUCLANG, QString("Ubuntu clang")},
    {XScanEngine::RECORD_NAME_UBUNTULINUX, QString("Ubuntu Linux")},
    {XScanEngine::RECORD_NAME_UCEXE, QString("UCEXE")},
    {XScanEngine::RECORD_NAME_UNDERGROUNDCRYPTER, QString("UnderGround Crypter")},
    {XScanEngine::RECORD_NAME_UNDOCRYPTER, QString("UnDo Crypter")},
    {XScanEngine::RECORD_NAME_UNICODE, QString("Unicode")},
    {XScanEngine::RECORD_NAME_UNICOMSDK, QString("Unicom SDK")},
    {XScanEngine::RECORD_NAME_UNILINK, QString("UniLink")},
    {XScanEngine::RECORD_NAME_UNITY, QString("Unity")},
    {XScanEngine::RECORD_NAME_UNIVERSALTUPLECOMPILER, QString("Universal Tuple Compiler")},
    {XScanEngine::RECORD_NAME_UNIX, QString("Unix")},
    {XScanEngine::RECORD_NAME_UNKOWNCRYPTER, QString("unkOwn Crypter")},
    {XScanEngine::RECORD_NAME_UNK_UPXLIKE, QString("(Unknown)UPX-like")},
    {XScanEngine::RECORD_NAME_UNOPIX, QString("Unopix")},
    {XScanEngine::RECORD_NAME_UPX, QString("UPX")},
    {XScanEngine::RECORD_NAME_UTF8, QString("UTF-8")},
    {XScanEngine::RECORD_NAME_VALVE, QString("Valve")},
    {XScanEngine::RECORD_NAME_VANVALZAHPASCAL, QString("Van Valzah Pascal")},
    {XScanEngine::RECORD_NAME_VBNET, QString("VB .NET")},
    {XScanEngine::RECORD_NAME_VBSTOEXE, QString("Vbs To Exe")},
    {XScanEngine::RECORD_NAME_VCASMPROTECTOR, QString("VCasm-Protector")},
    {XScanEngine::RECORD_NAME_VCL, QString("Visual Component Library")},
    {XScanEngine::RECORD_NAME_VCLPACKAGEINFO, QString("VCL PackageInfo")},
    {XScanEngine::RECORD_NAME_VDOG, QString("VDog")},
    {XScanEngine::RECORD_NAME_VERACRYPT, QString("VeraCrypt")},
    {XScanEngine::RECORD_NAME_VINELINUX, QString("Vine Linux")},
    {XScanEngine::RECORD_NAME_VIRBOXPROTECTOR, QString("Virbox Protector")},
    {XScanEngine::RECORD_NAME_VIRTUALIZEPROTECT, QString("VirtualizeProtect")},
    {XScanEngine::RECORD_NAME_VIRTUALPASCAL, QString("Virtual Pascal")},
    {XScanEngine::RECORD_NAME_VISE, QString("Vise")},
    {XScanEngine::RECORD_NAME_VISUALBASIC, QString("Visual Basic")},
    {XScanEngine::RECORD_NAME_VISUALCCPP, QString("Visual C/C++")},
    {XScanEngine::RECORD_NAME_VISUALCSHARP, QString("Visual C#")},
    {XScanEngine::RECORD_NAME_VISUALOBJECTS, QString("Visual Objects")},
    {XScanEngine::RECORD_NAME_VMPROTECT, QString("VMProtect")},
    {XScanEngine::RECORD_NAME_VMUNPACKER, QString("VMUnpacker")},
    {XScanEngine::RECORD_NAME_VMWARE, QString("VMware")},
    {XScanEngine::RECORD_NAME_VPACKER, QString("VPacker")},
    {XScanEngine::RECORD_NAME_WALLE, QString("Walle")},
    {XScanEngine::RECORD_NAME_WANGZEHUALLVM, QString("wangzehua LLVM")},
    {XScanEngine::RECORD_NAME_WATCHOS, QString("watchOS")},
    {XScanEngine::RECORD_NAME_WATCHOSSDK, QString("watchOS SDK")},
    {XScanEngine::RECORD_NAME_WATCOMC, QString("Watcom C")},
    {XScanEngine::RECORD_NAME_WATCOMCCPP, QString("Watcom C/C++")},
    {XScanEngine::RECORD_NAME_WATCOMDEBUGINFO, QString("Watcom Debug Info")},
    {XScanEngine::RECORD_NAME_WATCOMLINKER, QString("Watcom linker")},
    {XScanEngine::RECORD_NAME_WAV, QString("WAV")},
    {XScanEngine::RECORD_NAME_WDOSX, QString("WDOSX")},
    {XScanEngine::RECORD_NAME_WEBP, QString("WebP")},
    {XScanEngine::RECORD_NAME_WHITELLCRYPT, QString("Whitell Crypt")},
    {XScanEngine::RECORD_NAME_WHITESMITHSC, QString("Whitesmiths C")},
    {XScanEngine::RECORD_NAME_WINACE, QString("WinACE")},
    {XScanEngine::RECORD_NAME_WINAUTH, QString("Windows Authenticode")},
    {XScanEngine::RECORD_NAME_WINDOFCRYPT, QString("WindOfCrypt")},
    {XScanEngine::RECORD_NAME_WINDOWS, QString("Windows")},
    {XScanEngine::RECORD_NAME_WINDOWSBITMAP, QString("Windows Bitmap")},
    {XScanEngine::RECORD_NAME_WINDOWSCE, QString("Windows CE")},
    {XScanEngine::RECORD_NAME_WINDOWSCURSOR, QString("Windows Cursor")},
    {XScanEngine::RECORD_NAME_WINDOWSICON, QString("Windows Icon")},
    {XScanEngine::RECORD_NAME_WINDOWSINSTALLER, QString("Windows Installer")},
    {XScanEngine::RECORD_NAME_WINDOWSMEDIA, QString("Windows Media")},
    {XScanEngine::RECORD_NAME_WINDRIVERLINUX, QString("Wind River Linux")},
    {XScanEngine::RECORD_NAME_WINGSCRYPT, QString("WingsCrypt")},
    {XScanEngine::RECORD_NAME_WINKRIPT, QString("WinKript")},
    {XScanEngine::RECORD_NAME_WINRAR, QString("WinRAR")},
    {XScanEngine::RECORD_NAME_WINUPACK, QString("(Win)Upack")},
    {XScanEngine::RECORD_NAME_WINZIP, QString("WinZip")},
    {XScanEngine::RECORD_NAME_WISE, QString("Wise")},
    {XScanEngine::RECORD_NAME_WIXTOOLSET, QString("WiX Toolset")},
    {XScanEngine::RECORD_NAME_WLCRYPT, QString("WL-Crypt")},
    {XScanEngine::RECORD_NAME_WLGROUPCRYPTER, QString("WL-Group Crypter")},
    {XScanEngine::RECORD_NAME_WOLVERINEPATCHER, QString("WOLVERiNE Patcher")},
    {XScanEngine::RECORD_NAME_WOUTHRSEXECRYPTER, QString("WouThrs EXE Crypter")},
    {XScanEngine::RECORD_NAME_WWPACK32, QString("WWPack32")},
    {XScanEngine::RECORD_NAME_WWPACK, QString("WWPack")},
    {XScanEngine::RECORD_NAME_WXWIDGETS, QString("wxWidgets")},
    {XScanEngine::RECORD_NAME_X86ASSEMBLER, QString("x86 Assembler")},
    {XScanEngine::RECORD_NAME_XAR, QString("xar")},
    {XScanEngine::RECORD_NAME_XBOX, QString("XBOX")},
    {XScanEngine::RECORD_NAME_XCODE, QString("Xcode")},
    {XScanEngine::RECORD_NAME_XCODELINKER, QString("Xcode ld")},
    {XScanEngine::RECORD_NAME_XCOMP, QString("XComp")},
    {XScanEngine::RECORD_NAME_XENOCODE, QString("Xenocode")},
    {XScanEngine::RECORD_NAME_XENOCODEPOSTBUILD2009FORDOTNET, QString("Xenocode Postbuild 2009 for .NET")},
    {XScanEngine::RECORD_NAME_XENOCODEPOSTBUILD2010FORDOTNET, QString("Xenocode Postbuild 2010 for .NET")},
    {XScanEngine::RECORD_NAME_XENOCODEPOSTBUILD, QString("Xenocode Postbuild")},
    {XScanEngine::RECORD_NAME_XENOCODEVIRTUALAPPLICATIONSTUDIO2009, QString("Xenocode Virtual Application Studio 2009")},
    {XScanEngine::RECORD_NAME_XENOCODEVIRTUALAPPLICATIONSTUDIO2010, QString("Xenocode Virtual Application Studio 2010")},
    {XScanEngine::RECORD_NAME_XENOCODEVIRTUALAPPLICATIONSTUDIO2010ISVEDITION, QString("Xenocode Virtual Application Studio 2010 ISV Edition")},
    {XScanEngine::RECORD_NAME_XENOCODEVIRTUALAPPLICATIONSTUDIO2012ISVEDITION, QString("Xenocode Virtual Application Studio 2012 ISV Edition")},
    {XScanEngine::RECORD_NAME_XENOCODEVIRTUALAPPLICATIONSTUDIO2013ISVEDITION, QString("Xenocode Virtual Application Studio 2013 ISV Edition")},
    {XScanEngine::RECORD_NAME_XML, QString("XML")},
    {XScanEngine::RECORD_NAME_XPACK, QString("XPack")},
    {XScanEngine::RECORD_NAME_XTREAMLOK, QString("Xtreamlok")},
    {XScanEngine::RECORD_NAME_XTREMEPROTECTOR, QString("Xtreme-Protector")},
    {XScanEngine::RECORD_NAME_XVOLKOLAK, QString("XVolkolak")},
    {XScanEngine::RECORD_NAME_XZ, QString("XZ")},
    {XScanEngine::RECORD_NAME_YANDEX, QString("Yandex")},
    {XScanEngine::RECORD_NAME_YANO, QString("Yano")},
    {XScanEngine::RECORD_NAME_YIDUN, QString("yidun")},
    {XScanEngine::RECORD_NAME_YODASCRYPTER, QString("Yoda's Crypter")},
    {XScanEngine::RECORD_NAME_YODASPROTECTOR, QString("Yoda's Protector")},
    {XScanEngine::RECORD_NAME_YZPACK, QString("YZPack")},
    {XScanEngine::RECORD_NAME_Z80BCPL, QString("Z80 BCPL")},
    {XScanEngine::RECORD_NAME_ZELDACRYPT, QString("ZeldaCrypt")},
    {XScanEngine::RECORD_NAME_ZIG, QString("Zig")},
    {XScanEngine::RECORD_NAME_ZIP, QString("ZIP")},
    {XScanEngine::RECORD_NAME_ZLIB, QString("zlib")},
    {XScanEngine::RECORD_NAME_ZORTECHC, QString("Zortech C")},
    {XScanEngine::RECORD_NAME_ZPROTECT, QString("ZProtect")},
    {XScanEngine::RECORD_NAME_GLIBC, QString("GLIBC")},
    {XScanEngine::RECORD_NAME_UNKNOWN0, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN1, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN2, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN3, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN4, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN5, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN6, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN7, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN8, QString("_Unknown")},
    {XScanEngine::RECORD_NAME_UNKNOWN9, QString("_Unknown")}};

bool _sortItems(const XScanEngine::SCANSTRUCT &v1, const XScanEngine::SCANSTRUCT &v2)
{
    bool bResult = false;

    bResult = (v1.nPrio < v2.nPrio);

    return bResult;
}

XScanEngine::XScanEngine(QObject *pParent) : QObject(pParent)
{
}

XScanEngine::XScanEngine(const XScanEngine &other) : QObject(other.parent())
{
    m_listSignatures = other.m_listSignatures;
}

QString XScanEngine::databaseStateToJson(const DATABASE_STATE &databaseState)
{
    QJsonObject jsonObject;

    jsonObject["mainDatabasePath"] = databaseState.sMainDatabasePath;

    if (!databaseState.sCustomDatabasePath.isEmpty()) {
        jsonObject["customDatabasePath"] = databaseState.sCustomDatabasePath;
    }

    QJsonArray recordsArray;
    qint32 nNumberOfRecords = databaseState.listRecords.count();
    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const DATABASE_STATE_RECORD &record = databaseState.listRecords.at(i);

        QJsonObject recordObject;
        recordObject["fileType"] = XBinary::fileTypeIdToString(record.fileType);
        recordObject["numberOfSignatures"] = record.nNumberOfSignatures;

        recordsArray.append(recordObject);
    }

    jsonObject["records"] = recordsArray;

    QJsonDocument jsonDocument(jsonObject);
    QString sResult = QString(jsonDocument.toJson(QJsonDocument::Compact));

    return sResult;
}

QString XScanEngine::databaseStateToXml(const DATABASE_STATE &databaseState)
{
    QString sResult;
    QXmlStreamWriter xml(&sResult);
    xml.setAutoFormatting(true);
    xml.writeStartDocument();
    xml.writeStartElement("databaseState");

    xml.writeTextElement("mainDatabasePath", databaseState.sMainDatabasePath);

    if (!databaseState.sCustomDatabasePath.isEmpty()) {
        xml.writeTextElement("customDatabasePath", databaseState.sCustomDatabasePath);
    }

    xml.writeStartElement("records");
    qint32 nNumberOfRecords = databaseState.listRecords.count();
    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const DATABASE_STATE_RECORD &record = databaseState.listRecords.at(i);

        xml.writeStartElement("record");
        xml.writeAttribute("fileType", XBinary::fileTypeIdToString(record.fileType));
        xml.writeAttribute("numberOfSignatures", QString::number(record.nNumberOfSignatures));
        xml.writeEndElement();
    }
    xml.writeEndElement();  // records

    xml.writeEndElement();  // databaseState
    xml.writeEndDocument();

    return sResult;
}

QString XScanEngine::databaseStateToText(const DATABASE_STATE &databaseState)
{
    QString sResult;

    sResult += QString("Main signature path: %1\n").arg(databaseState.sMainDatabasePath);

    if (!databaseState.sCustomDatabasePath.isEmpty()) {
        sResult += QString("Custom signature path: %1\n").arg(databaseState.sCustomDatabasePath);
    }

    sResult += "Records:\n";

    qint32 nNumberOfRecords = databaseState.listRecords.count();
    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const DATABASE_STATE_RECORD &record = databaseState.listRecords.at(i);
        sResult += QString("  - fileType: %1, numberOfSignatures: %2\n").arg(XBinary::fileTypeIdToString(record.fileType)).arg(record.nNumberOfSignatures);
    }

    return sResult;
}

static QString _databaseStateToSV(const XScanEngine::DATABASE_STATE &databaseState, QChar sep)
{
    QString sResult;

    sResult += QString("mainDatabasePath%1customDatabasePath%1fileType%1numberOfSignatures\n").arg(sep);

    qint32 nNumberOfRecords = databaseState.listRecords.count();
    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const XScanEngine::DATABASE_STATE_RECORD &record = databaseState.listRecords.at(i);
        sResult += QString("%1%2%3%4%5%6%7\n")
                       .arg(databaseState.sMainDatabasePath)
                       .arg(sep)
                       .arg(databaseState.sCustomDatabasePath)
                       .arg(sep)
                       .arg(XBinary::fileTypeIdToString(record.fileType))
                       .arg(sep)
                       .arg(record.nNumberOfSignatures);
    }

    return sResult;
}

QString XScanEngine::databaseStateToCSV(const DATABASE_STATE &databaseState)
{
    return _databaseStateToSV(databaseState, ',');
}

QString XScanEngine::databaseStateToTSV(const DATABASE_STATE &databaseState)
{
    return _databaseStateToSV(databaseState, '\t');
}

XScanEngine::DATABASE_STATE XScanEngine::getDatabaseState(XScanEngine::SCAN_OPTIONS *pOptions)
{
    XScanEngine::DATABASE_STATE result = {};

    result.sMainDatabasePath = pOptions->sMainDatabasePath;
    result.sCustomDatabasePath = pOptions->sCustomDatabasePath;

    QList<XBinary::FT> listFT;

    listFT.append(XBinary::FT_BINARY);
    listFT.append(XBinary::FT_COM);
    listFT.append(XBinary::FT_MSDOS);
    listFT.append(XBinary::FT_NE);
    listFT.append(XBinary::FT_LE);
    listFT.append(XBinary::FT_LX);
    listFT.append(XBinary::FT_PE);
    listFT.append(XBinary::FT_CLI_ASSEMBLY);
    listFT.append(XBinary::FT_ELF);
    listFT.append(XBinary::FT_MACHO);
    listFT.append(XBinary::FT_PDF);
    listFT.append(XBinary::FT_CFBF);
    listFT.append(XBinary::FT_IMAGE);
    listFT.append(XBinary::FT_JPEG);
    listFT.append(XBinary::FT_PNG);
    listFT.append(XBinary::FT_RAR);
    listFT.append(XBinary::FT_ISO9660);
    listFT.append(XBinary::FT_ARCHIVE);
    listFT.append(XBinary::FT_ZIP);
    listFT.append(XBinary::FT_JAR);
    listFT.append(XBinary::FT_APK);
    listFT.append(XBinary::FT_IPA);
    listFT.append(XBinary::FT_DEB);
    listFT.append(XBinary::FT_DEX);
    listFT.append(XBinary::FT_NPM);
    listFT.append(XBinary::FT_MACHOFAT);
    listFT.append(XBinary::FT_AMIGAHUNK);
    listFT.append(XBinary::FT_ATARIST);
    listFT.append(XBinary::FT_FAT);
    listFT.append(XBinary::FT_MSA);
    listFT.append(XBinary::FT_DOS16M);
    listFT.append(XBinary::FT_DOS4G);

    qint32 nNumberOfFileTypes = listFT.count();

    for (qint32 i = 0; i < nNumberOfFileTypes; i++) {
        DATABASE_STATE_RECORD record = {};
        record.fileType = listFT.at(i);
        record.nNumberOfSignatures = getNumberOfSignatures(record.fileType);

        if (record.nNumberOfSignatures > 0) {
            result.listRecords.append(record);
        }
    }

    return result;
}

bool XScanEngine::loadDatabase(SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    bool bResult = false;

    initDatabase();

    bResult = loadDatabase(pScanOptions->sMainDatabasePath, DT_MAIN, pScanOptions->bUseCache, pPdStruct);

    if (bResult) {
        _loadMetadata(pScanOptions->sMainDatabasePath, DT_MAIN, pPdStruct);
        _applyMetadata(DT_MAIN);
    }

    if (pScanOptions->bUseCustomDatabase) {
        bool bCustomResult = loadDatabase(pScanOptions->sCustomDatabasePath, DT_CUSTOM, pScanOptions->bUseCache, pPdStruct);

        if (bCustomResult) {
            _loadMetadata(pScanOptions->sCustomDatabasePath, DT_CUSTOM, pPdStruct);
            _applyMetadata(DT_CUSTOM);
        }
    }

    return bResult;
}

bool XScanEngine::_loadDatabase(const QString &sDatabasePath, DT databaseType)
{
    bool bResult = loadDatabase(sDatabasePath, databaseType, false, nullptr);

    if (bResult) {
        _loadMetadata(sDatabasePath, databaseType, nullptr);
        _applyMetadata(databaseType);
    }

    return bResult;
}

void XScanEngine::initDatabase()
{
    m_listSignatures.clear();
    m_listMetadata.clear();
}

void XScanEngine::initMetadata()
{
    m_listMetadata.clear();

    for (qint32 i = 0; i < m_listSignatures.count(); i++) {
        m_listSignatures[i].listTags.clear();
    }
}

QList<XScanEngine::METADATA_RECORD> *XScanEngine::getMetadata()
{
    return &m_listMetadata;
}

QString XScanEngine::getUsedTags() const
{
    QHash<QString, QString> mapTags;

    for (qint32 i = 0; i < m_listSignatures.count(); i++) {
        const QStringList &listTags = m_listSignatures.at(i).listTags;

        for (qint32 j = 0; j < listTags.count(); j++) {
            const QString sTag = listTags.at(j).trimmed();
            const QString sKey = sTag.toCaseFolded();

            // Retain the spelling from the first occurrence while using the
            // folded form solely for case-insensitive identity.
            if ((!sKey.isEmpty()) && (!mapTags.contains(sKey))) {
                mapTags.insert(sKey, sTag);
            }
        }
    }

    QStringList listResult = mapTags.values();
    std::sort(listResult.begin(), listResult.end(), sortTagName);

    return listResult.join(QChar(';'));
}

QMap<QString, XBinary::FT> XScanEngine::_getDatabaseFileTypeMap()
{
    QMap<QString, XBinary::FT> mapResult;

    mapResult.insert("Binary", XBinary::FT_BINARY);
    mapResult.insert("COM", XBinary::FT_COM);
    mapResult.insert("Archive", XBinary::FT_ARCHIVE);
    mapResult.insert("ZIP", XBinary::FT_ZIP);
    mapResult.insert("JAR", XBinary::FT_JAR);
    mapResult.insert("APK", XBinary::FT_APK);
    mapResult.insert("IPA", XBinary::FT_IPA);
    mapResult.insert("NPM", XBinary::FT_NPM);
    mapResult.insert("MACHOFAT", XBinary::FT_MACHOFAT);
    mapResult.insert("DEB", XBinary::FT_DEB);
    mapResult.insert("DEX", XBinary::FT_DEX);
    mapResult.insert("MSDOS", XBinary::FT_MSDOS);
    mapResult.insert("LE", XBinary::FT_LE);
    mapResult.insert("LX", XBinary::FT_LX);
    mapResult.insert("NE", XBinary::FT_NE);
    mapResult.insert("PE", XBinary::FT_PE);
    mapResult.insert("ELF", XBinary::FT_ELF);
    mapResult.insert("MACH", XBinary::FT_MACHO);
    mapResult.insert("DOS16M", XBinary::FT_DOS16M);
    mapResult.insert("DOS4G", XBinary::FT_DOS4G);
    mapResult.insert("Amiga", XBinary::FT_AMIGAHUNK);
    mapResult.insert("GEMDOS", XBinary::FT_ATARIST);
    mapResult.insert("AtariST", XBinary::FT_ATARIST);  // legacy name of GEMDOS
    mapResult.insert("JavaClass", XBinary::FT_JAVACLASS);
    mapResult.insert("PYC", XBinary::FT_PYC);
    mapResult.insert("PDF", XBinary::FT_PDF);
    mapResult.insert("CFBF", XBinary::FT_CFBF);
    mapResult.insert("Image", XBinary::FT_IMAGE);
    mapResult.insert("JPEG", XBinary::FT_JPEG);
    mapResult.insert("PNG", XBinary::FT_PNG);
    mapResult.insert("RAR", XBinary::FT_RAR);
    mapResult.insert("ISO9660", XBinary::FT_ISO9660);
    mapResult.insert("FAT", XBinary::FT_FAT);
    mapResult.insert("MSA", XBinary::FT_MSA);

    return mapResult;
}

QList<XScanEngine::METADATA_RECORD> XScanEngine::_parseMetadata(const QString &sData, XBinary::FT fileType, DT databaseType)
{
    QList<METADATA_RECORD> listResult;

    QStringList listLines = sData.split(QChar('\n'));
    qint32 nNumberOfLines = listLines.count();

    for (qint32 i = 0; i < nNumberOfLines; i++) {
        QString sLine = listLines.at(i).trimmed();

        if (sLine.isEmpty()) {
            continue;
        }

        METADATA_RECORD record = {};
        record.fileType = fileType;
        record.databaseType = databaseType;

        // A signature filename may itself contain '#', for example
        // "protector_CC#3.2.sg". The metadata separator is the final '#'.
        qint32 nPos = sLine.lastIndexOf(QChar('#'));

        if (nPos != -1) {
            record.sName = sLine.left(nPos).trimmed();

            QString sTags = sLine.mid(nPos + 1).trimmed();

            if (!sTags.isEmpty()) {
                // The database uses semicolon-separated tags. Accept comma as
                // well so older/generated metadata remains readable.
                sTags.replace(QChar(','), QChar(';'));
                QStringList listTags = sTags.split(QChar(';'), Qt::SkipEmptyParts);
                qint32 nNumberOfTags = listTags.count();

                for (qint32 j = 0; j < nNumberOfTags; j++) {
                    QString sTag = listTags.at(j).trimmed();

                    bool bPresent = false;

                    for (qint32 k = 0; k < record.listTags.count(); k++) {
                        if (record.listTags.at(k).compare(sTag, Qt::CaseInsensitive) == 0) {
                            bPresent = true;
                            break;
                        }
                    }

                    if ((!sTag.isEmpty()) && (!bPresent)) {
                        record.listTags.append(sTag);
                    }
                }
            }
        } else {
            record.sName = sLine;
        }

        // PE metadata also indexes managed signatures as DOTNET/<name>. Those
        // scripts are loaded as FT_CLI_ASSEMBLY, so normalize both parts of
        // the identity before attaching their tags.
        QString sNormalizedName = record.sName;
        sNormalizedName.replace(QChar('\\'), QChar('/'));

        if ((record.fileType == XBinary::FT_PE) && sNormalizedName.startsWith(QLatin1String("DOTNET/"), Qt::CaseInsensitive)) {
            record.fileType = XBinary::FT_CLI_ASSEMBLY;
            record.sName = QFileInfo(sNormalizedName).fileName();
        }

        if (!record.sName.isEmpty()) {
            listResult.append(record);
        }
    }

    return listResult;
}

void XScanEngine::loadMetadata(const QString &sDatabasePath, XBinary::PDSTRUCT *pPdStruct)
{
    _loadMetadata(sDatabasePath, DT_MAIN, pPdStruct);
    _applyMetadata(DT_MAIN);
    _applyMetadata(DT_CUSTOM);
}

void XScanEngine::_loadMetadata(const QString &sDatabasePath, DT databaseType, XBinary::PDSTRUCT *pPdStruct)
{
    XBinary::PDSTRUCT pdStructEmpty = XBinary::createPdStruct();

    if (pPdStruct == nullptr) {
        pPdStruct = &pdStructEmpty;
    }

    QString _sDatabasePath = sDatabasePath;

    if (_sDatabasePath == "") {
        _sDatabasePath = (databaseType == DT_MAIN) ? "$data/db" : "$data/db_custom";
    }

    QString sUnresolvedPath = _sDatabasePath;
    _sDatabasePath = XOptions::convertPathName(_sDatabasePath);

    if (sUnresolvedPath.startsWith("$data") && (!XBinary::isFileExists(_sDatabasePath)) && (!XBinary::isDirectoryExists(_sDatabasePath))) {
        QString sTarPath = XOptions::convertPathName(sUnresolvedPath + ".tar");

        if (XBinary::isFileExists(sTarPath)) {
            _sDatabasePath = sTarPath;
        }
    }

    QMap<QString, XBinary::FT> mapFileTypes = _getDatabaseFileTypeMap();

    if (XBinary::isFileExists(_sDatabasePath)) {
        // Load metadata from ZIP or TAR (any "_metadata/<FileType>.txt" record).
        QFile file;
        file.setFileName(_sDatabasePath);

        if (file.open(QIODevice::ReadOnly)) {
            XZip zip(&file);
            bool bLoadedZip = false;

            if (zip.isValid(pPdStruct)) {
                bLoadedZip = true;
                QList<XArchive::RECORD> listRecords = zip.getRecords(-1, pPdStruct);
                qint32 nNumberOfRecords = listRecords.count();

                for (qint32 i = 0; (i < nNumberOfRecords) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                    XArchive::RECORD _record = listRecords.at(i);
                    QFileInfo fi(_record.spInfo.sRecordName);

                    if ((fi.suffix().toLower() == "txt") && (fi.dir().dirName() == "_metadata")) {
                        XBinary::FT fileType = mapFileTypes.value(fi.completeBaseName(), XBinary::FT_UNKNOWN);
                        QString sData = zip.decompress(&_record, pPdStruct);
                        m_listMetadata.append(_parseMetadata(sData, fileType, databaseType));
                    }
                }
            }

            if ((!bLoadedZip) && file.seek(0)) {
                QList<DATABASE_TAR_ENTRY> listEntries;

                if (_readDatabaseTar(&file, &listEntries, pPdStruct)) {
                    qint32 nNumberOfEntries = listEntries.count();

                    for (qint32 i = 0; (i < nNumberOfEntries) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                        const DATABASE_TAR_ENTRY &entry = listEntries.at(i);
                        QFileInfo fi(entry.sPath);

                        if ((fi.suffix().toLower() == "txt") && (fi.path() == "_metadata")) {
                            XBinary::FT fileType = mapFileTypes.value(fi.completeBaseName(), XBinary::FT_UNKNOWN);
                            m_listMetadata.append(_parseMetadata(QString::fromUtf8(entry.baData), fileType, databaseType));
                        }
                    }
                }
            }

            file.close();
        }
    } else if (XBinary::isDirectoryExists(_sDatabasePath)) {
        // Load metadata from directory (<db>/_metadata/<FileType>.txt)
        QString sMetadataPath = _sDatabasePath + QDir::separator() + "_metadata";

        if (XBinary::isDirectoryExists(sMetadataPath)) {
            QDir dir(sMetadataPath);
            QFileInfoList eil = dir.entryInfoList(QStringList() << "*.txt", QDir::Files);
            qint32 nNumberOfFiles = eil.count();

            for (qint32 i = 0; (i < nNumberOfFiles) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                XBinary::FT fileType = mapFileTypes.value(eil.at(i).completeBaseName(), XBinary::FT_UNKNOWN);
                QString sData = XBinary::readFile(eil.at(i).absoluteFilePath(), pPdStruct);
                m_listMetadata.append(_parseMetadata(sData, fileType, databaseType));
            }
        }
    }
}

void XScanEngine::_applyMetadata(DT databaseType)
{
    QHash<QString, QStringList> mapMainTags;
    QHash<QString, QStringList> mapLocalTags;

    for (qint32 i = 0; i < m_listMetadata.count(); i++) {
        const METADATA_RECORD &metadataRecord = m_listMetadata.at(i);

        // The main database metadata is authoritative for the full signature
        // collection, including matching custom signatures. A custom database
        // can supply its own row to replace that fallback for a custom record.
        if ((metadataRecord.databaseType != DT_MAIN) && !((databaseType == DT_CUSTOM) && (metadataRecord.databaseType == DT_CUSTOM))) {
            continue;
        }

        QString sKey = QString::number((qint32)metadataRecord.fileType) + QChar('\n') + QFileInfo(metadataRecord.sName).fileName().toCaseFolded();
        QHash<QString, QStringList> &mapTags = (metadataRecord.databaseType == DT_CUSTOM) ? mapLocalTags : mapMainTags;
        QStringList &listTags = mapTags[sKey];

        for (qint32 j = 0; j < metadataRecord.listTags.count(); j++) {
            const QString &sTag = metadataRecord.listTags.at(j);
            bool bPresent = false;

            for (qint32 k = 0; k < listTags.count(); k++) {
                if (listTags.at(k).compare(sTag, Qt::CaseInsensitive) == 0) {
                    bPresent = true;
                    break;
                }
            }

            if (!bPresent) {
                listTags.append(sTag);
            }
        }
    }

    for (qint32 i = 0; i < m_listSignatures.count(); i++) {
        SIGNATURE_RECORD &signatureRecord = m_listSignatures[i];

        if (signatureRecord.databaseType != databaseType) {
            continue;
        }

        QString sKey = QString::number((qint32)signatureRecord.fileType) + QChar('\n') + QFileInfo(signatureRecord.sName).fileName().toCaseFolded();

        if ((databaseType == DT_CUSTOM) && mapLocalTags.contains(sKey)) {
            signatureRecord.listTags = mapLocalTags.value(sKey);
        } else {
            signatureRecord.listTags = mapMainTags.value(sKey);
        }
    }
}

bool XScanEngine::loadDatabase(const QString &sDatabasePath, DT databaseType, bool bUseCache, XBinary::PDSTRUCT *pPdStruct)
{
    bool bResult = false;

    const qint32 nPreviousCount = m_listSignatures.count();
    QString _sDatabasePath = sDatabasePath;

    if (_sDatabasePath == "") {
        if (databaseType == DT_MAIN) {
            _sDatabasePath = "$data/db";
        } else if (databaseType == DT_CUSTOM) {
            _sDatabasePath = "$data/db_custom";
        }
    }

    if (_sDatabasePath != "") {
#ifdef QT_DEBUG
        QScopedPointer<QElapsedTimer> pElapsedTimer(new QElapsedTimer);
        pElapsedTimer->start();
#endif
        QString sUnresolvedPath = _sDatabasePath;
        _sDatabasePath = XOptions::convertPathName(_sDatabasePath);

        // Like cdie: a default database that is missing may ship as <name>.tar.
        // "$data" is resolved by searching for an existing path, so the archive
        // name goes through that search itself.
        if (sUnresolvedPath.startsWith("$data") && (!XBinary::isFileExists(_sDatabasePath)) && (!XBinary::isDirectoryExists(_sDatabasePath))) {
            QString sTarPath = XOptions::convertPathName(sUnresolvedPath + ".tar");

            if (XBinary::isFileExists(sTarPath)) {
                _sDatabasePath = sTarPath;
            }
        }

        if (XBinary::isFileExists(_sDatabasePath)) {
            // Load from zip, else from a TAR database (cdie --createtar)
            QFile file;
            file.setFileName(_sDatabasePath);

            if (file.open(QIODevice::ReadOnly)) {
                XZip zip(&file);

                if (zip.isValid(pPdStruct)) {
                    QList<XArchive::RECORD> listRecords = zip.getRecords(-1, pPdStruct);  // TODO Check

                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "", XBinary::FT_UNKNOWN));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "Binary", XBinary::FT_BINARY));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "COM", XBinary::FT_COM));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "Archive", XBinary::FT_ARCHIVE));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "ZIP", XBinary::FT_ZIP));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "JAR", XBinary::FT_JAR));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "APK", XBinary::FT_APK));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "IPA", XBinary::FT_IPA));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "NPM", XBinary::FT_NPM));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "MACHOFAT", XBinary::FT_MACHOFAT));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "DEB", XBinary::FT_DEB));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "DEX", XBinary::FT_DEX));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "MSDOS", XBinary::FT_MSDOS));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "LE", XBinary::FT_LE));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "LX", XBinary::FT_LX));  // TODO Check
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "NE", XBinary::FT_NE));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "PE", XBinary::FT_PE));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "PE/DOTNET", XBinary::FT_CLI_ASSEMBLY));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "ELF", XBinary::FT_ELF));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "MACH", XBinary::FT_MACHO));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "DOS16M", XBinary::FT_DOS16M));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "DOS4G", XBinary::FT_DOS4G));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "Amiga", XBinary::FT_AMIGAHUNK));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "GEMDOS", XBinary::FT_ATARIST));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "AtariST", XBinary::FT_ATARIST));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "JavaClass", XBinary::FT_JAVACLASS));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "PYC", XBinary::FT_PYC));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "PDF", XBinary::FT_PDF));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "CFBF", XBinary::FT_CFBF));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "Image", XBinary::FT_IMAGE));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "JPEG", XBinary::FT_JPEG));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "PNG", XBinary::FT_PNG));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "RAR", XBinary::FT_RAR));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "ISO9660", XBinary::FT_ISO9660));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "FAT", XBinary::FT_FAT));
                    m_listSignatures.append(_loadDatabaseFromArchive(&zip, &listRecords, databaseType, "MSA", XBinary::FT_MSA));

                    bResult = true;
                }

                file.close();
            }

            if (!bResult) {
                bResult = _loadDatabaseFromTar(_sDatabasePath, databaseType, pPdStruct);
            }
        } else if (XBinary::isDirectoryExists(_sDatabasePath)) {
            // Load from directory with optional cache optimization
            QString sCachePath;
            bool bCacheLoaded = false;
            QByteArray baFingerprint;

            sCachePath = _getDatabaseCachePath(_sDatabasePath);

            if (bUseCache) {
                // Fast path: try cache first, only walk directory if cache file exists
                if (XBinary::isFileExists(sCachePath)) {
                    baFingerprint = _getDatabaseFingerprint(_sDatabasePath, databaseType);
                    bCacheLoaded = _loadDatabaseCache(sCachePath, baFingerprint, pPdStruct);
                }
            } else {
                // Remove stale cache file when caching is disabled
                if (XBinary::isFileExists(sCachePath)) {
                    QFile::remove(sCachePath);
                }
            }

            if (bCacheLoaded) {
                // Cache was already sorted when saved, no re-sort needed
                bResult = true;
            } else {
                QList<SIGNATURE_RECORD> listNewRecords;
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath, databaseType, XBinary::FT_UNKNOWN, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "Binary", databaseType, XBinary::FT_BINARY, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "COM", databaseType, XBinary::FT_COM, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "Archive", databaseType, XBinary::FT_ARCHIVE, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "ZIP", databaseType, XBinary::FT_ZIP, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "JAR", databaseType, XBinary::FT_JAR, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "APK", databaseType, XBinary::FT_APK, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "IPA", databaseType, XBinary::FT_IPA, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "NPM", databaseType, XBinary::FT_NPM, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "MACHOFAT", databaseType, XBinary::FT_MACHOFAT, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "DEB", databaseType, XBinary::FT_DEB, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "DEX", databaseType, XBinary::FT_DEX, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "MSDOS", databaseType, XBinary::FT_MSDOS, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "LE", databaseType, XBinary::FT_LE, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "LX", databaseType, XBinary::FT_LX, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "NE", databaseType, XBinary::FT_NE, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "PE", databaseType, XBinary::FT_PE, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "PE/DOTNET", databaseType, XBinary::FT_CLI_ASSEMBLY, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "ELF", databaseType, XBinary::FT_ELF, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "MACH", databaseType, XBinary::FT_MACHO, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "DOS16M", databaseType, XBinary::FT_DOS16M, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "DOS4G", databaseType, XBinary::FT_DOS4G, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "Amiga", databaseType, XBinary::FT_AMIGAHUNK, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "GEMDOS", databaseType, XBinary::FT_ATARIST, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "AtariST", databaseType, XBinary::FT_ATARIST, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "JavaClass", databaseType, XBinary::FT_JAVACLASS, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "PYC", databaseType, XBinary::FT_PYC, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "PDF", databaseType, XBinary::FT_PDF, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "CFBF", databaseType, XBinary::FT_CFBF, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "Image", databaseType, XBinary::FT_IMAGE, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "JPEG", databaseType, XBinary::FT_JPEG, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "PNG", databaseType, XBinary::FT_PNG, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "RAR", databaseType, XBinary::FT_RAR, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "ISO9660", databaseType, XBinary::FT_ISO9660, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "FAT", databaseType, XBinary::FT_FAT, pPdStruct));
                listNewRecords.append(_loadDatabaseFromPath(_sDatabasePath + QDir::separator() + "MSA", databaseType, XBinary::FT_MSA, pPdStruct));

                std::sort(listNewRecords.begin(), listNewRecords.end(), sort_signature_prio);

                if (bUseCache) {
                    if (baFingerprint.isEmpty()) {
                        baFingerprint = _getDatabaseFingerprint(_sDatabasePath, databaseType);
                    }
                    _saveDatabaseCache(sCachePath, listNewRecords, baFingerprint);
                }

                m_listSignatures.append(listNewRecords);
                bResult = true;
            }
        } else {
            if (databaseType == DT_MAIN) {
                QString sErrorString = QString("%1: %2").arg(tr("Cannot load database")).arg(_sDatabasePath);

                emit errorMessage(sErrorString);
            }
        }

        if (bResult) {
            std::sort(m_listSignatures.begin() + nPreviousCount, m_listSignatures.end(), sort_signature_prio);

            // Priority is compared only for pairs of numbered names. Re-sorting the
            // combined list can reorder main rules even for an unused custom helper.
            if (nPreviousCount && (m_listSignatures.count() > nPreviousCount)) {
                QList<SIGNATURE_RECORD> listMerged;
                listMerged.reserve(m_listSignatures.count());
                qint32 nMain = 0;
                qint32 nCustom = nPreviousCount;

                while (listMerged.count() < m_listSignatures.count()) {
                    if ((nMain < nPreviousCount) && ((nCustom == m_listSignatures.count()) ||
                                                     !sort_signature_prio(m_listSignatures.at(nCustom), m_listSignatures.at(nMain)))) {
                        listMerged.append(m_listSignatures.at(nMain++));
                    } else {
                        listMerged.append(m_listSignatures.at(nCustom++));
                    }
                }

                m_listSignatures.swap(listMerged);
            }
        }

#ifdef QT_DEBUG
        qDebug("DiE_Script::loadDatabase: %lld ms", pElapsedTimer->elapsed());
#endif
    }

    return bResult;
}

QList<XScanEngine::SIGNATURE_STATE> XScanEngine::getSignatureStates()
{
    QList<SIGNATURE_STATE> listResult;

    QList<XBinary::FT> listFT;

    listFT.append(XBinary::FT_BINARY);
    listFT.append(XBinary::FT_COM);
    listFT.append(XBinary::FT_MSDOS);
    listFT.append(XBinary::FT_NE);
    listFT.append(XBinary::FT_LE);
    listFT.append(XBinary::FT_LX);
    listFT.append(XBinary::FT_PE);
    listFT.append(XBinary::FT_CLI_ASSEMBLY);
    listFT.append(XBinary::FT_ELF);
    listFT.append(XBinary::FT_MACHO);
    listFT.append(XBinary::FT_PDF);
    listFT.append(XBinary::FT_CFBF);
    listFT.append(XBinary::FT_IMAGE);
    listFT.append(XBinary::FT_JPEG);
    listFT.append(XBinary::FT_PNG);
    listFT.append(XBinary::FT_RAR);
    listFT.append(XBinary::FT_ISO9660);
    listFT.append(XBinary::FT_ARCHIVE);
    listFT.append(XBinary::FT_ZIP);
    listFT.append(XBinary::FT_JAR);
    listFT.append(XBinary::FT_APK);
    listFT.append(XBinary::FT_IPA);
    listFT.append(XBinary::FT_DEB);
    listFT.append(XBinary::FT_DEX);
    listFT.append(XBinary::FT_NPM);
    listFT.append(XBinary::FT_MACHOFAT);
    listFT.append(XBinary::FT_AMIGAHUNK);
    listFT.append(XBinary::FT_ATARIST);
    listFT.append(XBinary::FT_FAT);
    listFT.append(XBinary::FT_MSA);
    listFT.append(XBinary::FT_DOS16M);
    listFT.append(XBinary::FT_DOS4G);

    qint32 nNumberOfFileTypes = listFT.count();

    for (qint32 i = 0; i < nNumberOfFileTypes; i++) {
        SIGNATURE_STATE state = {};
        state.fileType = listFT.at(i);
        state.nNumberOfSignatures = getNumberOfSignatures(state.fileType);

        if (state.nNumberOfSignatures > 0) {
            listResult.append(state);
        }
    }

    return listResult;
}

qint32 XScanEngine::getNumberOfSignatures(XBinary::FT fileType)
{
    qint32 nResult = 0;

    qint32 nNumberOfSignatures = m_listSignatures.count();

    for (qint32 i = 0; (i < nNumberOfSignatures); i++) {
        if ((m_listSignatures.at(i).sName != "_init") && (XBinary::checkFileType(m_listSignatures.at(i).fileType, fileType))) {
            nResult++;
        }
    }

    return nResult;
}

QList<XScanEngine::SIGNATURE_RECORD> *XScanEngine::getSignatures()
{
    return &m_listSignatures;
}

XScanEngine::SIGNATURE_RECORD XScanEngine::getSignatureByFilePath(const QString &sSignatureFilePath)
{
    SIGNATURE_RECORD result = {};

    qint32 nNumberOfSignatures = m_listSignatures.count();

    for (qint32 i = 0; i < nNumberOfSignatures; i++) {
        if (m_listSignatures.at(i).sFilePath == sSignatureFilePath) {
            result = m_listSignatures.at(i);

            break;
        }
    }

    return result;
}

bool XScanEngine::updateSignature(const QString &sSignatureFilePath, const QString &sText)
{
    bool bResult = false;

    qint32 nNumberOfSignatures = m_listSignatures.count();

    for (qint32 i = 0; i < nNumberOfSignatures; i++) {
        if (m_listSignatures.at(i).sFilePath == sSignatureFilePath) {
            // Records from a ZIP or TAR database have no file of their own.
            if ((!m_listSignatures.at(i).bReadOnly) && XBinary::writeToFile(sSignatureFilePath, QByteArray().append(sText.toUtf8()))) {
                m_listSignatures[i].sText = sText;
                bResult = true;
            }

            break;
        }
    }

    return bResult;
}

XScanEngine::STATS XScanEngine::getStats()
{
    STATS result = {};

    qint32 nNumberOfSignatures = m_listSignatures.count();

    for (qint32 i = 0; i < nNumberOfSignatures; i++) {
        QString sText = m_listSignatures.at(i).sText;

        QString sType = XBinary::regExp("init\\(\"(.*?)\",", sText, 1);

        if (sType != "") {
            result.mapTypes.insert(sType, result.mapTypes.value(sType, 0) + 1);
        }
    }

    return result;
}

bool XScanEngine::isSignaturesPresent(XBinary::FT fileType)
{
    bool bResult = false;

    qint32 nNumberOfSignatures = m_listSignatures.count();

    for (qint32 i = 0; i < nNumberOfSignatures; i++) {
        if (m_listSignatures.at(i).fileType == fileType) {
            bResult = true;

            break;
        }
    }

    return bResult;
}

QList<XScanEngine::SIGNATURE_RECORD> XScanEngine::_loadDatabaseFromPath(const QString &sDatabasePath, DT databaseType, XBinary::FT fileType, XBinary::PDSTRUCT *pPdStruct)
{
    QList<SIGNATURE_RECORD> listResult;

    QDir dir(sDatabasePath);

    QFileInfoList eil = dir.entryInfoList();

    qint32 nNumberOfFiles = eil.count();

    for (qint32 i = 0; (i < nNumberOfFiles) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
        if (isSignatureFileValid(eil.at(i).absoluteFilePath())) {
            QString sData = XBinary::readFile(eil.at(i).absoluteFilePath(), pPdStruct);
            QList<SIGNATURE_RECORD> listRecords = getSignaturesFromData(sData, eil.at(i).absoluteFilePath(), fileType, pPdStruct);

            for (qint32 j = 0; j < listRecords.count(); j++) {
                SIGNATURE_RECORD record = listRecords.at(j);
                record.databaseType = databaseType;
                listResult.append(record);
            }
        }
    }

    return listResult;
}

QList<XScanEngine::SIGNATURE_RECORD> XScanEngine::_loadDatabaseFromArchive(XArchive *pArchive, QList<XArchive::RECORD> *pListRecords, DT databaseType,
                                                                           const QString &sPrefix, XBinary::FT fileType)
{
    QList<SIGNATURE_RECORD> listResult;

    qint32 nNumberOfRecords = pListRecords->count();
    QString sNormalizedPrefix = sPrefix;
    sNormalizedPrefix.replace(QChar('\\'), QChar('/'));

    while (sNormalizedPrefix.endsWith(QChar('/'))) {
        sNormalizedPrefix.chop(1);
    }

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        XArchive::RECORD _record = pListRecords->at(i);
        QString sRecordPath = _record.spInfo.sRecordName;
        sRecordPath.replace(QChar('\\'), QChar('/'));

        while (sRecordPath.startsWith(QLatin1String("./"))) {
            sRecordPath.remove(0, 2);
        }

        while (sRecordPath.startsWith(QChar('/'))) {
            sRecordPath.remove(0, 1);
        }

        qint32 nSeparator = sRecordPath.lastIndexOf(QChar('/'));
        QString sParentPath = (nSeparator == -1) ? QString() : sRecordPath.left(nSeparator);
        QString sFileName = (nSeparator == -1) ? sRecordPath : sRecordPath.mid(nSeparator + 1);

        // Match the complete parent path. Prefix-only matching lets PE consume
        // PE/DOTNET records before the managed-signature pass can load them.
        if ((!sFileName.isEmpty()) && (!sFileName.startsWith(QChar('.'))) && (sParentPath == sNormalizedPrefix) && isSignatureNameValid(sFileName)) {

            SIGNATURE_RECORD record = {};

            record.fileType = fileType;
            record.sName = sFileName;
            record.sText = pArchive->decompress(&_record, nullptr);
            record.sFilePath = sRecordPath;
            record.databaseType = databaseType;
            record.bReadOnly = true;

            listResult.append(record);
        }
    }

    return listResult;
}

QList<XScanEngine::DATABASE_DIRECTORY> XScanEngine::_getDatabaseDirectories()
{
    // The directories loadDatabase reads, in the order it reads them.
    struct DIRECTORY_RECORD {
        const char *pszDirectory;
        XBinary::FT fileType;
    };

    static const DIRECTORY_RECORD records[] = {
        {"", XBinary::FT_UNKNOWN},
        {"Binary", XBinary::FT_BINARY},
        {"COM", XBinary::FT_COM},
        {"Archive", XBinary::FT_ARCHIVE},
        {"ZIP", XBinary::FT_ZIP},
        {"JAR", XBinary::FT_JAR},
        {"APK", XBinary::FT_APK},
        {"IPA", XBinary::FT_IPA},
        {"NPM", XBinary::FT_NPM},
        {"MACHOFAT", XBinary::FT_MACHOFAT},
        {"DEB", XBinary::FT_DEB},
        {"DEX", XBinary::FT_DEX},
        {"MSDOS", XBinary::FT_MSDOS},
        {"LE", XBinary::FT_LE},
        {"LX", XBinary::FT_LX},
        {"NE", XBinary::FT_NE},
        {"PE", XBinary::FT_PE},
        {"PE/DOTNET", XBinary::FT_CLI_ASSEMBLY},
        {"ELF", XBinary::FT_ELF},
        {"MACH", XBinary::FT_MACHO},
        {"DOS16M", XBinary::FT_DOS16M},
        {"DOS4G", XBinary::FT_DOS4G},
        {"Amiga", XBinary::FT_AMIGAHUNK},
        {"GEMDOS", XBinary::FT_ATARIST},
        {"AtariST", XBinary::FT_ATARIST},  // legacy name of GEMDOS
        {"JavaClass", XBinary::FT_JAVACLASS},
        {"PYC", XBinary::FT_PYC},
        {"PDF", XBinary::FT_PDF},
        {"CFBF", XBinary::FT_CFBF},
        {"Image", XBinary::FT_IMAGE},
        {"JPEG", XBinary::FT_JPEG},
        {"PNG", XBinary::FT_PNG},
        {"RAR", XBinary::FT_RAR},
        {"ISO9660", XBinary::FT_ISO9660},
        {"FAT", XBinary::FT_FAT},
        {"MSA", XBinary::FT_MSA},
    };

    QList<DATABASE_DIRECTORY> listResult;

    qint32 nNumberOfRecords = (qint32)(sizeof(records) / sizeof(records[0]));

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        DATABASE_DIRECTORY record = {};
        record.sDirectory = QString::fromLatin1(records[i].pszDirectory);
        record.fileType = records[i].fileType;

        listResult.append(record);
    }

    return listResult;
}

bool XScanEngine::_compareDatabaseTarEntries(const DATABASE_TAR_ENTRY &entry1, const DATABASE_TAR_ENTRY &entry2)
{
    // QDir's default order (Name | IgnoreCase), which is the order the
    // directory loader hands records to the sort. Keeping it makes a TAR
    // database load into exactly the list the directory would.
    return entry1.sPath.compare(entry2.sPath, Qt::CaseInsensitive) < 0;
}

static bool _parseDatabaseTarNumber(const char *pData, qint32 nSize, qint64 *pnValue)
{
    qint64 nValue = 0;
    qint32 i = 0;

    if ((unsigned char)pData[0] & 0x80) {
        // GNU base-256: big-endian, top bit of the first byte is the marker.
        nValue = (unsigned char)pData[0] & 0x7F;

        for (i = 1; i < nSize; i++) {
            if (nValue > (std::numeric_limits<qint64>::max() >> 8)) {
                return false;
            }

            nValue = (nValue << 8) | (unsigned char)pData[i];
        }

        *pnValue = nValue;

        return true;
    }

    while ((i < nSize) && ((pData[i] == ' ') || (pData[i] == '\0'))) {
        i++;
    }

    bool bDigits = false;

    while ((i < nSize) && (pData[i] >= '0') && (pData[i] <= '7')) {
        if (nValue > (std::numeric_limits<qint64>::max() >> 3)) {
            return false;
        }

        nValue = (nValue << 3) + (pData[i] - '0');
        bDigits = true;
        i++;
    }

    while (i < nSize) {
        if ((pData[i] != ' ') && (pData[i] != '\0')) {
            return false;
        }

        i++;
    }

    *pnValue = nValue;

    return bDigits;
}

bool XScanEngine::_readDatabaseTar(QIODevice *pDevice, QList<DATABASE_TAR_ENTRY> *pListEntries, XBinary::PDSTRUCT *pPdStruct)
{
    // A signature archive is a few thousand small scripts, so this reads only
    // what a database needs: regular files, ustar prefixes, GNU long names and
    // pax "path" records. Anything else (directories, links) is skipped.
    const qint64 nMaxEntrySize = 256 * 1024 * 1024;

    QList<DATABASE_TAR_ENTRY> listEntries;
    QString sNextPath;
    bool bResult = false;
    bool bAnyHeader = false;

    while (XBinary::isPdStructNotCanceled(pPdStruct)) {
        char header[512];

        qint64 nRead = pDevice->read(header, sizeof(header));

        if (nRead == 0) {
            // Some writers omit the closing zero blocks.
            bResult = bAnyHeader;
            break;
        }

        if (nRead != (qint64)sizeof(header)) {
            break;
        }

        bool bZeroBlock = true;

        for (qint32 i = 0; i < (qint32)sizeof(header); i++) {
            if (header[i] != 0) {
                bZeroBlock = false;
                break;
            }
        }

        if (bZeroBlock) {
            // A file that merely starts with zeros (an ISO image, say) is not
            // an empty archive.
            bResult = bAnyHeader;
            break;
        }

        qint64 nStoredChecksum = 0;

        if (!_parseDatabaseTarNumber(&header[148], 8, &nStoredChecksum)) {
            break;
        }

        qint64 nUnsignedSum = 0;
        qint64 nSignedSum = 0;

        for (qint32 i = 0; i < (qint32)sizeof(header); i++) {
            char cByte = ((i >= 148) && (i < 156)) ? ' ' : header[i];
            nUnsignedSum += (unsigned char)cByte;
            nSignedSum += (signed char)cByte;
        }

        if ((nStoredChecksum != nUnsignedSum) && (nStoredChecksum != nSignedSum)) {
            break;
        }

        bAnyHeader = true;

        qint64 nSize = 0;

        if ((!_parseDatabaseTarNumber(&header[124], 12, &nSize)) || (nSize < 0)) {
            break;
        }

        qint64 nPadding = (512 - (nSize % 512)) % 512;
        char cType = header[156];
        bool bRegular = (cType == '0') || (cType == '\0') || (cType == '7');

        if ((!bRegular) && (cType != 'L') && (cType != 'x')) {
            // Directories, links, devices: step over whatever payload they have
            // without reading it.
            qint64 nRemaining = pDevice->size() - pDevice->pos();

            if ((nSize > nRemaining) || (nPadding > (nRemaining - nSize)) || (!pDevice->seek(pDevice->pos() + nSize + nPadding))) {
                bAnyHeader = false;
                break;
            }

            sNextPath.clear();
            continue;
        }

        if (nSize > nMaxEntrySize) {
            break;
        }

        QByteArray baData = pDevice->read(nSize);

        if (baData.size() != nSize) {
            break;
        }

        if ((nPadding > 0) && (pDevice->read(nPadding).size() != nPadding)) {
            break;
        }

        if (cType == 'L') {
            // GNU long name for the next header.
            qint32 nLength = baData.indexOf('\0');
            sNextPath = QString::fromUtf8(baData.left((nLength >= 0) ? nLength : baData.size()));
            continue;
        }

        if (cType == 'x') {
            // pax extended header: "<length> <key>=<value>\n" records.
            qint32 nOffset = 0;

            while (nOffset < baData.size()) {
                qint32 nSpace = baData.indexOf(' ', nOffset);

                if (nSpace < 0) {
                    break;
                }

                bool bNumber = false;
                qint32 nRecordSize = baData.mid(nOffset, nSpace - nOffset).toInt(&bNumber);

                if ((!bNumber) || (nRecordSize <= (nSpace - nOffset + 1)) || (nRecordSize > (baData.size() - nOffset))) {
                    break;
                }

                QByteArray baRecord = baData.mid(nSpace + 1, nRecordSize - (nSpace - nOffset) - 2);

                if (baRecord.startsWith("path=")) {
                    sNextPath = QString::fromUtf8(baRecord.mid(5));
                }

                nOffset += nRecordSize;
            }

            continue;
        }

        QString sPath = sNextPath;
        sNextPath.clear();

        if (sPath.isEmpty()) {
            QByteArray baName(header, (qint32)qstrnlen(header, 100));

            // The prefix field is only a prefix in POSIX ustar; GNU headers use
            // those bytes for other fields.
            if ((memcmp(&header[257], "ustar\0", 6) == 0) && (header[345] != '\0')) {
                QByteArray baPrefix(&header[345], (qint32)qstrnlen(&header[345], 155));
                baName = baPrefix + "/" + baName;
            }

            sPath = QString::fromUtf8(baName);
        }

        sPath.replace(QChar('\\'), QChar('/'));

        while (sPath.startsWith("./") || sPath.startsWith("/")) {
            sPath.remove(0, sPath.startsWith("./") ? 2 : 1);
        }

        // Old (V7) writers store directories as regular entries named "dir/".
        if ((!sPath.isEmpty()) && (!sPath.endsWith(QChar('/')))) {
            DATABASE_TAR_ENTRY entry = {};
            entry.sPath = sPath;
            entry.baData = baData;

            listEntries.append(entry);
        }
    }

    if (bResult) {
        // "tar cf db.tar db" wraps everything in one top-level directory. Drop
        // it when every file in a subdirectory sits under the same first
        // component and that component is not itself a database directory.
        // Loose top-level files (a README next to db/) do not decide it.
        qint32 nNumberOfEntries = listEntries.count();
        QString sWrapper;
        bool bWrapped = false;

        for (qint32 i = 0; i < nNumberOfEntries; i++) {
            qint32 nSlash = listEntries.at(i).sPath.indexOf(QChar('/'));

            if (nSlash <= 0) {
                continue;
            }

            if (sWrapper.isEmpty()) {
                sWrapper = listEntries.at(i).sPath.left(nSlash);
                bWrapped = true;
            } else if (listEntries.at(i).sPath.left(nSlash).compare(sWrapper, Qt::CaseInsensitive) != 0) {
                bWrapped = false;
                break;
            }
        }

        if (bWrapped) {
            QList<DATABASE_DIRECTORY> listDirectories = _getDatabaseDirectories();
            qint32 nNumberOfDirectories = listDirectories.count();

            for (qint32 i = 0; i < nNumberOfDirectories; i++) {
                if (listDirectories.at(i).sDirectory.section(QChar('/'), 0, 0).compare(sWrapper, Qt::CaseInsensitive) == 0) {
                    bWrapped = false;
                    break;
                }
            }
        }

        if (bWrapped) {
            for (qint32 i = 0; i < nNumberOfEntries; i++) {
                if (listEntries.at(i).sPath.indexOf(QChar('/')) > 0) {
                    listEntries[i].sPath.remove(0, sWrapper.size() + 1);
                }
            }
        }

        *pListEntries = listEntries;
    }

    return bResult;
}

bool XScanEngine::_writeDatabaseTarEntry(QIODevice *pDevice, const QString &sPath, const QByteArray &baData)
{
    // The header cdie writes: mode 0644, owner 0, mtime 0, ustar magic. Names
    // longer than the 100-byte field are split into the ustar prefix.
    char header[512];
    memset(header, 0, sizeof(header));

    QByteArray baPath = sPath.toUtf8();
    QByteArray baName = baPath;
    QByteArray baPrefix;

    if (baPath.size() > 100) {
        qint32 nSlash = baPath.lastIndexOf('/');

        while ((nSlash > 0) && ((nSlash > 155) || ((baPath.size() - nSlash - 1) > 100))) {
            if ((baPath.size() - nSlash - 1) > 100) {
                return false;
            }

            nSlash = baPath.lastIndexOf('/', nSlash - 1);
        }

        if (nSlash <= 0) {
            return false;
        }

        baPrefix = baPath.left(nSlash);
        baName = baPath.mid(nSlash + 1);
    }

    QByteArray baSize = QByteArray::number((qulonglong)baData.size(), 8).rightJustified(11, '0');

    if (baSize.size() > 11) {
        return false;
    }

    memcpy(&header[0], baName.constData(), baName.size());
    memcpy(&header[100], "0000644", 7);
    memcpy(&header[108], "0000000", 7);
    memcpy(&header[116], "0000000", 7);
    memcpy(&header[124], baSize.constData(), 11);
    memcpy(&header[136], "00000000000", 11);
    memset(&header[148], ' ', 8);
    header[156] = '0';
    memcpy(&header[257], "ustar\0", 6);
    memcpy(&header[263], "00", 2);

    if (!baPrefix.isEmpty()) {
        memcpy(&header[345], baPrefix.constData(), baPrefix.size());
    }

    quint32 nChecksum = 0;

    for (qint32 i = 0; i < (qint32)sizeof(header); i++) {
        nChecksum += (unsigned char)header[i];
    }

    QByteArray baChecksum = QByteArray::number(nChecksum, 8).rightJustified(6, '0');
    memcpy(&header[148], baChecksum.constData(), 6);
    header[154] = '\0';
    header[155] = ' ';

    qint64 nPadding = (512 - (baData.size() % 512)) % 512;

    return (pDevice->write(header, sizeof(header)) == (qint64)sizeof(header)) && (pDevice->write(baData) == baData.size()) &&
           (pDevice->write(QByteArray((qint32)nPadding, '\0')) == nPadding);
}

bool XScanEngine::_loadDatabaseFromTar(const QString &sTarPath, DT databaseType, XBinary::PDSTRUCT *pPdStruct)
{
    bool bResult = false;
    bool bPrecompiled = false;

    QFile file(sTarPath);
    QList<DATABASE_TAR_ENTRY> listEntries;

    if (file.open(QIODevice::ReadOnly)) {
        bResult = _readDatabaseTar(&file, &listEntries, pPdStruct);
        file.close();
    }

    if (bResult) {
        QList<DATABASE_DIRECTORY> listDirectories = _getDatabaseDirectories();
        QList<SIGNATURE_RECORD> listNewRecords;
        // Unique per archive, so main and custom records never share a path.
        QString sArchivePath = QFileInfo(sTarPath).absoluteFilePath();

        qint32 nNumberOfDirectories = listDirectories.count();
        qint32 nNumberOfEntries = listEntries.count();

        for (qint32 i = 0; (i < nNumberOfDirectories) && (!bPrecompiled) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
            // The entries directly inside this directory, as QDir would list them.
            QList<DATABASE_TAR_ENTRY> listDirectoryEntries;

            for (qint32 j = 0; j < nNumberOfEntries; j++) {
                const DATABASE_TAR_ENTRY &entry = listEntries.at(j);
                qint32 nSlash = entry.sPath.lastIndexOf(QChar('/'));
                QString sDirectory = (nSlash >= 0) ? entry.sPath.left(nSlash) : QString();
                QString sName = entry.sPath.mid(nSlash + 1);

                // Dot names are hidden files, which the directory loader does not list.
                if ((sDirectory.compare(listDirectories.at(i).sDirectory, Qt::CaseInsensitive) == 0) && (!sName.startsWith(QChar('.'))) && isSignatureNameValid(sName)) {
                    listDirectoryEntries.append(entry);
                }
            }

            std::stable_sort(listDirectoryEntries.begin(), listDirectoryEntries.end(), _compareDatabaseTarEntries);

            qint32 nNumberOfDirectoryEntries = listDirectoryEntries.count();

            for (qint32 j = 0; j < nNumberOfDirectoryEntries; j++) {
                const DATABASE_TAR_ENTRY &entry = listDirectoryEntries.at(j);

                // cdie --createprecompiledtar stores its own bytecode, which
                // this script engine cannot run.
                if (entry.baData.startsWith("\x1B"
                                            "DIE")) {
                    bPrecompiled = true;
                    break;
                }

                QList<SIGNATURE_RECORD> listRecords =
                    getSignaturesFromData(QString::fromUtf8(entry.baData), sArchivePath + "/" + entry.sPath, listDirectories.at(i).fileType, pPdStruct);

                qint32 nNumberOfRecords = listRecords.count();

                for (qint32 k = 0; k < nNumberOfRecords; k++) {
                    SIGNATURE_RECORD record = listRecords.at(k);
                    record.databaseType = databaseType;
                    record.bReadOnly = true;

                    listNewRecords.append(record);
                }
            }
        }

        // Like cdie: an archive that yields no signatures is not a database.
        if (bPrecompiled || (!XBinary::isPdStructNotCanceled(pPdStruct)) || listNewRecords.isEmpty()) {
            bResult = false;
        } else {
            std::sort(listNewRecords.begin(), listNewRecords.end(), sort_signature_prio);

            m_listSignatures.append(listNewRecords);
        }
    }

    if ((!bResult) && (databaseType == DT_MAIN)) {
        QString sErrorString = QString("%1: %2").arg(tr("Cannot load database"), sTarPath);

        if (bPrecompiled) {
            sErrorString += QString(" (%1)").arg(tr("precompiled for cdie, create it with --createtar"));
        }

        emit errorMessage(sErrorString);
    }

    return bResult;
}

bool XScanEngine::createDatabaseTar(const QString &sDatabasePath, const QString &sTarPath, XBinary::PDSTRUCT *pPdStruct)
{
    XBinary::PDSTRUCT pdStructEmpty = XBinary::createPdStruct();

    if (pPdStruct == nullptr) {
        pPdStruct = &pdStructEmpty;
    }

    QString _sDatabasePath = XOptions::convertPathName(sDatabasePath);

    if ((!XBinary::isDirectoryExists(_sDatabasePath)) || sTarPath.isEmpty()) {
        return false;
    }

    QFile file(sTarPath);

    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }

    // cdie writes PE/DOTNET after all the other directories. Following its
    // order makes both tools produce the same archive from the same database.
    QList<DATABASE_DIRECTORY> listDirectories;
    QList<DATABASE_DIRECTORY> listLoadOrder = _getDatabaseDirectories();
    qint32 nNumberOfDirectories = listLoadOrder.count();

    for (qint32 i = 0; i < nNumberOfDirectories; i++) {
        if (listLoadOrder.at(i).fileType != XBinary::FT_CLI_ASSEMBLY) {
            listDirectories.append(listLoadOrder.at(i));
        }
    }

    for (qint32 i = 0; i < nNumberOfDirectories; i++) {
        if (listLoadOrder.at(i).fileType == XBinary::FT_CLI_ASSEMBLY) {
            listDirectories.append(listLoadOrder.at(i));
        }
    }

    bool bResult = true;

    for (qint32 i = 0; (i < nNumberOfDirectories) && bResult && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
        QString sDirectory = listDirectories.at(i).sDirectory;
        QString sDirectoryPath = sDirectory.isEmpty() ? _sDatabasePath : (_sDatabasePath + QDir::separator() + sDirectory);

        QDir dir(sDirectoryPath);

        if (!dir.exists()) {
            continue;
        }

        // The files the directory loader would load (no hidden ones), in
        // cdie's order: by the UTF-8 bytes of the name.
        QStringList listNames = dir.entryList(QDir::Files, QDir::NoSort);
        QList<QByteArray> listUtf8Names;

        qint32 nNumberOfNames = listNames.count();

        for (qint32 j = 0; j < nNumberOfNames; j++) {
            listUtf8Names.append(listNames.at(j).toUtf8());
        }

        std::sort(listUtf8Names.begin(), listUtf8Names.end());

        for (qint32 j = 0; (j < nNumberOfNames) && bResult && XBinary::isPdStructNotCanceled(pPdStruct); j++) {
            QString sName = QString::fromUtf8(listUtf8Names.at(j));
            QString sFilePath = dir.absoluteFilePath(sName);

            if (sName.startsWith(QChar('.')) || (!isSignatureFileValid(sFilePath))) {
                continue;
            }

            QFile signatureFile(sFilePath);

            if (!signatureFile.open(QIODevice::ReadOnly)) {
                emit errorMessage(QString("%1: %2").arg(tr("Cannot read file"), sFilePath));
                bResult = false;
                break;
            }

            QByteArray baData = signatureFile.readAll();
            bool bReadAll = (baData.size() == signatureFile.size());
            signatureFile.close();

            if (!bReadAll) {
                emit errorMessage(QString("%1: %2").arg(tr("Cannot read file"), sFilePath));
            }

            QString sEntryPath = sDirectory.isEmpty() ? sName : (sDirectory + "/" + sName);

            bResult = bReadAll && _writeDatabaseTarEntry(&file, sEntryPath, baData);
        }
    }

    // Keep signature tags with the database so directory, ZIP and TAR scans
    // apply the same include/exclude filters.
    if (bResult && XBinary::isPdStructNotCanceled(pPdStruct)) {
        QString sMetadataPath = _sDatabasePath + QDir::separator() + "_metadata";
        QDir metadataDir(sMetadataPath);

        if (metadataDir.exists()) {
            QStringList listNames = metadataDir.entryList(QStringList() << "*.txt", QDir::Files, QDir::NoSort);
            QList<QByteArray> listUtf8Names;

            for (qint32 i = 0; i < listNames.count(); i++) {
                listUtf8Names.append(listNames.at(i).toUtf8());
            }

            std::sort(listUtf8Names.begin(), listUtf8Names.end());

            for (qint32 i = 0; (i < listUtf8Names.count()) && bResult && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                QString sName = QString::fromUtf8(listUtf8Names.at(i));
                QFile metadataFile(metadataDir.absoluteFilePath(sName));

                if (!metadataFile.open(QIODevice::ReadOnly)) {
                    emit errorMessage(QString("%1: %2").arg(tr("Cannot read file"), metadataFile.fileName()));
                    bResult = false;
                    break;
                }

                QByteArray baData = metadataFile.readAll();
                bool bReadAll = (baData.size() == metadataFile.size());
                metadataFile.close();

                if (!bReadAll) {
                    emit errorMessage(QString("%1: %2").arg(tr("Cannot read file"), metadataFile.fileName()));
                }

                bResult = bReadAll && _writeDatabaseTarEntry(&file, "_metadata/" + sName, baData);
            }
        }
    }

    if (bResult && XBinary::isPdStructNotCanceled(pPdStruct)) {
        bResult = (file.write(QByteArray(1024, '\0')) == 1024);
    } else {
        bResult = false;
    }

    file.close();

    if (!bResult) {
        file.remove();
    }

    return bResult;
}

bool XScanEngine::isSignatureNameValid(const QString &sSignatureName)
{
    Q_UNUSED(sSignatureName)

    return true;
}

QString XScanEngine::_getDatabaseCachePath(const QString &sDatabasePath)
{
    QString sCacheDir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QDir::separator() + "db_cache";
    QDir dir(sCacheDir);

    if (!dir.exists()) {
        dir.mkpath(sCacheDir);
    }

    QByteArray baHash = QCryptographicHash::hash(sDatabasePath.toUtf8(), QCryptographicHash::Md5);
    QString sHashName = baHash.toHex() + ".cache";

    return sCacheDir + QDir::separator() + sHashName;
}

QByteArray XScanEngine::_getDatabaseFingerprint(const QString &sDatabasePath, DT databaseType)
{
    // Cached records include the database role and the file type determined by the path.
    QByteArray baStats;
    QDataStream stream(&baStats, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_5_0);
    stream << (qint32)databaseType;

    QDirIterator it(sDatabasePath, QDir::Files, QDirIterator::Subdirectories);

    while (it.hasNext()) {
        it.next();
        QFileInfo fi = it.fileInfo();
        stream << fi.absoluteFilePath() << fi.size() << fi.lastModified().toMSecsSinceEpoch();
#if QT_VERSION >= QT_VERSION_CHECK(5, 10, 0)
        stream << fi.metadataChangeTime().toMSecsSinceEpoch();
#endif
    }

    return QCryptographicHash::hash(baStats, QCryptographicHash::Sha256);
}

bool XScanEngine::_loadDatabaseCache(const QString &sCachePath, const QByteArray &baFingerprint, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sCachePath);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    // Read entire file into memory for faster deserialization
    QByteArray baData = file.readAll();
    file.close();

    QDataStream stream(baData);
    stream.setVersion(QDataStream::Qt_5_0);

    quint32 nMagic = 0;
    quint32 nVersion = 0;
    QByteArray baCachedFingerprint;

    QString sCachedEngineName;
    stream >> nMagic >> nVersion;

    if (nMagic != 0x44494543 || nVersion != 6) {
        return false;
    }

    stream >> sCachedEngineName >> baCachedFingerprint;

    if (sCachedEngineName != getEngineName()) {
        return false;
    }

    if (baCachedFingerprint != baFingerprint) {
        return false;
    }

    quint32 nRecordCount = 0;
    stream >> nRecordCount;

    QList<SIGNATURE_RECORD> listRecords;
    listRecords.reserve(nRecordCount);

    for (quint32 i = 0; (i < nRecordCount) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
        SIGNATURE_RECORD record = {};
        qint32 nFileType = 0;
        qint32 nDatabaseType = 0;

        quint8 nIsEP = 0;
        stream >> nFileType;
        stream >> record.sName;
        stream >> record.sFilePath;
        stream >> nDatabaseType;
        stream >> record.sText;
        stream >> record.sType;
        stream >> record.sVersion;
        stream >> record.sInfo;
        stream >> nIsEP;
        stream >> record.nLine;

        record.fileType = (XBinary::FT)nFileType;
        record.databaseType = (DT)nDatabaseType;
        record.bIsEP = (nIsEP != 0);
        record.bReadOnly = false;

        listRecords.append(record);
    }

    if ((stream.status() != QDataStream::Ok) || ((quint32)listRecords.count() != nRecordCount)) {
        return false;
    }

    m_listSignatures.append(listRecords);

#ifdef QT_DEBUG
    qDebug("XScanEngine: loaded from cache: %s (%u records)", sCachePath.toUtf8().data(), nRecordCount);
#endif

    return true;
}

void XScanEngine::_saveDatabaseCache(const QString &sCachePath, const QList<SIGNATURE_RECORD> &listRecords, const QByteArray &baFingerprint)
{
    QFile file(sCachePath);

    if (!file.open(QIODevice::WriteOnly)) {
        return;
    }

    QDataStream stream(&file);
    stream.setVersion(QDataStream::Qt_5_0);

    stream << (quint32)0x44494543;  // Magic "DIEC"
    stream << (quint32)6;           // Version
    stream << getEngineName();
    stream << baFingerprint;

    quint32 nRecordCount = (quint32)listRecords.count();
    stream << nRecordCount;

    for (qint32 i = 0; i < (qint32)nRecordCount; i++) {
        const SIGNATURE_RECORD &record = listRecords.at(i);
        stream << (qint32)record.fileType;
        stream << record.sName;
        stream << record.sFilePath;
        stream << (qint32)record.databaseType;
        stream << record.sText;
        stream << record.sType;
        stream << record.sVersion;
        stream << record.sInfo;
        stream << (quint8)(record.bIsEP ? 1 : 0);
        stream << record.nLine;
    }

    file.close();

#ifdef QT_DEBUG
    qDebug("XScanEngine: saved cache: %s (%u records, %lld bytes)", sCachePath.toUtf8().data(), nRecordCount, QFileInfo(sCachePath).size());
#endif
}

void XScanEngine::_processDetect(SCANID *pScanID, SCAN_RESULT *pScanResult, QIODevice *pDevice, const SCANID &parentId, XBinary::FT fileType, SCAN_OPTIONS *pOptions,
                                 bool bAddUnknown, XBinary::PDSTRUCT *pPdStruct)
{
    QList<SCANSTRUCT> listRecords;
    const XScanEngine::SCANID resultId = createResultId(pDevice, parentId, fileType);

    XBinary *pBinary = XFormats::createClass(fileType, pDevice, false, -1);
    XBinary::FILEFORMATINFO ffi = pBinary->getFileFormatInfo(pPdStruct);

    if (ffi.fileType != XBinary::FT_BINARY) {
        XScanEngine::SCANSTRUCT scanStruct = {};

        scanStruct.id = resultId;
        scanStruct.parentId = parentId;
        scanStruct.sType = "format";
        scanStruct.sName = XBinary::fileTypeIdToString(ffi.fileType);
        scanStruct.sVersion = ffi.sVersion;
        scanStruct.sInfo = XBinary::getFileFormatInfoString(&ffi);
        scanStruct.nPrio = XScanEngine::typeToPrio(scanStruct.sType);
        scanStruct.type = XScanEngine::recordTypeStringToId(scanStruct.sType);
        scanStruct.name = (ffi.fileType == XBinary::FT_COM) ? XScanEngine::RECORD_NAME_UNKNOWN : XScanEngine::recordNameStringToId(scanStruct.sName);

        listRecords.append(scanStruct);
    }

    if (pOptions->bIsVerbose) {
        if (ffi.osName != XBinary::OSNAME_UNKNOWN) {
            XScanEngine::SCANSTRUCT scanStruct = {};

            scanStruct.id = resultId;
            scanStruct.parentId = parentId;
            scanStruct.sType = "operation system";
            scanStruct.sName = XBinary::osNameIdToString(ffi.osName);
            scanStruct.sVersion = ffi.sOsVersion;
            scanStruct.sInfo = XBinary::getOperationSystemInfoString(&ffi);
            scanStruct.nPrio = XScanEngine::typeToPrio(scanStruct.sType);
            scanStruct.type = XScanEngine::recordTypeStringToId(scanStruct.sType);
            scanStruct.name = XScanEngine::recordNameStringToId(scanStruct.sName);

            listRecords.append(scanStruct);
        }
    }

    if (bAddUnknown && listRecords.isEmpty()) {
        XScanEngine::SCANSTRUCT scanStruct = {};

        scanStruct.id = resultId;
        scanStruct.parentId = parentId;
        scanStruct.sType = tr("Unknown");
        scanStruct.sName = tr("Unknown");
        scanStruct.bIsUnknown = true;

        listRecords.append(scanStruct);
    }

    // QList<XScanEngine::SCANSTRUCT> listScanStruct = convert(&listRecords);

    if (pOptions->bIsSort) {
        sortRecords(&listRecords);
    }

    pScanResult->listRecords.append(listRecords);

    if (pScanID) {
        *pScanID = resultId;
    }
}

QString XScanEngine::createTypeString(SCAN_OPTIONS *pOptions, const SCANSTRUCT *pScanStruct)
{
    QString sResult;

    if (pScanStruct->parentId.filePart != XBinary::FILEPART_HEADER) {
        sResult += XBinary::recordFilePartIdToString(pScanStruct->parentId.filePart);

        if (pScanStruct->parentId.sVersion != "") {
            if (pOptions->bFormatResult) {
                sResult += " ";
            }
            sResult += QString("(%1)").arg(pScanStruct->parentId.sVersion);
        }

        if (pScanStruct->parentId.sInfo != "") {
            if (pOptions->bFormatResult) {
                sResult += " ";
            }
            sResult += QString("[%1]").arg(pScanStruct->parentId.sInfo);
        }

        sResult += ": ";
    }

    sResult += XBinary::fileTypeIdToString(pScanStruct->id.fileType);

    if (pScanStruct->parentId.filePart != XBinary::FILEPART_HEADER) {
        QString sVersion;

        if (pScanStruct->parentId.sOriginalName != "") {
            sVersion = XBinary::appendText(sVersion, QString("\"%1\"").arg(pScanStruct->parentId.sOriginalName), ", ");
        }

        if (sVersion != "") {
            if (pOptions->bFormatResult) {
                sResult += " ";
            }

            sResult += QString("(%1)").arg(sVersion);
        }

        if (pOptions->bFormatResult) {
            sResult += QString(" [%1 = 0x%2, %3 = 0x%4]")
                           .arg(tr("Offset"))
                           .arg(XBinary::valueToHexEx(pScanStruct->parentId.nOffset))
                           .arg(tr("Size"))
                           .arg(XBinary::valueToHexEx(pScanStruct->parentId.nSize));
        } else {
            sResult += QString("[%1=0x%2,%3=0x%4]")
                           .arg(tr("Offset"))
                           .arg(XBinary::valueToHexEx(pScanStruct->parentId.nOffset))
                           .arg(tr("Size"))
                           .arg(XBinary::valueToHexEx(pScanStruct->parentId.nSize));
        }
    }

    return sResult;
}

XScanEngine::SCANSTRUCT XScanEngine::createHeaderScanStruct(const SCANSTRUCT *pScanStruct)
{
    SCANSTRUCT result = *pScanStruct;

    result.id.sUuid = XBinary::generateUUID();
    result.sType = "";
    result.sName = "";
    result.sVersion = "";
    result.sInfo = "";
    result.varInfo.clear();
    result.varInfo2.clear();
    result.listMessages.clear();

    return result;
}

QString XScanEngine::createResultStringEx(SCAN_OPTIONS *pOptions, const SCANSTRUCT *pScanStruct)
{
    QString sResult;

    if (pScanStruct->bIsHeuristic) {
        sResult += "(Heur)";
        if (pOptions->bFormatResult) {
            sResult += " ";
        }
    } else if (pScanStruct->bIsAHeuristic) {
        sResult += "(A-Heur)";
        if (pOptions->bFormatResult) {
            sResult += " ";
        }
    }

    if (pOptions->bShowType) {
        sResult += QString("%1: ").arg(translateType(pScanStruct->sType));
    }

    sResult += pScanStruct->sName;

    if ((pOptions->bShowVersion) && (pScanStruct->sVersion != "")) {
        if (pOptions->bFormatResult) {
            sResult += " ";
        }
        sResult += QString("(%1)").arg(pScanStruct->sVersion);
    }

    if ((pOptions->bShowInfo) && (pScanStruct->sInfo != "")) {
        if (pOptions->bFormatResult) {
            sResult += " ";
        }
        sResult += QString("[%1]").arg(pScanStruct->sInfo);
    }

    return sResult;
}

QString XScanEngine::createShortResultString(XScanEngine::SCAN_OPTIONS *pOptions, const SCAN_RESULT &scanResult)
{
    QString sResult;

    qint64 nNumberOfRecords = scanResult.listRecords.count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        SCANSTRUCT scanStruct = scanResult.listRecords.at(i);

        if (scanStruct.id.fileType != XBinary::FT_BINARY) {
            // sResult = createFullResultString2(&scanStruct);
            sResult = QString("%1: %2").arg(XBinary::fileTypeIdToString(scanStruct.id.fileType)).arg(createResultStringEx(pOptions, &scanStruct));
            break;
        } else if (!scanStruct.bIsUnknown) {
            sResult = createResultStringEx(pOptions, &scanStruct);
            break;
        }
    }

    return sResult;
}

QString XScanEngine::createResultString(SCAN_OPTIONS *pOptions, const SCAN_RESULT &scanResult)
{
    QString sResult;

    qint64 nNumberOfRecords = scanResult.listRecords.count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        SCANSTRUCT scanStruct = scanResult.listRecords.at(i);

        if (scanStruct.id.fileType != XBinary::FT_BINARY) {
            sResult += QString("%1: %2").arg(XBinary::fileTypeIdToString(scanStruct.id.fileType)).arg(createResultStringEx(pOptions, &scanStruct)) + "\r\n";
        } else if (!scanStruct.bIsUnknown) {
            sResult += createResultStringEx(pOptions, &scanStruct) + "\r\n";
        }
    }

    return sResult;
}

QString XScanEngine::getErrorsString(XScanEngine::SCAN_RESULT *pScanResult)
{
    QString sResult;

    qint32 nNumberOfErrors = pScanResult->listErrors.count();

    for (qint32 i = 0; i < nNumberOfErrors; i++) {
        sResult += QString("%1: %2\n").arg(pScanResult->listErrors.at(i).sScript).arg(pScanResult->listErrors.at(i).sErrorString);
    }

    return sResult;
}

QList<QString> XScanEngine::getErrorsAndWarningsStringList(XScanEngine::SCAN_RESULT *pScanResult)
{
    QList<QString> listResult;

    qint32 nNumberOfErrors = pScanResult->listErrors.count();

    for (qint32 i = 0; i < nNumberOfErrors; i++) {
        listResult.append(QString("%1: %2").arg(pScanResult->listErrors.at(i).sScript).arg(pScanResult->listErrors.at(i).sErrorString));
    }

    return listResult;
}

void XScanEngine::debugPrintSlowestSignatures(const SCAN_RESULT &scanResult)
{
    qint32 nNumberOfRecords = scanResult.listDebugRecords.count();

    if (nNumberOfRecords == 0) {
        qDebug("XScanEngine: no debug records available");
        return;
    }

    QList<qint32> listIndices;

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        listIndices.append(i);
    }

    for (qint32 i = 0; i < nNumberOfRecords - 1; i++) {
        for (qint32 j = 0; j < nNumberOfRecords - 1 - i; j++) {
            if (scanResult.listDebugRecords.at(listIndices.at(j)).nElapsedTime < scanResult.listDebugRecords.at(listIndices.at(j + 1)).nElapsedTime) {
                qint32 nTemp = listIndices.at(j);
                listIndices[j] = listIndices.at(j + 1);
                listIndices[j + 1] = nTemp;
            }
        }
    }

    qDebug("XScanEngine: signature statistics (slowest first), total: %d", nNumberOfRecords);

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const DEBUG_RECORD &record = scanResult.listDebugRecords.at(listIndices.at(i));

        qDebug("  #%d [%s] %s (line %lld) (%lld ms)", i + 1, record.sType.toUtf8().data(), record.sName.toUtf8().data(), record.nLine, record.nElapsedTime);
    }
}

XOptions::COLOR_RECORD XScanEngine::typeToColorRecord(const QString &sType, XOptions *pOptions)
{
    XOptions::COLOR_RECORD result = {};
    result.sColorMain = "";
    result.sColorBackground = "";

    if (pOptions) {
        QString _sType = sType;
        _sType = _sType.toLower().remove("~");
        _sType = _sType.toLower().remove("!");

        XOptions::ID idMain = XOptions::ID_UNKNOWN;

        if (_sType == "installer") {
            idMain = XOptions::ID_SCAN_COLOR_INSTALLER;
        } else if (_sType == "sfx") {
            idMain = XOptions::ID_SCAN_COLOR_SFX;
        } else if (_sType == "archive") {
            idMain = XOptions::ID_SCAN_COLOR_ARCHIVE;
        } else if (isProtection(_sType)) {
            idMain = XOptions::ID_SCAN_COLOR_PROTECTION;
        } else if (_sType == "pe tool") {
            idMain = XOptions::ID_SCAN_COLOR_PETOOL;
        } else if (_sType == "apk tool") {
            idMain = XOptions::ID_SCAN_COLOR_APKTOOL;
        } else if (_sType == "operation system") {
            idMain = XOptions::ID_SCAN_COLOR_OS;
        } else if (_sType == "virtual machine") {
            idMain = XOptions::ID_SCAN_COLOR_VM;
        } else if (_sType == "platform") {
            idMain = XOptions::ID_SCAN_COLOR_PLATFORM;
        } else if (_sType == "dos extender") {
            idMain = XOptions::ID_SCAN_COLOR_DOSEXTENDER;
        } else if (_sType == "format") {
            idMain = XOptions::ID_SCAN_COLOR_FORMAT;
        } else if (_sType == "sign tool") {
            idMain = XOptions::ID_SCAN_COLOR_SIGNTOOL;
        } else if (_sType == "certificate") {
            idMain = XOptions::ID_SCAN_COLOR_CERTIFICATE;
        } else if (_sType == "licensing") {
            idMain = XOptions::ID_SCAN_COLOR_LICENSING;
        } else if (_sType == "language") {
            idMain = XOptions::ID_SCAN_COLOR_LANGUAGE;
        } else if (_sType == "corrupted data") {
            idMain = XOptions::ID_SCAN_COLOR_CORRUPTEDDATA;
        } else if (_sType == "personal data") {
            idMain = XOptions::ID_SCAN_COLOR_PERSONALDATA;
        } else if (_sType == "author") {
            idMain = XOptions::ID_SCAN_COLOR_AUTHOR;
        } else if (_sType == "virus") {
            idMain = XOptions::ID_SCAN_COLOR_VIRUS;
        } else if (_sType == "trojan") {
            idMain = XOptions::ID_SCAN_COLOR_TROJAN;
        } else if (_sType == "malware") {
            idMain = XOptions::ID_SCAN_COLOR_MALWARE;
        } else if (_sType == "debug") {
            idMain = XOptions::ID_SCAN_COLOR_DEBUG;
        } else if (_sType == "debug data") {
            idMain = XOptions::ID_SCAN_COLOR_DEBUGDATA;
        } else if (_sType == "game engine") {
            idMain = XOptions::ID_SCAN_COLOR_GAMEENGINE;
        } else if (_sType == "compiler") {
            idMain = XOptions::ID_SCAN_COLOR_COMPILER;
        } else if (_sType == "compressor") {
            idMain = XOptions::ID_SCAN_COLOR_COMPRESSOR;
        } else if (_sType == "converter") {
            idMain = XOptions::ID_SCAN_COLOR_CONVERTER;
        } else if (_sType == "creator") {
            idMain = XOptions::ID_SCAN_COLOR_CREATOR;
        } else if (_sType == "data") {
            idMain = XOptions::ID_SCAN_COLOR_DATA;
        } else if (_sType == "database") {
            idMain = XOptions::ID_SCAN_COLOR_DATABASE;
        } else if (_sType == "document") {
            idMain = XOptions::ID_SCAN_COLOR_DOCUMENT;
        } else if (_sType == "generic") {
            idMain = XOptions::ID_SCAN_COLOR_GENERIC;
        } else if (_sType == "image") {
            idMain = XOptions::ID_SCAN_COLOR_IMAGE;
        } else if (_sType == "installer data") {
            idMain = XOptions::ID_SCAN_COLOR_INSTALLERDATA;
        } else if (_sType == "library") {
            idMain = XOptions::ID_SCAN_COLOR_LIBRARY;
        } else if (_sType == "linker") {
            idMain = XOptions::ID_SCAN_COLOR_LINKER;
        } else if (_sType == "loader") {
            idMain = XOptions::ID_SCAN_COLOR_LOADER;
        } else if (_sType == "obfuscator") {
            idMain = XOptions::ID_SCAN_COLOR_OBFUSCATOR;
        } else if (_sType == "overlay") {
            idMain = XOptions::ID_SCAN_COLOR_OVERLAY;
        } else if (_sType == "package") {
            idMain = XOptions::ID_SCAN_COLOR_PACKAGE;
        } else if (_sType == "player") {
            idMain = XOptions::ID_SCAN_COLOR_PLAYER;
        } else if (_sType == "producer") {
            idMain = XOptions::ID_SCAN_COLOR_PRODUCER;
        } else if (_sType == "protector data") {
            idMain = XOptions::ID_SCAN_COLOR_PROTECTORDATA;
        } else if (_sType == "rom") {
            idMain = XOptions::ID_SCAN_COLOR_ROM;
        } else if (_sType == "sfx data") {
            idMain = XOptions::ID_SCAN_COLOR_SFXDATA;
        } else if (_sType == "source code") {
            idMain = XOptions::ID_SCAN_COLOR_SOURCECODE;
        } else if (_sType == "stub") {
            idMain = XOptions::ID_SCAN_COLOR_STUB;
        } else if (_sType == "tool") {
            idMain = XOptions::ID_SCAN_COLOR_TOOL;
        }

        if (idMain != XOptions::ID_UNKNOWN && pOptions->isIDPresent(idMain)) {
            QString sValue = pOptions->getValue(idMain).toString();
            QString sColorMain = sValue.section('|', 0, 0);
            QString sColorBackground = sValue.section('|', 1, 1);
            if (!sColorMain.isEmpty()) {
                result.sColorMain = sColorMain;
            }
            if (!sColorBackground.isEmpty()) {
                result.sColorBackground = sColorBackground;
            }
        }
    }

    return result;
}

qint32 XScanEngine::typeToPrio(const QString &sType)
{
    qint32 nResult = 0;
    QString _sType = sType;
    _sType = _sType.toLower().remove("~");
    _sType = _sType.toLower().remove("!");

    if ((_sType == "operation system") || (_sType == "virtual machine")) nResult = 10;
    else if (_sType == "format") nResult = 12;
    else if ((_sType == "platform") || (_sType == "dos extender")) nResult = 14;
    else if (_sType == "linker") nResult = 20;
    else if (_sType == "compiler") nResult = 30;
    else if (_sType == "language") nResult = 40;
    else if (_sType == "library") nResult = 50;
    else if ((_sType == "tool") || (_sType == "pe tool") || (_sType == "sign tool") || (_sType == "apk tool")) nResult = 60;
    else if ((_sType == "protector") || (_sType == "cryptor") || (_sType == "crypter")) nResult = 70;
    else if ((_sType == ".net obfuscator") || (_sType == "apk obfuscator") || (_sType == "jar obfuscator")) nResult = 80;
    else if ((_sType == "dongle protection") || (_sType == "protection")) nResult = 90;
    else if ((_sType == "packer") || (_sType == ".net compressor")) nResult = 100;
    else if (_sType == "joiner") nResult = 110;
    else if ((_sType == "sfx") || (_sType == "installer")) nResult = 120;
    else if ((_sType == "virus") || (_sType == "malware") || (_sType == "trojan") || (_sType == "corrupted data") || (_sType == "personal data") || (_sType == "author"))
        nResult = 70;
    else if ((_sType == "debug data") || (_sType == "installer")) nResult = 200;
    else nResult = 1000;

    return nResult;
}

QString XScanEngine::translateType(const QString &sType)
{
    QString sResult;

    QString _sType = sType;

    if (_sType.size() > 1) {
        if (_sType[0] == QChar('~')) {
            _sType.remove(0, 1);
        }
    }

    if (_sType.size() > 1) {
        if (_sType[0] == QChar('!')) {
            _sType.remove(0, 1);
        }
    }

    sResult = _translateType(_sType);

    if (sResult.size()) {
        sResult[0] = sResult.at(0).toUpper();
    }

    return sResult;
}

bool XScanEngine::isHeurType(const QString &sType)
{
    bool bResult = false;

    if (sType.size() > 1) {
        if (sType[0] == QChar('~')) {
            bResult = true;
        }
    }

    return bResult;
}

bool XScanEngine::isAHeurType(const QString &sType)
{
    bool bResult = false;

    if (sType.size() > 1) {
        if (sType[0] == QChar('!')) {
            bResult = true;
        }
    }

    return bResult;
}

QString XScanEngine::_translateType(const QString &sString)
{
    return XBinary::XCONVERT_translate(sString, _TABLE_XScanEngine_RECORD_TYPE, sizeof(_TABLE_XScanEngine_RECORD_TYPE) / sizeof(XBinary::XCONVERT));
}

void XScanEngine::sortRecords(QList<SCANSTRUCT> *pListRecords)
{
    // Stable: records of one priority stay in the order of detection, with any standard library
    std::stable_sort(pListRecords->begin(), pListRecords->end(), _sortItems);
}

QString XScanEngine::getProtection(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if (isProtection(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

QString XScanEngine::getFileFormat(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if ((pListRecords->at(i).type == RECORD_TYPE_FORMAT) || isFileFormat(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

QString XScanEngine::getOperationSystem(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if ((pListRecords->at(i).type == RECORD_TYPE_OPERATIONSYSTEM) || isOperationSystem(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

QString XScanEngine::getLinker(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if (isLinker(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

QString XScanEngine::getCompiler(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if (isCompiler(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

QString XScanEngine::getWrapper(SCAN_OPTIONS *pScanOptions, QList<SCANSTRUCT> *pListRecords)
{
    QString sResult;

    qint32 nNumberOfRecords = pListRecords->count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        if (isWrapper(pListRecords->at(i).sType)) {
            SCANSTRUCT scanStruct = pListRecords->at(i);
            sResult = XBinary::appendText(sResult, createResultStringEx(pScanOptions, &scanStruct), "; ");
        }
    }

    return sResult;
}

bool XScanEngine::isProtection(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if ((_sType == "protector") || (_sType == "apk obfuscator") || (_sType == "jar obfuscator") || (_sType == ".net obfuscator") || (_sType == ".net compressor") ||
        (_sType == "dongle protection") || (_sType == "joiner") || (_sType == "packer") || (_sType == "protection") || (_sType == "crypter") || (_sType == "cryptor")) {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isBundle(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if ((_sType == "installer") || (_sType == "sfx")) {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isFileFormat(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if (_sType == "format") {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isOperationSystem(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if (_sType == "operation system") {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isLinker(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if (_sType == "linker") {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isCompiler(const QString &sType)
{
    bool bResult = false;

    QString _sType = sType;
    _sType = _sType.toLower();

    if (_sType == "compiler") {
        bResult = true;
    }

    return bResult;
}

bool XScanEngine::isWrapper(const QString &sType)
{
    return isProtection(sType) || isBundle(sType);
}

bool XScanEngine::isScanable(const QSet<XBinary::FT> &stFT)
{
    // GEMDOS programs are what an Atari floppy image holds.  Floppy disk images (FT_FAT, FT_MSA)
    // are FT_ARCHIVE as well.
    return (stFT.contains(XBinary::FT_MSDOS) || stFT.contains(XBinary::FT_NE) || stFT.contains(XBinary::FT_LE) || stFT.contains(XBinary::FT_LX) ||
            stFT.contains(XBinary::FT_PE) || stFT.contains(XBinary::FT_ELF) || stFT.contains(XBinary::FT_MACHO) || stFT.contains(XBinary::FT_DEX) ||
            stFT.contains(XBinary::FT_PDF) || stFT.contains(XBinary::FT_ATARIST) || stFT.contains(XBinary::FT_ARCHIVE));
}

XScanEngine::SCANID XScanEngine::createResultId(QIODevice *pDevice, const SCANID &parentId, XBinary::FT fileType)
{
    SCANID resultId = {};

    resultId.fileType = fileType;
    resultId.sUuid = XBinary::generateUUID();
    resultId.nOffset = XIODevice::getInitLocation(pDevice);
    resultId.nSize = pDevice->size();
    resultId.filePart = parentId.filePart;

    return resultId;
}

Binary_Script::OPTIONS XScanEngine::createScriptOptions(const SCAN_OPTIONS *pScanOptions)
{
    Binary_Script::OPTIONS options = {};

    if (pScanOptions != nullptr) {
        options.bIsDeepScan = pScanOptions->bIsDeepScan;
        options.bIsHeuristicScan = pScanOptions->bIsHeuristicScan;
        options.bIsFirstWrapperScan = pScanOptions->bIsFirstWrapperScan;
        options.bIsAggressiveScan = pScanOptions->bIsAggressiveScan;
        options.bIsRecursiveScan = pScanOptions->bIsRecursiveScan;
        options.bIsResourcesScan = pScanOptions->bIsResourcesScan;
        options.bIsArchivesScan = pScanOptions->bIsArchivesScan;
        options.bIsOverlayScan = pScanOptions->bIsOverlayScan;
        options.bIsVerbose = pScanOptions->bIsVerbose;
        options.bIsProfiling = pScanOptions->bLogProfiling;
        options.sScanID = pScanOptions->sScanID;
    }

    return options;
}

XScanEngine::SCAN_RESULT XScanEngine::scanDevice(QIODevice *pDevice, XScanEngine::SCAN_OPTIONS *pOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XScanEngine::SCAN_RESULT result = {};

    XScanEngine::SCANID parentId = {};
    parentId.fileType = XBinary::FT_UNKNOWN;

    if (pOptions->initFilePart == XBinary::FILEPART_UNKNOWN) {
        parentId.filePart = XBinary::FILEPART_HEADER;
    } else {
        parentId.filePart = pOptions->initFilePart;
    }

    scanProcess(pDevice, &result, parentId, pOptions, true, pPdStruct);

    return result;
}

XScanEngine::SCAN_RESULT XScanEngine::scanFile(const QString &sFileName, XScanEngine::SCAN_OPTIONS *pOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XScanEngine::SCAN_RESULT result = {};

    if (sFileName != "") {
        QFile file;
        file.setFileName(sFileName);

        if (file.open(QIODevice::ReadOnly)) {
            result = scanDevice(&file, pOptions, pPdStruct);
            file.close();
        }
    }

    return result;
}

XScanEngine::SCAN_RESULT XScanEngine::scanMemory(char *pData, qint32 nDataSize, XScanEngine::SCAN_OPTIONS *pOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XScanEngine::SCAN_RESULT result = {};

    QBuffer buffer;

    buffer.setData(pData, nDataSize);

    if (buffer.open(QIODevice::ReadOnly)) {
        result = scanDevice(&buffer, pOptions, pPdStruct);

        buffer.close();
    }

    return result;
}

XScanEngine::SCAN_RESULT XScanEngine::scanSubdevice(QIODevice *pDevice, qint64 nOffset, qint64 nSize, XScanEngine::SCAN_OPTIONS *pOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XScanEngine::SCAN_RESULT result = {};

    if (XBinary::isOffsetAndSizeValid(pDevice, nOffset, nSize)) {
        SubDevice sd(pDevice, nOffset, nSize);

        if (sd.open(QIODevice::ReadOnly)) {
            result = scanDevice(&sd, pOptions, pPdStruct);

            sd.close();
        }
    }

    return result;
}

void XScanEngine::scanProcess(QIODevice *pDevice, SCAN_RESULT *pScanResult, SCANID parentId, SCAN_OPTIONS *pScanOptions, bool bInit, XBinary::PDSTRUCT *pPdStruct)
{
    // A detector or nested scan may invoke a callback that releases its
    // progress owner. Never pass that pointer to a subsequent scan.
    const auto lifetime = XBinary::retainPdStructLifetime(pPdStruct);
    const auto progressAlive = [&]() { return !pPdStruct || XBinary::isPdStructLifetimeAlive(lifetime); };
    if (!progressAlive()) return;

    QElapsedTimer scanTimer;
    qint64 nSize = pDevice->size();

    if (bInit) {
        scanTimer.start();
        pScanResult->sFileName = XBinary::getDeviceFileName(pDevice);
        pScanResult->nSize = nSize;
    }

    QIODevice *_pDevice = pDevice;
    QScopedArrayPointer<char> pBuffer;
    QScopedPointer<QBuffer> bufDevice;

    bool bMemory = false;

    if (nSize <= XBinary::getFileBufferSize(pPdStruct)) {
        bool bIsBuffer = (_pDevice->property("Memory").toULongLong() != 0);

        if (!bIsBuffer) {
            bMemory = true;
        }
    }

    if (bMemory) {
        bufDevice.reset(new QBuffer);

        pBuffer.reset(new char[nSize]);

        if (nSize) {
            XBinary::read_array_process(_pDevice, 0, pBuffer.data(), nSize, pPdStruct);
            if (!progressAlive()) return;
        }

        bufDevice->setData(pBuffer.data(), nSize);
        bufDevice->open(QIODevice::ReadOnly);

        bufDevice->setProperty("Memory", (quint64)pBuffer.data());
        bufDevice->setProperty("FileName", XBinary::getDeviceFileName(_pDevice));

        _pDevice = bufDevice.data();
    }

    QSet<XBinary::FT> stFT = XFormats::getFileTypes(_pDevice, XBinary::FT_FLAG_FORMATS, pPdStruct);

    if (!progressAlive()) return;

    if (bInit || (pScanOptions->fileType == XBinary::FT_BINARY)) {
        if (pScanOptions->fileType != XBinary::FT_UNKNOWN) {
            XBinary::filterFileTypes(&stFT, pScanOptions->fileType);
        }
    }

    if (pScanOptions->bIsAllTypesScan) {
        if (stFT.contains(XBinary::FT_PE32) || stFT.contains(XBinary::FT_PE64) || stFT.contains(XBinary::FT_LE) || stFT.contains(XBinary::FT_LX) ||
            stFT.contains(XBinary::FT_NE)) {
            _processDetect(0, pScanResult, _pDevice, parentId, XBinary::FT_MSDOS, pScanOptions, true, pPdStruct);
            if (!progressAlive()) return;
        }

        if (stFT.contains(XBinary::FT_APK) || stFT.contains(XBinary::FT_IPA)) {
            _processDetect(0, pScanResult, _pDevice, parentId, XBinary::FT_JAR, pScanOptions, true, pPdStruct);
            if (!progressAlive()) return;
            _processDetect(0, pScanResult, _pDevice, parentId, XBinary::FT_ZIP, pScanOptions, true, pPdStruct);
            if (!progressAlive()) return;
        }

        if (stFT.contains(XBinary::FT_JAR)) {
            _processDetect(0, pScanResult, _pDevice, parentId, XBinary::FT_ZIP, pScanOptions, true, pPdStruct);
            if (!progressAlive()) return;
        }

        if (stFT.contains(XBinary::FT_DOS4G)) {
            _processDetect(0, pScanResult, _pDevice, parentId, XBinary::FT_DOS16M, pScanOptions, true, pPdStruct);
            if (!progressAlive()) return;
        }
    }

    XScanEngine::SCANID scanIdMain = {};

    if (stFT.contains(XBinary::FT_PE32)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_PE32, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_PE32;

        if (progressAlive() && XPE::isNETPresent(_pDevice)) {
            _processDetect(0, pScanResult, _pDevice, scanIdMain, XBinary::FT_CLI_ASSEMBLY, pScanOptions, false, pPdStruct);
        }
    } else if (stFT.contains(XBinary::FT_PE64)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_PE64, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_PE64;

        if (progressAlive() && XPE::isNETPresent(_pDevice)) {
            _processDetect(0, pScanResult, _pDevice, scanIdMain, XBinary::FT_CLI_ASSEMBLY, pScanOptions, false, pPdStruct);
        }
    } else if (stFT.contains(XBinary::FT_ELF32)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ELF32, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ELF32;
    } else if (stFT.contains(XBinary::FT_ELF64)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ELF64, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ELF64;
    } else if (stFT.contains(XBinary::FT_MACHO32)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_MACHO32, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_MACHO32;
    } else if (stFT.contains(XBinary::FT_MACHO64)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_MACHO64, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_MACHO64;
    } else if (stFT.contains(XBinary::FT_LX)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_LX, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_LX;
    } else if (stFT.contains(XBinary::FT_LE)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_LE, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_LE;
    } else if (stFT.contains(XBinary::FT_NE)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_NE, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_NE;
    } else if (stFT.contains(XBinary::FT_DOS16M)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_DOS16M, pScanOptions, false, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_DOS16M;
    } else if (stFT.contains(XBinary::FT_DOS4G)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_DOS4G, pScanOptions, false, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_DOS4G;
    } else if (stFT.contains(XBinary::FT_MSDOS)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_MSDOS, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_MSDOS;
    } else if (stFT.contains(XBinary::FT_APK)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_APK, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_APK;
    } else if (stFT.contains(XBinary::FT_IPA)) {
        // _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_IPA, pScanOptions, true, pPdStruct);
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_BINARY, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_IPA;
    } else if (stFT.contains(XBinary::FT_JAR)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_JAR, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_JAR;
    } else if (stFT.contains(XBinary::FT_ZIP)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ZIP, pScanOptions, true, pPdStruct);
        //_processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_BINARY, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ZIP;
    } else if (stFT.contains(XBinary::FT_DEX)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_DEX, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_DEX;
    } else if (stFT.contains(XBinary::FT_NPM)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_NPM, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_NPM;
    } else if (stFT.contains(XBinary::FT_MACHOFAT)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_MACHOFAT, pScanOptions, false, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_MACHOFAT;
    } else if (stFT.contains(XBinary::FT_BWDOS16M)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_BWDOS16M, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_BWDOS16M;
    } else if (stFT.contains(XBinary::FT_FAT)) {
        // Raw FAT12/FAT16 floppy disk image (Atari ST .st and others); its files are scanned below.
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_FAT, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_FAT;
    } else if (stFT.contains(XBinary::FT_MSA)) {
        // Atari MSA disk image; its decoded image is scanned below.
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_MSA, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_MSA;
    } else if (stFT.contains(XBinary::FT_AMIGAHUNK)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_AMIGAHUNK, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_AMIGAHUNK;
    } else if (stFT.contains(XBinary::FT_ATARIST)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ATARIST, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ATARIST;
    } else if (stFT.contains(XBinary::FT_PDF)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_PDF, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_PDF;
    } else if (stFT.contains(XBinary::FT_CFBF)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_CFBF, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_CFBF;
    } else if (stFT.contains(XBinary::FT_RAR)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_RAR, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_RAR;
    } else if (stFT.contains(XBinary::FT_ISO9660)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ISO9660, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ISO9660;
    } else if (stFT.contains(XBinary::FT_JPEG)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_JPEG, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_JPEG;
    } else if (stFT.contains(XBinary::FT_PNG)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_PNG, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_PNG;
    } else if (stFT.contains(XBinary::FT_JAVACLASS)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_JAVACLASS, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_JAVACLASS;
    } else if (stFT.contains(XBinary::FT_PYC)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_PYC, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_PYC;
    } else if (stFT.contains(XBinary::FT_COM)) {
        XScanEngine::SCAN_RESULT _scanResultCOM = {};
        XScanEngine::SCAN_RESULT _scanResultBinary = {};

        if (pScanOptions->bIsDeepScan) {
            _processDetect(&scanIdMain, &_scanResultBinary, _pDevice, parentId, XBinary::FT_BINARY, pScanOptions, false, pPdStruct);
        }

        if (!progressAlive()) return;
        bool bIsBinary = _scanResultBinary.listRecords.count();

        {
            XCOM xcom(_pDevice);

            if (xcom.isValid(pPdStruct)) {
                _processDetect(&scanIdMain, &_scanResultCOM, _pDevice, parentId, XBinary::FT_COM, pScanOptions, !bIsBinary, pPdStruct);
            }
        }

        pScanResult->listRecords.append(_scanResultBinary.listRecords);
        pScanResult->listErrors.append(_scanResultBinary.listErrors);
        pScanResult->listDebugRecords.append(_scanResultBinary.listDebugRecords);

        pScanResult->listRecords.append(_scanResultCOM.listRecords);
        pScanResult->listErrors.append(_scanResultCOM.listErrors);
        pScanResult->listDebugRecords.append(_scanResultCOM.listDebugRecords);

        if (bInit) pScanResult->ftInit = XBinary::FT_COM;
    } else if (stFT.contains(XBinary::FT_ARCHIVE) && (stFT.size() == 1)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_ARCHIVE, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_ARCHIVE;
    } else if (stFT.contains(XBinary::FT_IMAGE) && (stFT.size() == 1)) {
        _processDetect(&scanIdMain, pScanResult, _pDevice, parentId, XBinary::FT_IMAGE, pScanOptions, true, pPdStruct);
        if (bInit) pScanResult->ftInit = XBinary::FT_IMAGE;
    } else {
        XScanEngine::SCAN_RESULT _scanResultCOM = {};
        XScanEngine::SCAN_RESULT _scanResultBinary = {};

        {
            XCOM xcom(_pDevice);

            if (xcom.isValid(pPdStruct)) {
                XScanEngine::SCAN_OPTIONS _options = *pScanOptions;
                _options.bIsVerbose = false;  // do not show Operation System

                _processDetect(&scanIdMain, &_scanResultCOM, _pDevice, parentId, XBinary::FT_COM, &_options, false, pPdStruct);
            }
        }

        if (!progressAlive()) return;
        bool bIsCOM = hasNonGenericCOMRecords(_scanResultCOM.listRecords);

        _processDetect(&scanIdMain, &_scanResultBinary, _pDevice, parentId, XBinary::FT_BINARY, pScanOptions, !bIsCOM, pPdStruct);

        pScanResult->listRecords.append(_scanResultBinary.listRecords);
        pScanResult->listErrors.append(_scanResultBinary.listErrors);
        pScanResult->listDebugRecords.append(_scanResultBinary.listDebugRecords);

        if (bIsCOM) {
            pScanResult->listRecords.append(_scanResultCOM.listRecords);
            pScanResult->listErrors.append(_scanResultCOM.listErrors);
            pScanResult->listDebugRecords.append(_scanResultCOM.listDebugRecords);
        }

        pScanResult->ftInit = XBinary::FT_BINARY;
    }

    if (!progressAlive()) return;
    if (!(pScanOptions->bCollection)) {
        if (pScanOptions->bIsArchivesScan) {
            qint32 nLimit = 1000;

            if (pScanOptions->bIsAggressiveScan) {
                nLimit = 100000;
            }

            bool bScanableArchive = false;

            if (stFT.contains(XBinary::FT_ZIP) || stFT.contains(XBinary::FT_7Z) || stFT.contains(XBinary::FT_RAR) || stFT.contains(XBinary::FT_CAB) ||
                stFT.contains(XBinary::FT_ISO9660) || stFT.contains(XBinary::FT_FAT) || stFT.contains(XBinary::FT_MSA)) {
                bScanableArchive = true;
            }

            if (bScanableArchive) {
                XBinary::FT _fileType = XBinary::_getPrefFileType(&stFT);

                XBinary *pArchive = XFormats::createClass(_fileType, _pDevice, false, -1);

                XBinary::UNPACK_STATE state = {};
                QMap<XBinary::UNPACK_PROP, QVariant> mapProperties;

                if (pArchive->initUnpack(&state, mapProperties, pPdStruct)) {
                    qint32 nFreeIndex = XBinary::getFreeIndex(pPdStruct);
                    XBinary::setPdStructInit(pPdStruct, nFreeIndex, state.nNumberOfRecords);

                    qint32 nCurrentIndex = 0;
                    for (qint32 i = 0; (i < 100000) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
                        XBinary::ARCHIVERECORD archiveRecord = pArchive->infoCurrent(&state, pPdStruct);

                        QIODevice *pArchiveRecord =
                            XBinary::createFileBuffer(archiveRecord.mapProperties.value(XBinary::FPART_PROP_UNCOMPRESSEDSIZE).toLongLong(), pPdStruct);

                        if (pArchiveRecord) {
                            if (pArchive->unpackCurrent(&state, pArchiveRecord, pPdStruct)) {
                                bool bScan = pScanOptions->bIsAggressiveScan;

                                if (!bScan) {
                                    QSet<XBinary::FT> _stFT = XFormats::getFileTypes(pArchiveRecord, 0, -1, XBinary::FT_FLAG_FORMATS, pPdStruct);
                                    bScan = isScanable(_stFT);
                                }

                                if (bScan) {
                                    QString sOriginalName = archiveRecord.mapProperties.value(XBinary::FPART_PROP_ORIGINALNAME).toString();
                                    const qint32 nNameEnd = (qint32)sOriginalName.indexOf(QChar(0));

                                    if (nNameEnd != -1) {
                                        // A NUL in a damaged name would cut the whole text output there
                                        sOriginalName.truncate(nNameEnd);
                                    }

                                    XBinary::setPdStructStatus(pPdStruct, nFreeIndex, sOriginalName);

                                    pArchiveRecord->setProperty("FileName", XBinary::getDeviceDirectory(_pDevice) + QDir::separator() +
                                                                                XBinary::getDeviceFileBaseName(_pDevice) + "_ARCHIVE_RECORD_" + sOriginalName);

                                    XScanEngine::SCANID scanIdSub = scanIdMain;
                                    scanIdSub.filePart = XBinary::FILEPART_STREAM;
                                    scanIdSub.nOffset = archiveRecord.nStreamOffset;
                                    scanIdSub.nSize = archiveRecord.nStreamSize;

                                    if (XBinary::isArchiveStreamNoExtent(archiveRecord.nStreamOffset, archiveRecord.nStreamSize)) {
                                        // A member assembled by its reader (scattered clusters, a decoded stream) has no
                                        // extent in the container: show its unpacked size from the start.
                                        scanIdSub.nOffset = 0;
                                        scanIdSub.nSize = archiveRecord.mapProperties.value(XBinary::FPART_PROP_UNCOMPRESSEDSIZE).toLongLong();
                                    }
                                    scanIdSub.sOriginalName = sOriginalName;
                                    scanIdSub.sInfo = XBinary::getHandleMethods(archiveRecord.mapProperties);

                                    XScanEngine::SCAN_OPTIONS _options = *pScanOptions;
                                    _options.fileType = XBinary::FT_UNKNOWN;

                                    SCAN_RESULT scanResultArchiveRecord = {};

                                    scanProcess(pArchiveRecord, &scanResultArchiveRecord, scanIdSub, &_options, false, pPdStruct);

                                    pScanResult->listRecords.append(scanResultArchiveRecord.listRecords);
                                    pScanResult->listErrors.append(scanResultArchiveRecord.listErrors);
                                    pScanResult->listDebugRecords.append(scanResultArchiveRecord.listDebugRecords);

                                    nCurrentIndex++;
                                }
                            }
                        }

                        XBinary::freeFileBuffer(&pArchiveRecord);

                        if (!progressAlive() || nCurrentIndex > nLimit) {
                            break;
                        }

                        if (!pArchive->moveToNext(&state, pPdStruct)) {
                            break;
                        }

                        if (pPdStruct && !XBinary::setPdStructCurrentIncrementChecked(pPdStruct, nFreeIndex, lifetime)) break;
                    }

                    pArchive->finishUnpack(&state, progressAlive() ? pPdStruct : nullptr);

                    XBinary::setPdStructFinishedChecked(pPdStruct, nFreeIndex, lifetime);
                }

                if (pArchive) {
                    delete pArchive;
                }
            }
        }

        if (!progressAlive()) return;
        QList<XBinary::FPART> listFileParts;

        if (pScanOptions->bIsResourcesScan || pScanOptions->bIsRecursiveScan) {
            listFileParts.append(XFormats::getFileParts(pScanResult->ftInit, _pDevice, XBinary::FILEPART_RESOURCE, 10000, false, -1, pPdStruct));
        }

        if (pScanOptions->bIsOverlayScan || pScanOptions->bIsRecursiveScan) {
            listFileParts.append(XFormats::getFileParts(pScanResult->ftInit, _pDevice, XBinary::FILEPART_OVERLAY, 1, false, -1, pPdStruct));
        }

        qint32 nNumberOfFileParts = listFileParts.count();

        if (nNumberOfFileParts > 0) {
            qint32 nFreeIndex = XBinary::getFreeIndex(pPdStruct);
            XBinary::setPdStructInit(pPdStruct, nFreeIndex, nNumberOfFileParts);

            qint32 nLimit = 20;
            if (pScanOptions->bIsAggressiveScan) {
                nLimit = 2000;
            }

            qint32 nCurrentIndex = 0;
            for (qint32 i = 0; i < nNumberOfFileParts; i++) {
                XBinary::FPART filePart = listFileParts.at(i);

                if (XBinary::isOffsetAndSizeValid(_pDevice, filePart.nFileOffset, filePart.nFileSize)) {
                    SubDevice subDevice(_pDevice, filePart.nFileOffset, filePart.nFileSize);
                    subDevice.setProperty("IsFilePartRecord", true);

                    if (subDevice.open(QIODevice::ReadOnly)) {
                        bool bScan = (filePart.filePart == XBinary::FILEPART_OVERLAY);

                        if (!bScan) {
                            if (nCurrentIndex <= nLimit) {
                                if ((filePart.filePart == XBinary::FILEPART_RESOURCE)) {
                                    bScan = pScanOptions->bIsAggressiveScan;

                                    if (!bScan) {
                                        QSet<XBinary::FT> _stFT = XFormats::getFileTypes(&subDevice, 0, -1, XBinary::FT_FLAG_FORMATS, pPdStruct);
                                        bScan = isScanable(_stFT);
                                    }
                                }
                            }
                        }

                        if (bScan) {
                            subDevice.setProperty("FileName", XBinary::getDeviceDirectory(_pDevice) + QDir::separator() + XBinary::getDeviceFileBaseName(_pDevice) + "_" +
                                                                  XBinary::recordFilePartIdToFtString(filePart.filePart));

                            XScanEngine::SCANID scanIdSub = scanIdMain;
                            scanIdSub.filePart = filePart.filePart;
                            scanIdSub.nOffset = filePart.nFileOffset;
                            scanIdSub.nSize = filePart.nFileSize;

                            XScanEngine::SCAN_OPTIONS _options = *pScanOptions;
                            _options.fileType = XBinary::FT_UNKNOWN;

                            if (filePart.filePart == XBinary::FILEPART_RESOURCE) {
                                _options.sScanID = filePart.mapProperties.value(XBinary::FPART_PROP_RESOURCEID).toString();
                            }

                            SCAN_RESULT scanResultFilePart = {};

                            scanProcess(&subDevice, &scanResultFilePart, scanIdSub, &_options, false, pPdStruct);

                            pScanResult->listRecords.append(scanResultFilePart.listRecords);
                            pScanResult->listErrors.append(scanResultFilePart.listErrors);
                            pScanResult->listDebugRecords.append(scanResultFilePart.listDebugRecords);

                            subDevice.close();

                            nCurrentIndex++;
                        }
                    }
                }

                if (!progressAlive() || (pPdStruct && !XBinary::setPdStructCurrentIncrementChecked(pPdStruct, nFreeIndex, lifetime))) return;
            }

            XBinary::setPdStructFinishedChecked(pPdStruct, nFreeIndex, lifetime);
        }
    }

    QString sLastError = XBinary::getPdStructErrorString(pPdStruct);

    if (sLastError != "") {
        ERROR_RECORD errorRecord = {};
        errorRecord.sScript = tr("Last error");
        errorRecord.sErrorString = sLastError;

        pScanResult->listErrors.append(errorRecord);

        XBinary::clearPdStructErrorString(pPdStruct);
    }

    QString sLastInfo = XBinary::getPdStructInfoString(pPdStruct);

    if (sLastInfo != "") {
        XBinary::clearPdStructInfoString(pPdStruct);
    }

    if (bInit) pScanResult->nScanTime = scanTimer.elapsed();

    if (pScanOptions->bCollection) {
        QString sFileName = XBinary::getDeviceFileName(_pDevice);
        QString sCopyDirectory;
        QString sCatalogDirectory;
        XScanEngine::SCAN_RESULT collectionScanResult = *pScanResult;
        collectionScanResult.listRecords.clear();

        qint32 nNumberOfDetects = pScanResult->listRecords.count();

        for (int i = 0; i < nNumberOfDetects; i++) {
            const XScanEngine::SCANSTRUCT &scanStruct = pScanResult->listRecords.at(i);

            if (isCollectionRecordAllowed(pScanOptions, scanStruct)) {
                collectionScanResult.listRecords.append(scanStruct);
            }
        }

        // An empty result directory would make every path below start at the separator, i.e.
        // the root of the current drive. XScanEngineProcess already defaults to "collection".
        QString sResultDirectory = pScanOptions->sCollectionResultDirectory;

        if (sResultDirectory.isEmpty()) {
            sResultDirectory = "collection";
        }

        if (!XBinary::isDirectoryExists(sResultDirectory)) {
            XBinary::createDirectory(sResultDirectory);
        }

        if (pScanOptions->bCollectionCopyFiles) {
            sCopyDirectory = sResultDirectory + QDir::separator() + "files";
            if (!XBinary::isDirectoryExists(sCopyDirectory)) {
                XBinary::createDirectory(sCopyDirectory);
            }
        }

        if (pScanOptions->bCollectionCreateCatalog) {
            sCatalogDirectory = sResultDirectory + QDir::separator() + "catalog";
            if (!XBinary::isDirectoryExists(sCatalogDirectory)) {
                XBinary::createDirectory(sCatalogDirectory);
            }
        }

        if (pScanOptions->bCollectionLog) {
            QString sLogFile = sResultDirectory + QDir::separator() + "info.log";
            XBinary::appendToFile(sLogFile, sFileName.toUtf8());
            XBinary::appendToFile(sLogFile, "Original");
            XBinary::appendToFile(sLogFile, createResultString(pScanOptions, *pScanResult).toUtf8());
            XBinary::appendToFile(sLogFile, "Filtered");
            XBinary::appendToFile(sLogFile, createResultString(pScanOptions, collectionScanResult).toUtf8());
        }

        if (pScanResult->listErrors.count()) {
            QString sLogFile = sResultDirectory + QDir::separator() + "error.log";
            QString sErrors = getErrorsString(pScanResult);
            XBinary::appendToFile(sLogFile, sFileName.toUtf8());
            XBinary::appendToFile(sLogFile, sErrors.toUtf8());
        }

        nNumberOfDetects = collectionScanResult.listRecords.count();

        if (nNumberOfDetects == 0 && pScanOptions->bCollectionUnknown) {
            SCANSTRUCT unknownStruct = {};
            unknownStruct.id = XScanEngine::createResultId(_pDevice, parentId, pScanResult->ftInit);
            collectionScanResult.listRecords.append(unknownStruct);
            nNumberOfDetects = 1;
        }

        bool bFirstCopied = false;

        for (int i = 0; i < nNumberOfDetects; i++) {
            const XScanEngine::SCANSTRUCT &scanStruct = collectionScanResult.listRecords.at(i);

            if (pScanOptions->bCollectionCopyFiles && !(pScanOptions->bCollectionCopyMoveToFirst && bFirstCopied)) {
                QString sPath = sCopyDirectory + QDir::separator() + convertPath(_pDevice, scanStruct, pScanOptions->sCollectionCopyFormat, pPdStruct);
                QString sDirPath = QFileInfo(sPath).absolutePath();

                if (sDirPath != "") {
                    if (!XBinary::isDirectoryExists(sDirPath)) {
                        XBinary::createDirectory(sDirPath);
                    }
                }

                if (_pDevice->property("IsFilePartRecord").toBool() || _pDevice->property("IsArchiveRecord").toBool()) {
                    // In-memory records bypass the deferred file handler. Apply
                    // the collection's no-replacement rule here too.
                    const QFileInfo destination(sPath);
                    if (destination.exists() || destination.isSymLink() || !XBinary::dumpToFile(sPath, _pDevice, pPdStruct)) {
                        emit errorMessage(QString("%1: %2").arg(tr("Cannot copy file"), sPath));
                    }
                } else if (pScanOptions->bCollectionCopyMoveToFirst) {
                    XHandler::addRecord_Move(&pScanResult->listHandlers, sFileName, sPath);
                } else {
                    XHandler::addRecord_Copy(&pScanResult->listHandlers, sFileName, sPath);
                }

                bFirstCopied = true;
            }

            if (pScanOptions->bCollectionCreateCatalog) {
                QString sPath = sCatalogDirectory + QDir::separator() + convertPath(_pDevice, scanStruct, pScanOptions->sCollectionCatalogFormat, pPdStruct);
                QString sDirPath = QFileInfo(sPath).absolutePath();

                if (sDirPath != "") {
                    if (!XBinary::isDirectoryExists(sDirPath)) {
                        XBinary::createDirectory(sDirPath);
                    }
                }

                XBinary::appendToFile(sPath, sFileName.toUtf8());
            }
        }
    }
}

QString XScanEngine::convertPath(QIODevice *pDevice, const XScanEngine::SCANSTRUCT &scanStruct, const QString &sString, XBinary::PDSTRUCT *pPdStruct)
{
    QString sResult = sString;

    sResult = sResult.replace("/", QDir::separator());
    sResult = sResult.replace("\\", QDir::separator());

    if (sResult.contains("{ft}")) {
        sResult = sResult.replace("{ft}", XBinary::convertFileNameSymbols(XBinary::fileTypeIdToString(scanStruct.id.fileType), "_"));
    }

    if (sResult.contains("{arch}")) {
        QString sArch;

        if (pDevice) {
            XBinary::FILEFORMATINFO fileFormatInfo = XFormats::getFileFormatInfo(scanStruct.id.fileType, pDevice, false, -1, pPdStruct);
            sArch = fileFormatInfo.sArch;
        }

        sResult = sResult.replace("{arch}", XBinary::convertFileNameSymbols(sArch, "_"));
    }

    if (sResult.contains("{type}")) {
        sResult = sResult.replace("{type}", XBinary::convertFileNameSymbols(scanStruct.sType, "_"));
    }

    if (sResult.contains("{name}")) {
        sResult = sResult.replace("{name}", XBinary::convertFileNameSymbols(scanStruct.sName, "_"));
    }

    if (sResult.contains("{version}")) {
        sResult = sResult.replace("{version}", XBinary::convertFileNameSymbols(scanStruct.sVersion, "_"));
    }

    if (sResult.contains("{info}")) {
        sResult = sResult.replace("{info}", XBinary::convertFileNameSymbols(scanStruct.sInfo, "_"));
    }

    if (sResult.contains("{md5}")) {
        QString sMd5;

        if (pDevice) {
            sMd5 = XBinary::getHash(XBinary::HASH_MD5, pDevice, pPdStruct);
        }

        sResult = sResult.replace("{md5}", XBinary::convertFileNameSymbols(sMd5, "_"));
    }

    bool bOriginalName = sResult.contains("{original_filename}");
    bool bOriginalBasename = sResult.contains("{original_filebasename}");
    bool bOriginalExtension = sResult.contains("{original_fileextension}");

    if (bOriginalName || bOriginalBasename || bOriginalExtension) {
        QString sOriginalFileName = XBinary::getDeviceFileName(pDevice);

        if (bOriginalName) {
            QString sName = QFileInfo(sOriginalFileName).fileName();
            sResult = sResult.replace("{original_filename}", XBinary::convertFileNameSymbols(sName, "_"));
        }

        if (bOriginalBasename) {
            QString sBaseName = QFileInfo(sOriginalFileName).completeBaseName();
            sResult = sResult.replace("{original_filebasename}", XBinary::convertFileNameSymbols(sBaseName, "_"));
        }

        if (bOriginalExtension) {
            QString sExtension = QFileInfo(sOriginalFileName).completeSuffix();
            sResult = sResult.replace("{original_fileextension}", XBinary::convertFileNameSymbols(sExtension, "_"));
        }
    }

    return sResult;
}

QString XScanEngine::getAvailablePathVariables()
{
    QString sResult;

    sResult += "{ft} - " + tr("File type") + "\n";
    sResult += "{arch} - " + tr("Architecture") + "\n";
    sResult += "{type} - " + tr("Type") + "\n";
    sResult += "{name} - " + tr("Name") + "\n";
    sResult += "{version} - " + tr("Version") + "\n";
    sResult += "{info} - " + tr("Info") + "\n";
    sResult += "{md5} - " + tr("MD5") + "\n";
    sResult += "{original_filename} - " + tr("Original file name") + "\n";
    sResult += "{original_filebasename} - " + tr("Original file base name") + "\n";
    sResult += "{original_fileextension} - " + tr("Original file extension") + "\n";

    return sResult;
}

QMap<quint64, QString> XScanEngine::getScanFlags()
{
    QMap<quint64, QString> mapResult;

    mapResult.insert(SF_RECURSIVESCAN, tr("Recursive scan"));
    mapResult.insert(SF_OVERLAYSCAN, tr("Overlay scan"));
    mapResult.insert(SF_RESOURCESSCAN, tr("Resource scan"));
    mapResult.insert(SF_ARCHIVESSCAN, tr("Archive scan"));
    mapResult.insert(SF_FIRSTWRAPPERONLY, tr("First Wrapper Only"));
    mapResult.insert(SF_DEEPSCAN, tr("Deep scan"));
    mapResult.insert(SF_HEURISTICSCAN, tr("Heuristic scan"));
#ifdef QT_DEBUG
    mapResult.insert(SF_AGGRESSIVESCAN, tr("Aggressive scan"));
#endif
    mapResult.insert(SF_VERBOSE, tr("Verbose"));
    mapResult.insert(SF_ALLTYPESSCAN, tr("All types"));

    return mapResult;
}

quint64 XScanEngine::getScanFlags(SCAN_OPTIONS *pScanOptions)
{
    quint64 nResult = 0;

    if (pScanOptions->bIsRecursiveScan) {
        nResult |= SF_RECURSIVESCAN;
    }

    if (pScanOptions->bIsOverlayScan) {
        nResult |= SF_OVERLAYSCAN;
    }

    if (pScanOptions->bIsResourcesScan) {
        nResult |= SF_RESOURCESSCAN;
    }

    if (pScanOptions->bIsArchivesScan) {
        nResult |= SF_ARCHIVESSCAN;
    }

    if (pScanOptions->bIsDeepScan) {
        nResult |= SF_DEEPSCAN;
    }

    if (pScanOptions->bIsHeuristicScan) {
        nResult |= SF_HEURISTICSCAN;
    }

    if (pScanOptions->bIsFirstWrapperScan) {
        nResult |= SF_FIRSTWRAPPERONLY;
    }

    if (pScanOptions->bIsAggressiveScan) {
        nResult |= SF_AGGRESSIVESCAN;
    }

    if (pScanOptions->bIsVerbose) {
        nResult |= SF_VERBOSE;
    }

    if (pScanOptions->bIsAllTypesScan) {
        nResult |= SF_ALLTYPESSCAN;
    }

    if (pScanOptions->bResultAsJSON) {
        nResult |= SF_RESULTASJSON;
    }

    if (pScanOptions->bResultAsXML) {
        nResult |= SF_RESULTASXML;
    }

    if (pScanOptions->bResultAsCSV) {
        nResult |= SF_RESULTASCSV;
    }

    if (pScanOptions->bUseCache) {
        nResult |= SF_USECACHE;
    }

    if (pScanOptions->bIsSort) {
        nResult |= SF_SORT;
    }

    if (pScanOptions->bHideUnknown) {
        nResult |= SF_HIDEUNKNOWN;
    }

    if (pScanOptions->bFormatResult) {
        nResult |= SF_FORMATRESULT;
    }

    return nResult;
}

void XScanEngine::setScanFlags(SCAN_OPTIONS *pScanOptions, quint64 nFlags)
{
    pScanOptions->bIsRecursiveScan = nFlags & SF_RECURSIVESCAN;
    pScanOptions->bIsOverlayScan = nFlags & SF_OVERLAYSCAN;
    pScanOptions->bIsResourcesScan = nFlags & SF_RESOURCESSCAN;
    pScanOptions->bIsArchivesScan = nFlags & SF_ARCHIVESSCAN;
    pScanOptions->bIsDeepScan = nFlags & SF_DEEPSCAN;
    pScanOptions->bIsHeuristicScan = nFlags & SF_HEURISTICSCAN;
    pScanOptions->bIsFirstWrapperScan = nFlags & SF_FIRSTWRAPPERONLY;
    pScanOptions->bIsAggressiveScan = nFlags & SF_AGGRESSIVESCAN;
    pScanOptions->bIsVerbose = nFlags & SF_VERBOSE;
    pScanOptions->bIsAllTypesScan = nFlags & SF_ALLTYPESSCAN;
    pScanOptions->bResultAsJSON = nFlags & SF_RESULTASJSON;
    pScanOptions->bResultAsXML = nFlags & SF_RESULTASXML;
    pScanOptions->bResultAsCSV = nFlags & SF_RESULTASCSV;
    pScanOptions->bUseCache = nFlags & SF_USECACHE;
    pScanOptions->bIsSort = nFlags & SF_SORT;
    pScanOptions->bHideUnknown = nFlags & SF_HIDEUNKNOWN;
    pScanOptions->bFormatResult = nFlags & SF_FORMATRESULT;
}

quint64 XScanEngine::getScanFlagsFromGlobalOptions(XOptions *pGlobalOptions)
{
    quint64 nResult = 0;

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_RECURSIVE).toBool()) {
        nResult |= SF_RECURSIVESCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_OVERLAY).toBool()) {
        nResult |= SF_OVERLAYSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_RESOURCES).toBool()) {
        nResult |= SF_RESOURCESSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_ARCHIVES).toBool()) {
        nResult |= SF_ARCHIVESSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_DEEP).toBool()) {
        nResult |= SF_DEEPSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_HEURISTIC).toBool()) {
        nResult |= SF_HEURISTICSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_AGGRESSIVE).toBool()) {
        nResult |= SF_AGGRESSIVESCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_VERBOSE).toBool()) {
        nResult |= SF_VERBOSE;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_ALLTYPES).toBool()) {
        nResult |= SF_ALLTYPESSCAN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FLAG_FIRSTWRAPPERONLY).toBool()) {
        nResult |= SF_FIRSTWRAPPERONLY;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_USECACHE).toBool()) {
        nResult |= SF_USECACHE;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_SORT).toBool()) {
        nResult |= SF_SORT;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_HIDEUNKNOWN).toBool()) {
        nResult |= SF_HIDEUNKNOWN;
    }

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_FORMATRESULT).toBool()) {
        nResult |= SF_FORMATRESULT;
    }

    return nResult;
}

void XScanEngine::addScanFlagIDs(XOptions *pGlobalOptions)
{
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_RECURSIVE, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_OVERLAY, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_RESOURCES, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_ARCHIVES, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_DEEP, true);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_HEURISTIC, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_AGGRESSIVE, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_VERBOSE, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_ALLTYPES, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FLAG_FIRSTWRAPPERONLY, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_USECACHE, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_SORT, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_HIDEUNKNOWN, false);
    pGlobalOptions->addID(XOptions::ID_SCAN_FORMATRESULT, false);
}

void XScanEngine::setScanFlagsToGlobalOptions(XOptions *pGlobalOptions, quint64 nFlags)
{
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_RECURSIVE, (bool)(nFlags & SF_RECURSIVESCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_OVERLAY, (bool)(nFlags & SF_OVERLAYSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_RESOURCES, (bool)(nFlags & SF_RESOURCESSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_ARCHIVES, (bool)(nFlags & SF_ARCHIVESSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_DEEP, (bool)(nFlags & SF_DEEPSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_HEURISTIC, (bool)(nFlags & SF_HEURISTICSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_AGGRESSIVE, (bool)(nFlags & SF_AGGRESSIVESCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_VERBOSE, (bool)(nFlags & SF_VERBOSE));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_ALLTYPES, (bool)(nFlags & SF_ALLTYPESSCAN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FLAG_FIRSTWRAPPERONLY, (bool)(nFlags & SF_FIRSTWRAPPERONLY));
    pGlobalOptions->setValue(XOptions::ID_SCAN_USECACHE, (bool)(nFlags & SF_USECACHE));
    pGlobalOptions->setValue(XOptions::ID_SCAN_SORT, (bool)(nFlags & SF_SORT));
    pGlobalOptions->setValue(XOptions::ID_SCAN_HIDEUNKNOWN, (bool)(nFlags & SF_HIDEUNKNOWN));
    pGlobalOptions->setValue(XOptions::ID_SCAN_FORMATRESULT, (bool)(nFlags & SF_FORMATRESULT));
}

QString XScanEngine::getJsonFromFlags(quint64 nFlags)
{
    QJsonObject jsonObject;

    jsonObject["recursiveScan"] = (bool)(nFlags & SF_RECURSIVESCAN);
    jsonObject["overlayScan"] = (bool)(nFlags & SF_OVERLAYSCAN);
    jsonObject["resourcesScan"] = (bool)(nFlags & SF_RESOURCESSCAN);
    jsonObject["archivesScan"] = (bool)(nFlags & SF_ARCHIVESSCAN);
    jsonObject["deepScan"] = (bool)(nFlags & SF_DEEPSCAN);
    jsonObject["heuristicScan"] = (bool)(nFlags & SF_HEURISTICSCAN);
    jsonObject["firstWrapperOnly"] = (bool)(nFlags & SF_FIRSTWRAPPERONLY);
    jsonObject["aggressiveScan"] = (bool)(nFlags & SF_AGGRESSIVESCAN);
    jsonObject["verbose"] = (bool)(nFlags & SF_VERBOSE);
    jsonObject["allTypesScan"] = (bool)(nFlags & SF_ALLTYPESSCAN);
    jsonObject["resultAsJSON"] = (bool)(nFlags & SF_RESULTASJSON);
    jsonObject["resultAsXML"] = (bool)(nFlags & SF_RESULTASXML);
    jsonObject["resultAsCSV"] = (bool)(nFlags & SF_RESULTASCSV);
    jsonObject["useCache"] = (bool)(nFlags & SF_USECACHE);
    jsonObject["sort"] = (bool)(nFlags & SF_SORT);
    jsonObject["hideUnknown"] = (bool)(nFlags & SF_HIDEUNKNOWN);
    jsonObject["formatResult"] = (bool)(nFlags & SF_FORMATRESULT);

    QJsonDocument jsonDocument(jsonObject);
    QString sResult = QString(jsonDocument.toJson(QJsonDocument::Compact));

    return sResult;
}

quint64 XScanEngine::getFlagsFromJson(const QString &sJson)
{
    quint64 nResult = 0;

    QJsonDocument jsonDocument = QJsonDocument::fromJson(sJson.toUtf8());

    if (!jsonDocument.isNull() && jsonDocument.isObject()) {
        QJsonObject jsonObject = jsonDocument.object();

        if (jsonObject.value("recursiveScan").toBool()) {
            nResult |= SF_RECURSIVESCAN;
        }

        if (jsonObject.value("overlayScan").toBool()) {
            nResult |= SF_OVERLAYSCAN;
        }

        if (jsonObject.value("resourcesScan").toBool()) {
            nResult |= SF_RESOURCESSCAN;
        }

        if (jsonObject.value("archivesScan").toBool()) {
            nResult |= SF_ARCHIVESSCAN;
        }

        if (jsonObject.value("deepScan").toBool()) {
            nResult |= SF_DEEPSCAN;
        }

        if (jsonObject.value("heuristicScan").toBool()) {
            nResult |= SF_HEURISTICSCAN;
        }

        if (jsonObject.value("firstWrapperOnly").toBool()) {
            nResult |= SF_FIRSTWRAPPERONLY;
        }

        if (jsonObject.value("aggressiveScan").toBool()) {
            nResult |= SF_AGGRESSIVESCAN;
        }

        if (jsonObject.value("verbose").toBool()) {
            nResult |= SF_VERBOSE;
        }

        if (jsonObject.value("allTypesScan").toBool()) {
            nResult |= SF_ALLTYPESSCAN;
        }

        if (jsonObject.value("resultAsJSON").toBool()) {
            nResult |= SF_RESULTASJSON;
        }

        if (jsonObject.value("resultAsXML").toBool()) {
            nResult |= SF_RESULTASXML;
        }

        if (jsonObject.value("resultAsCSV").toBool()) {
            nResult |= SF_RESULTASCSV;
        }

        if (jsonObject.value("useCache").toBool()) {
            nResult |= SF_USECACHE;
        }

        if (jsonObject.value("sort").toBool()) {
            nResult |= SF_SORT;
        }

        if (jsonObject.value("hideUnknown").toBool()) {
            nResult |= SF_HIDEUNKNOWN;
        }

        if (jsonObject.value("formatResult").toBool()) {
            nResult |= SF_FORMATRESULT;
        }
    }

    return nResult;
}

QString XScanEngine::scanResultToJson(const SCAN_RESULT &scanResult)
{
    QJsonObject jsonObject;

    QJsonArray recordsArray;
    qint32 nNumberOfRecords = scanResult.listRecords.count();

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const SCANSTRUCT &record = scanResult.listRecords.at(i);
        QJsonObject recordObject;

        recordObject["fileType"] = XBinary::fileTypeIdToString(record.id.fileType);
        recordObject["filePart"] = XBinary::recordFilePartIdToString(record.id.filePart);
        recordObject["type"] = recordTypeIdToString(record.type);
        recordObject["name"] = recordNameIdToString(record.name);
        recordObject["type"] = record.sType;
        recordObject["name"] = record.sName;
        recordObject["version"] = record.sVersion;
        recordObject["info"] = record.sInfo;

        recordsArray.append(recordObject);
    }

    jsonObject["records"] = recordsArray;

    QJsonArray errorsArray;
    qint32 nNumberOfErrors = scanResult.listErrors.count();

    if (nNumberOfErrors) {
        for (qint32 i = 0; i < nNumberOfErrors; i++) {
            const ERROR_RECORD &error = scanResult.listErrors.at(i);
            QJsonObject errorObject;
            errorObject["script"] = error.sScript;
            errorObject["errorString"] = error.sErrorString;
            errorsArray.append(errorObject);
        }
        jsonObject["errors"] = errorsArray;
    }

    QJsonDocument jsonDocument(jsonObject);
    QString sResult = QString(jsonDocument.toJson(QJsonDocument::Compact));

    return sResult;
}

QString XScanEngine::scanResultToXml(const SCAN_RESULT &scanResult)
{
    QString sResult;
    QXmlStreamWriter xml(&sResult);
    xml.setAutoFormatting(true);
    xml.writeStartDocument();
    xml.writeStartElement("result");

    xml.writeStartElement("records");
    qint32 nNumberOfRecords = scanResult.listRecords.count();
    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        const SCANSTRUCT &record = scanResult.listRecords.at(i);
        xml.writeStartElement("record");
        xml.writeAttribute("filePart", XBinary::recordFilePartIdToString(record.id.filePart));
        xml.writeAttribute("fileType", XBinary::fileTypeIdToString(record.id.fileType));
        xml.writeAttribute("type", record.sType);
        xml.writeAttribute("name", record.sName);
        xml.writeAttribute("version", record.sVersion);
        xml.writeAttribute("info", record.sInfo);
        xml.writeEndElement();
    }
    xml.writeEndElement();  // records

    qint32 nNumberOfErrors = scanResult.listErrors.count();
    if (nNumberOfErrors) {
        xml.writeStartElement("errors");
        for (qint32 i = 0; i < nNumberOfErrors; i++) {
            const ERROR_RECORD &error = scanResult.listErrors.at(i);
            xml.writeStartElement("error");
            xml.writeAttribute("script", error.sScript);
            xml.writeAttribute("errorString", error.sErrorString);
            xml.writeEndElement();
        }
        xml.writeEndElement();  // errors
    }

    xml.writeEndElement();  // result
    xml.writeEndDocument();

    return sResult;
}

XScanEngine::SCAN_OPTIONS XScanEngine::getDefaultOptions(quint64 nFlags)
{
    XScanEngine::SCAN_OPTIONS result = {};

    result.bShowType = true;
    result.bShowVersion = true;
    result.bShowInfo = true;
    // result.nBufferSize = 2 * 1024 * 1024;

    setScanFlags(&result, nFlags);

    return result;
}

XScanEngine::TAG_FILTER XScanEngine::createTagFilter(const SCAN_OPTIONS *pScanOptions)
{
    TAG_FILTER result;

    if (pScanOptions == nullptr) {
        return result;
    }

    appendTagFilter(pScanOptions->sIncludeTags, &result.stIncludeTags);
    appendTagFilter(pScanOptions->sExcludeTags, &result.stExcludeTags);

    return result;
}

bool XScanEngine::isSignatureTagAllowed(const SIGNATURE_RECORD &signatureRecord, const TAG_FILTER &tagFilter)
{
    if (tagFilter.stIncludeTags.isEmpty() && tagFilter.stExcludeTags.isEmpty()) {
        return true;
    }

    bool bIncluded = tagFilter.stIncludeTags.isEmpty();

    for (qint32 i = 0; i < signatureRecord.listTags.count(); i++) {
        const QString sTag = signatureRecord.listTags.at(i).toCaseFolded();

        // Exclusion has precedence when the same tag appears in both filters.
        if (tagFilter.stExcludeTags.contains(sTag)) {
            return false;
        }

        if (tagFilter.stIncludeTags.contains(sTag)) {
            bIncluded = true;
        }
    }

    // An untagged signature remains eligible unless an include filter exists.
    return bIncluded;
}

QMap<quint64, QString> XScanEngine::getDatabases()
{
    QMap<quint64, QString> mapResult;

    mapResult.insert(DATABASE_MAIN, tr("Main"));
    mapResult.insert(DATABASE_CUSTOM, tr("Custom"));

    return mapResult;
}

quint64 XScanEngine::getDatabases(SCAN_OPTIONS *pScanOptions)
{
    quint64 nResult = DATABASE_MAIN;

    if (pScanOptions->bUseCustomDatabase) {
        nResult |= DATABASE_CUSTOM;
    }

    return nResult;
}

void XScanEngine::setDatabases(SCAN_OPTIONS *pScanOptions, quint64 nDatabases)
{
    pScanOptions->bUseCustomDatabase = (nDatabases & DATABASE_CUSTOM);
}

quint64 XScanEngine::getDatabasesFromGlobalOptions(XOptions *pGlobalOptions)
{
    quint64 nResult = DATABASE_MAIN;

    if (pGlobalOptions->getValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED).toBool()) {
        nResult |= DATABASE_CUSTOM;
    }

    return nResult;
}

void XScanEngine::setDatabasesToGlobalOptions(XOptions *pGlobalOptions, quint64 nDatabases)
{
    pGlobalOptions->setValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED, nDatabases & DATABASE_CUSTOM);
}

QSet<XBinary::FT> XScanEngine::getFileTypesSupported()
{
    QSet<XBinary::FT> stResult;

    stResult.insert(XBinary::FT_BINARY);
    stResult.insert(XBinary::FT_COM);
    stResult.insert(XBinary::FT_ZIP);
    stResult.insert(XBinary::FT_JAR);
    stResult.insert(XBinary::FT_APK);
    stResult.insert(XBinary::FT_IPA);
    stResult.insert(XBinary::FT_NPM);
    stResult.insert(XBinary::FT_RAR);
    stResult.insert(XBinary::FT_ISO9660);
    stResult.insert(XBinary::FT_FAT);
    stResult.insert(XBinary::FT_MSA);
    stResult.insert(XBinary::FT_MSDOS);
    stResult.insert(XBinary::FT_NE);
    stResult.insert(XBinary::FT_LE);
    stResult.insert(XBinary::FT_LX);
    stResult.insert(XBinary::FT_PE32);
    stResult.insert(XBinary::FT_PE64);
    stResult.insert(XBinary::FT_CLI_ASSEMBLY);
    stResult.insert(XBinary::FT_ELF32);
    stResult.insert(XBinary::FT_ELF64);
    stResult.insert(XBinary::FT_MACHO32);
    stResult.insert(XBinary::FT_MACHO64);
    stResult.insert(XBinary::FT_MACHOFAT);
    stResult.insert(XBinary::FT_AMIGAHUNK);
    stResult.insert(XBinary::FT_ATARIST);
    stResult.insert(XBinary::FT_DOS16M);
    stResult.insert(XBinary::FT_DOS4G);
    stResult.insert(XBinary::FT_DEX);
    stResult.insert(XBinary::FT_JAVACLASS);
    stResult.insert(XBinary::FT_PYC);
    stResult.insert(XBinary::FT_PDF);
    stResult.insert(XBinary::FT_CFBF);
    stResult.insert(XBinary::FT_IMAGE);
    stResult.insert(XBinary::FT_JPEG);
    stResult.insert(XBinary::FT_PNG);

    return stResult;
}

QSet<XScanEngine::RECORD_TYPE> XScanEngine::getTypesSupported()
{
    QSet<RECORD_TYPE> stResult;

    for (qint32 i = RECORD_TYPE_UNKNOWN + 1; i < __RECORD_TYPE_SIZE; i++) {
        stResult.insert(static_cast<RECORD_TYPE>(i));
    }

    return stResult;
}

QString XScanEngine::getEngineName()
{
    return QString("XScanEngine");
}

XScanEngine::SCANENGINETYPE XScanEngine::getEngineType()
{
    return SCANENGINETYPE_UNKNOWN;
}

bool XScanEngine::isSignatureFileValid(const QString &sSignatureFilePath)
{
    Q_UNUSED(sSignatureFilePath)

    return true;
}

bool XScanEngine::isDatabaseUsing()
{
    return false;
}

QList<XScanEngine::SIGNATURE_RECORD> XScanEngine::getSignaturesFromData(const QString &sData, const QString &sSignatureFilePath, XBinary::FT fileType,
                                                                        XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(pPdStruct)

    QList<SIGNATURE_RECORD> listResult;

    SIGNATURE_RECORD record = {};
    record.fileType = fileType;
    record.sName = QFileInfo(sSignatureFilePath).fileName();
    record.sText = sData;
    record.sFilePath = sSignatureFilePath;

    listResult.append(record);

    return listResult;
}

void XScanEngine::_errorMessage(SCAN_OPTIONS *pOptions, const QString &sErrorMessage)
{
    Q_UNUSED(pOptions)
    // g_bIsErrorLogEnable = true;
    // g_bIsWarningLogEnable = false;
    // g_bIsInfoLogEnable = false;

    // if ((pOptions->bResultAsCSV) || (pOptions->bResultAsJSON) || (pOptions->bResultAsTSV) || (pOptions->bResultAsXML)) {
    //     g_bIsErrorLogEnable = false;
    //     g_bIsWarningLogEnable = false;
    //     g_bIsInfoLogEnable = false;
    // }

    // if (pOptions->bLogProfiling) {
    //     g_bIsInfoLogEnable = true;
    //     g_bIsWarningLogEnable = true;
    // }

    emit errorMessage(sErrorMessage);
}

void XScanEngine::_warningMessage(SCAN_OPTIONS *pOptions, const QString &sWarningMessage)
{
    Q_UNUSED(pOptions)
    emit errorMessage(sWarningMessage);
}

void XScanEngine::_infoMessage(SCAN_OPTIONS *pOptions, const QString &sInfoMessage)
{
    Q_UNUSED(pOptions)
    emit errorMessage(sInfoMessage);
}

QString XScanEngine::recordTypeIdToFtString(RECORD_TYPE _type)
{
    return XBinary::XCONVERT_idToFtString((quint32)_type, _TABLE_XScanEngine_RECORD_TYPE, sizeof(_TABLE_XScanEngine_RECORD_TYPE) / sizeof(XBinary::XCONVERT));
}

QString XScanEngine::recordTypeIdToString(RECORD_TYPE _type)
{
    return XBinary::XCONVERT_idToTransString((quint32)_type, _TABLE_XScanEngine_RECORD_TYPE, sizeof(_TABLE_XScanEngine_RECORD_TYPE) / sizeof(XBinary::XCONVERT));
}

QString XScanEngine::recordTypesToString(const QSet<RECORD_TYPE> &stTypes)
{
    QString sResult;

    qint32 nNumberOfRecords = sizeof(_TABLE_XScanEngine_RECORD_TYPE) / sizeof(XBinary::XCONVERT);

    for (qint32 i = 0; i < nNumberOfRecords; i++) {
        RECORD_TYPE recordType = (RECORD_TYPE)_TABLE_XScanEngine_RECORD_TYPE[i].nID;

        if (stTypes.contains(recordType)) {
            if (!sResult.isEmpty()) {
                sResult += QString("|");
            }

            sResult += recordTypeIdToString(recordType);
        }
    }

    return sResult;
}

QString XScanEngine::scanEngineTypeIdToString(qint32 nId)
{
    return XBinary::XCONVERT_idToTransString(nId, _TABLE_XScanEngine_SCANENGINETYPE, sizeof(_TABLE_XScanEngine_SCANENGINETYPE) / sizeof(XBinary::XCONVERT));
}

XScanEngine::RECORD_TYPE XScanEngine::ftStringToRecordTypeId(const QString &sType)
{
    QString _sType = sType.toUpper().remove(" ").remove("-");

    if (_sType.size() > 1) {
        if (_sType[0] == QChar('~')) {
            _sType.remove(0, 1);
        }
    }

    if (_sType.size() > 1) {
        if (_sType[0] == QChar('!')) {
            _sType.remove(0, 1);
        }
    }

    return (XScanEngine::RECORD_TYPE)XBinary::XCONVERT_ftStringToId(_sType, _TABLE_XScanEngine_RECORD_TYPE,
                                                                    sizeof(_TABLE_XScanEngine_RECORD_TYPE) / sizeof(XBinary::XCONVERT));
}

XScanEngine::RECORD_TYPE XScanEngine::recordTypeStringToId(const QString &sType)
{
    return ftStringToRecordTypeId(sType);
}

QString XScanEngine::recordNameIdToString(RECORD_NAME name)
{
    return XBinary::XIDSTRING_idToString((quint32)name, _TABLE_XScanEngine_RECORD_NAME, sizeof(_TABLE_XScanEngine_RECORD_NAME) / sizeof(XBinary::XIDSTRING));
}

XScanEngine::RECORD_NAME XScanEngine::recordNameStringToId(const QString &sName)
{
    QString _sName = sName.toUpper().remove(" ").remove("-");

    // Signatures use the product name as well as "Flex License Manager".
    if (_sName == QLatin1String("FLEXLM")) {
        return RECORD_NAME_FLEXLM;
    }

    return (XScanEngine::RECORD_NAME)XBinary::XIDSTRING_ftStringToId(_sName, _TABLE_XScanEngine_RECORD_NAME,
                                                                     sizeof(_TABLE_XScanEngine_RECORD_NAME) / sizeof(XBinary::XIDSTRING));
}

bool XScanEngine::isScanStructPresent(QList<XScanEngine::SCANSTRUCT> *pListScanStructs, XBinary::FT fileType, RECORD_TYPE type, RECORD_NAME name, const QString &sVersion,
                                      const QString &sInfo)
{
    bool bResult = false;

    if (pListScanStructs) {
        qint32 nNumberOfRecords = pListScanStructs->count();

        for (qint32 i = 0; i < nNumberOfRecords; i++) {
            const XScanEngine::SCANSTRUCT &ss = pListScanStructs->at(i);

            // Each argument is an OPTIONAL filter: an argument left at its "unknown"/empty default
            // is not compared. This lets callers query by fileType only, by name only, etc.
            // (Previously the fileType argument was ignored entirely - ss.id.fileType was never read -
            // and type/name/sVersion/sInfo had to match EXACTLY and simultaneously. No real detection
            // record ever has type==RECORD_TYPE_UNKNOWN && name==RECORD_NAME_UNKNOWN && sVersion=="" &&
            // sInfo=="" (only the synthetic "unknown" placeholder does), so a name-only query such as
            // (FT_UNKNOWN, RECORD_TYPE_UNKNOWN, RECORD_NAME_PNG) could never match its intended record -
            // additionally broken for formats that overwrite sInfo at runtime, e.g. PNG stores "WxH".)
            bool bMatch = true;

            if (fileType != XBinary::FT_UNKNOWN) {
                if (ss.id.fileType != fileType) {
                    bMatch = false;
                }
            }

            if (bMatch && (type != RECORD_TYPE_UNKNOWN)) {
                if (ss.type != type) {
                    bMatch = false;
                }
            }

            if (bMatch && (name != RECORD_NAME_UNKNOWN)) {
                if (ss.name != name) {
                    bMatch = false;
                }
            }

            if (bMatch && (!sVersion.isEmpty())) {
                if (ss.sVersion != sVersion) {
                    bMatch = false;
                }
            }

            if (bMatch && (!sInfo.isEmpty())) {
                if (ss.sInfo != sInfo) {
                    bMatch = false;
                }
            }

            if (bMatch) {
                bResult = true;
                break;
            }
        }
    }

    return bResult;
}

bool XScanEngine::compareJson(const QString &sJson1, const QString &sJson2)
{
    bool bResult = true;

    QJsonDocument jsonDoc1 = QJsonDocument::fromJson(sJson1.toUtf8());
    QJsonDocument jsonDoc2 = QJsonDocument::fromJson(sJson2.toUtf8());

    if (jsonDoc1.isNull() || !jsonDoc1.isObject()) {
        emit errorMessage("First JSON is invalid or not an object");
        return false;
    }

    if (jsonDoc2.isNull() || !jsonDoc2.isObject()) {
        emit errorMessage("Second JSON is invalid or not an object");
        return false;
    }

    QJsonObject jsonObject1 = jsonDoc1.object();
    QJsonObject jsonObject2 = jsonDoc2.object();

    // Check for errors in JSON1
    if (jsonObject1.contains("errors") && jsonObject1.value("errors").isArray()) {
        QJsonArray errorsArray1 = jsonObject1.value("errors").toArray();
        if (errorsArray1.count() > 0) {
            for (qint32 i = 0; i < errorsArray1.count(); i++) {
                QJsonObject errorObj = errorsArray1.at(i).toObject();
                QString sScript = errorObj.value("script").toString();
                QString sErrorString = errorObj.value("errorString").toString();
                emit errorMessage(QString("JSON1 Error in %1: %2").arg(sScript).arg(sErrorString));
            }
            bResult = false;
        }
    }

    // Check for errors in JSON2
    if (jsonObject2.contains("errors") && jsonObject2.value("errors").isArray()) {
        QJsonArray errorsArray2 = jsonObject2.value("errors").toArray();
        if (errorsArray2.count() > 0) {
            for (qint32 i = 0; i < errorsArray2.count(); i++) {
                QJsonObject errorObj = errorsArray2.at(i).toObject();
                QString sScript = errorObj.value("script").toString();
                QString sErrorString = errorObj.value("errorString").toString();
                emit errorMessage(QString("JSON2 Error in %1: %2").arg(sScript).arg(sErrorString));
            }
            bResult = false;
        }
    }

    // Compare records arrays
    QJsonArray recordsArray1;
    QJsonArray recordsArray2;

    if (jsonObject1.contains("records") && jsonObject1.value("records").isArray()) {
        recordsArray1 = jsonObject1.value("records").toArray();
    }

    if (jsonObject2.contains("records") && jsonObject2.value("records").isArray()) {
        recordsArray2 = jsonObject2.value("records").toArray();
    }

    qint32 nRecordsCount1 = recordsArray1.count();
    qint32 nRecordsCount2 = recordsArray2.count();

    if (nRecordsCount1 != nRecordsCount2) {
        emit errorMessage(QString("Records count mismatch: JSON1 has %1 records, JSON2 has %2 records").arg(nRecordsCount1).arg(nRecordsCount2));
        bResult = false;
    }

    // Compare each record
    qint32 nMinRecords = (nRecordsCount1 < nRecordsCount2) ? nRecordsCount1 : nRecordsCount2;

    for (qint32 i = 0; i < nMinRecords; i++) {
        QJsonObject record1 = recordsArray1.at(i).toObject();
        QJsonObject record2 = recordsArray2.at(i).toObject();

        QString sFileType1 = record1.value("fileType").toString();
        QString sFileType2 = record2.value("fileType").toString();
        if (sFileType1 != sFileType2) {
            emit errorMessage(QString("Record %1 fileType mismatch: '%2' vs '%3'").arg(i).arg(sFileType1).arg(sFileType2));
            bResult = false;
        }

        QString sFilePart1 = record1.value("filePart").toString();
        QString sFilePart2 = record2.value("filePart").toString();
        if (sFilePart1 != sFilePart2) {
            emit errorMessage(QString("Record %1 filePart mismatch: '%2' vs '%3'").arg(i).arg(sFilePart1).arg(sFilePart2));
            bResult = false;
        }

        QString sType1 = record1.value("type").toString();
        QString sType2 = record2.value("type").toString();
        if (sType1 != sType2) {
            emit errorMessage(QString("Record %1 type mismatch: '%2' vs '%3'").arg(i).arg(sType1).arg(sType2));
            bResult = false;
        }

        QString sName1 = record1.value("name").toString();
        QString sName2 = record2.value("name").toString();
        if (sName1 != sName2) {
            emit errorMessage(QString("Record %1 name mismatch: '%2' vs '%3'").arg(i).arg(sName1).arg(sName2));
            bResult = false;
        }

        QString sVersion1 = record1.value("version").toString();
        QString sVersion2 = record2.value("version").toString();
        if (sVersion1 != sVersion2) {
            emit errorMessage(QString("Record %1 version mismatch: '%2' vs '%3'").arg(i).arg(sVersion1).arg(sVersion2));
            bResult = false;
        }

        QString sInfo1 = record1.value("info").toString();
        QString sInfo2 = record2.value("info").toString();
        if (sInfo1 != sInfo2) {
            emit errorMessage(QString("Record %1 info mismatch: '%2' vs '%3'").arg(i).arg(sInfo1).arg(sInfo2));
            bResult = false;
        }
    }

    return bResult;
}

XScanEngine::TEST_RESULT XScanEngine::test(const QString &sDirectoryName)
{
    TEST_RESULT result = {};
    result.nTotal = 0;
    result.nErrors = 0;

    QString sJsonFileName = sDirectoryName + QDir::separator() + "tests.json";
    QFile jsonFile(sJsonFileName);

    if (!jsonFile.exists()) {
        return result;
    }

    if (!jsonFile.open(QIODevice::ReadOnly)) {
        return result;
    }

    QByteArray baJsonData = jsonFile.readAll();
    jsonFile.close();

    QJsonDocument jsonDoc = QJsonDocument::fromJson(baJsonData);
    if (jsonDoc.isNull() || !jsonDoc.isObject()) {
        return result;
    }

    QJsonObject jsonObject = jsonDoc.object();

    if (!jsonObject.contains("testCases") || !jsonObject.value("testCases").isArray()) {
        return result;
    }

    QJsonArray testCases = jsonObject.value("testCases").toArray();
    result.nTotal = testCases.count();

    XBinary::PDSTRUCT pdStruct = {};
    pdStruct.bIsStop = false;

    SCAN_OPTIONS scanOptions = getDefaultOptions(0);

    for (qint32 i = 0; i < testCases.count(); i++) {
        QJsonObject testCase = testCases.at(i).toObject();
        QString sZipPath = testCase.value("zipPath").toString();
        QString sExpectedDetect = testCase.value("expectedDetect").toString();

        QString sFullZipPath = sDirectoryName + QDir::separator() + sZipPath;

        QFile zipFile(sFullZipPath);
        if (!zipFile.exists()) {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "ZIP file not found";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        if (!zipFile.open(QIODevice::ReadOnly)) {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "Failed to open ZIP file";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        XZip xzip(&zipFile);
        QList<XArchive::RECORD> listRecords = xzip.getRecords(-1, &pdStruct);

        if (listRecords.isEmpty()) {
            zipFile.close();
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "No files in ZIP archive";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        XArchive::RECORD record = listRecords.at(0);

        QByteArray baFileData;
        QBuffer buffer(&baFileData);

        if (!buffer.open(QIODevice::WriteOnly)) {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "Cannot create unpack buffer";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        XBinary::UNPACK_STATE state = {};
        QMap<XBinary::UNPACK_PROP, QVariant> mapProperties;
        mapProperties[XBinary::UNPACK_PROP_PASSWORD] = "DetectItEasy";

        bool bExtracted = false;

        if (xzip.initUnpack(&state, mapProperties, &pdStruct)) {
            if (xzip.unpackCurrent(&state, &buffer, &pdStruct)) {
                bExtracted = true;
            }
            xzip.finishUnpack(&state, &pdStruct);
        }

        buffer.close();
        zipFile.close();

        if (!bExtracted || baFileData.isEmpty()) {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "Failed to extract file from ZIP";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        QBuffer scanBuffer(&baFileData);
        if (!scanBuffer.open(QIODevice::ReadOnly)) {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = "Failed to open buffer for scanning";
            result.listFailed.append(failedRecord);
            result.nErrors++;
            continue;
        }

        SCAN_RESULT scanResult = scanDevice(&scanBuffer, &scanOptions, &pdStruct);
        scanBuffer.close();

        QString sDetectResult = createShortResultString(&scanOptions, scanResult);

        if (sDetectResult == sExpectedDetect) {
            TEST_SUCCESS_RECORD successRecord = {};
            successRecord.sZipPath = sZipPath;
            successRecord.sExpectedDetect = sExpectedDetect;
            successRecord.nScanTime = scanResult.nScanTime;
            result.listSuccess.append(successRecord);
        } else {
            TEST_FAILED_RECORD failedRecord = {};
            failedRecord.sZipPath = sZipPath;
            failedRecord.sExpectedDetect = sExpectedDetect;
            failedRecord.sErrorMessage = QString("Expected: '%1', Got: '%2'").arg(sExpectedDetect).arg(sDetectResult);
            result.listFailed.append(failedRecord);
            result.nErrors++;
        }
    }

    return result;
}

bool XScanEngine::addTestCase(const QString &sJsonPath, const QString &sFilePath, const QString &sExpectedDetect)
{
    // Validate input paths
    if (sJsonPath.isEmpty() || sFilePath.isEmpty()) {
        return false;
    }

    QFile sourceFile(sFilePath);
    if (!sourceFile.exists()) {
        return false;
    }

    QFileInfo jsonFileInfo(sJsonPath);
    QString sJsonDir = jsonFileInfo.absolutePath();
    QString sFilesDir = sJsonDir + QDir::separator() + "files";

    // Create files directory if it doesn't exist
    QDir dir;
    if (!dir.exists(sFilesDir)) {
        if (!dir.mkpath(sFilesDir)) {
            return false;
        }
    }

    // Calculate MD5 hash of the file
    if (!sourceFile.open(QIODevice::ReadOnly)) {
        return false;
    }

    QCryptographicHash hash(QCryptographicHash::Md5);
    hash.addData(&sourceFile);
    QString sMd5 = hash.result().toHex();
    sourceFile.close();

    // Get file extension
    QFileInfo sourceFileInfo(sFilePath);
    QString sExtension = sourceFileInfo.suffix();
    QString sFileNameInZip = sMd5;
    if (!sExtension.isEmpty()) {
        sFileNameInZip += "." + sExtension;
    }

    QString sZipFileName = sFilesDir + QDir::separator() + sMd5 + ".zip";

    // Create encrypted ZIP file with the source file
    QFile zipFile(sZipFileName);
    if (!zipFile.open(QIODevice::WriteOnly)) {
        return false;
    }

    XZip xzip;
    XBinary::PDSTRUCT pdStruct = {};
    pdStruct.bIsStop = false;

    XBinary::PACK_STATE state = {};

    // Configure pack properties with password
    QMap<XBinary::PACK_PROP, QVariant> mapProperties;
    mapProperties[XBinary::PACK_PROP_COMPRESSMETHOD] = XArchive::HANDLE_METHOD_DEFLATE;
    mapProperties[XBinary::PACK_PROP_ENCRYPTIONMETHOD] = XBinary::CRYPTO_METHOD_ZIPCRYPTO;
    mapProperties[XBinary::PACK_PROP_PASSWORD] = "DetectItEasy";
    mapProperties[XBinary::PACK_PROP_PATHMODE] = XBinary::PATH_MODE_BASENAME;
    mapProperties[XBinary::PACK_PROP_COMPRESSIONLEVEL] = 9;

    // Initialize packing
    if (!xzip.initPack(&state, &zipFile, mapProperties, &pdStruct)) {
        zipFile.close();
        QFile::remove(sZipFileName);
        return false;
    }

    // Add the source file to the archive
    // Create a temporary copy with the MD5 name for adding to archive
    QString sTempFile = sFilesDir + QDir::separator() + sFileNameInZip;
    if (QFile::exists(sTempFile)) {
        QFile::remove(sTempFile);
    }

    if (!QFile::copy(sFilePath, sTempFile)) {
        xzip.finishPack(&state, &pdStruct);
        zipFile.close();
        QFile::remove(sZipFileName);
        return false;
    }

    // Add the file to the archive
    if (!xzip.addFile(&state, sTempFile, &pdStruct)) {
        QFile::remove(sTempFile);
        xzip.finishPack(&state, &pdStruct);
        zipFile.close();
        QFile::remove(sZipFileName);
        return false;
    }

    // Clean up temporary file
    QFile::remove(sTempFile);

    // Finish packing
    if (!xzip.finishPack(&state, &pdStruct)) {
        zipFile.close();
        QFile::remove(sZipFileName);
        return false;
    }

    zipFile.close();

    // Read existing JSON or create new one
    QJsonObject jsonObject;
    QFile jsonFile(sJsonPath);

    if (jsonFile.exists()) {
        if (!jsonFile.open(QIODevice::ReadOnly)) {
            QFile::remove(sZipFileName);
            return false;
        }

        QByteArray baJsonData = jsonFile.readAll();
        jsonFile.close();

        QJsonParseError parseError = {};
        QJsonDocument jsonDoc = QJsonDocument::fromJson(baJsonData, &parseError);
        if ((parseError.error != QJsonParseError::NoError) || !jsonDoc.isObject()) {
            QFile::remove(sZipFileName);
            return false;
        }

        jsonObject = jsonDoc.object();
    }

    // Ensure testCases array exists
    QJsonArray testCases;
    if (jsonObject.contains("testCases") && jsonObject.value("testCases").isArray()) {
        testCases = jsonObject.value("testCases").toArray();
    }

    // Add new test case
    QJsonObject newTestCase;
    newTestCase["zipPath"] = "files/" + sMd5 + ".zip";
    newTestCase["expectedDetect"] = sExpectedDetect;

    testCases.append(newTestCase);
    jsonObject["testCases"] = testCases;

    // Add default description if not present
    if (!jsonObject.contains("description")) {
        jsonObject["description"] = "XScanEngine test configuration file";
    }

    // Write updated JSON
    if (!jsonFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }

    QJsonDocument jsonDocOut(jsonObject);
    QByteArray baJson = jsonDocOut.toJson(QJsonDocument::Indented);
    bool bWriteOk = (jsonFile.write(baJson.constData(), baJson.size()) == baJson.size());
    jsonFile.close();

    return bWriteOk;
}

bool XScanEngine::createTest(const QString &sFilePath, const QString sResultName, SCAN_OPTIONS *pOptions, XBinary::PDSTRUCT *pPdStruct)
{
    bool bResult = false;

    if (!QFile::exists(sFilePath)) {
        return false;
    }

    QDir resultDir;
    if (!resultDir.mkpath(sResultName)) {
        return false;
    }

    QFile sourceFile(sFilePath);
    if (!sourceFile.open(QIODevice::ReadOnly)) {
        return false;
    }

    QByteArray baFileData = sourceFile.readAll();
    sourceFile.close();

    QString sMD5 = QString(QCryptographicHash::hash(baFileData, QCryptographicHash::Md5).toHex());

    QString sDestFilePath = sResultName + QDir::separator() + sMD5;
    QFile destFile(sDestFilePath);
    if (!destFile.open(QIODevice::WriteOnly)) {
        return false;
    }

    destFile.write(baFileData);
    destFile.close();

    SCAN_RESULT scanResult = scanFile(sDestFilePath, pOptions, pPdStruct);

    QString sEngineName = getEngineName();
    QString sResultJsonPath = sResultName + QDir::separator() + "result_" + sEngineName + ".json";
    QString sFlagsJsonPath = sResultName + QDir::separator() + "flags_" + sEngineName + ".json";

    QString sResultJson = scanResultToJson(scanResult);
    QFile resultJsonFile(sResultJsonPath);
    if (resultJsonFile.open(QIODevice::WriteOnly)) {
        resultJsonFile.write(sResultJson.toUtf8());
        resultJsonFile.close();
        bResult = true;
    }

    quint64 nFlags = getScanFlags(pOptions);
    QString sFlagsJson = getJsonFromFlags(nFlags);
    QFile flagsJsonFile(sFlagsJsonPath);
    if (flagsJsonFile.open(QIODevice::WriteOnly)) {
        flagsJsonFile.write(sFlagsJson.toUtf8());
        flagsJsonFile.close();
    }

    return bResult;
}
