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
#include "xscanengineconsole.h"
#include "xconsoloutput.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QVector>
#include <QXmlStreamWriter>

#include <cstdio>

XScanEngineConsole::XScanEngineConsole(QCoreApplication &app, XScanEngine &scanEngine, const QString &sDescription, QObject *pParent)
    : QObject(pParent), m_app(app), m_scanEngine(scanEngine), m_sDescription(sDescription)
{
}

XScanEngine *XScanEngineConsole::scanEngine()
{
    return &m_scanEngine;
}

void XScanEngineConsole::addEngineOptions(QCommandLineParser *pParser)
{
    Q_UNUSED(pParser)
}

void XScanEngineConsole::applyEngineOptions(const QCommandLineParser *pParser, XScanEngine::SCAN_OPTIONS *pScanOptions)
{
    Q_UNUSED(pParser)
    Q_UNUSED(pScanOptions)
}

bool XScanEngineConsole::processEngineModes(const QCommandLineParser *pParser, const QStringList &listArgs, XScanEngine::SCAN_OPTIONS *pScanOptions,
                                            XBinary::PDSTRUCT *pPdStruct, qint32 *pnResult)
{
    Q_UNUSED(pParser)
    Q_UNUSED(listArgs)
    Q_UNUSED(pScanOptions)
    Q_UNUSED(pPdStruct)
    Q_UNUSED(pnResult)

    return false;
}

XOptions::CR XScanEngineConsole::reportScanErrors(XScanEngine::SCAN_RESULT *pScanResult)
{
    printf("%s", XScanEngine::getErrorsString(pScanResult).toUtf8().data());

    return XOptions::CR_CANNOTOPENFILE;
}

XOptions::CR XScanEngineConsole::showDatabaseState(XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(pPdStruct)

    XScanEngine::DATABASE_STATE dataBaseState = m_scanEngine.getDatabaseState(pScanOptions);

    QString sResult;

    if (pScanOptions->bResultAsJSON) {
        sResult = XScanEngine::databaseStateToJson(dataBaseState);
    } else if (pScanOptions->bResultAsXML) {
        sResult = XScanEngine::databaseStateToXml(dataBaseState);
    } else if (pScanOptions->bResultAsCSV) {
        sResult = XScanEngine::databaseStateToCSV(dataBaseState);
    } else if (pScanOptions->bResultAsTSV) {
        sResult = XScanEngine::databaseStateToTSV(dataBaseState);
    } else {
        sResult = XScanEngine::databaseStateToText(dataBaseState);
    }

    printf("%s", sResult.toUtf8().data());

    return XOptions::CR_SUCCESS;
}

XOptions::CR XScanEngineConsole::showStructsOverview(const QStringList &listArgs, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XOptions::CR result = XOptions::CR_SUCCESS;

    if (!listArgs.isEmpty()) {
        XBinary::FT fileType = pScanOptions->fileType;

        QFile file;

        file.setFileName(listArgs.at(0));

        if (file.open(QIODevice::ReadOnly)) {
            if (fileType == XBinary::FT_UNKNOWN) {
                fileType = XFormats::getPrefFileType(&file, XBinary::FT_FLAG_FORMATS, pPdStruct);
            }

            XBinary *pBinary = XFormats::createClass(fileType, &file);

            if (pBinary) {
                QList<XBinary::XFHEADER> listHeaders = pBinary->_getXFHeaders(pPdStruct);
                XBinary::INDATA inData = XFormats::createINDATA(fileType, &file);

                XFTreeModel treeModel(nullptr);
                treeModel.setData(inData, listHeaders);

                QString sStructs;

                if (pScanOptions->bResultAsJSON) {
                    sStructs = treeModel.toJSON();
                } else if (pScanOptions->bResultAsXML) {
                    sStructs = treeModel.toXML();
                } else if (pScanOptions->bResultAsCSV) {
                    sStructs = treeModel.toCSV();
                } else if (pScanOptions->bResultAsTSV) {
                    sStructs = treeModel.toTSV();
                } else {
                    sStructs = treeModel.toFormattedString();
                }

                printf("%s", sStructs.toUtf8().data());

                delete pBinary;
            } else {
                printf("Cannot read structures: %s\n", listArgs.at(0).toUtf8().data());
                result = XOptions::CR_CANNOTOPENFILE;
            }

            file.close();
        } else {
            printf("Cannot open: %s\n", listArgs.at(0).toUtf8().data());
            result = XOptions::CR_CANNOTOPENFILE;
        }
    } else {
        printf("Error: --showstructs requires <target>\n");
        result = XOptions::CR_INVALIDPARAMETER;
    }

    return result;
}

XOptions::CR XScanEngineConsole::showFileEntropy(const QString &sFileName, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XOptions::CR result = XOptions::CR_SUCCESS;

    QFile file;
    file.setFileName(sFileName);

    if (file.open(QIODevice::ReadOnly)) {
        QVector<XBinary::KeyValueItem> listItems = XFormats::getEntropy(&file, false, -1, pPdStruct);

        QString sResult;
        if (pScanOptions->bResultAsJSON) sResult = XFormats::toJSON(listItems);
        else if (pScanOptions->bResultAsXML) sResult = XFormats::toXML(listItems);
        else if (pScanOptions->bResultAsCSV) sResult = XFormats::toCSV(listItems);
        else if (pScanOptions->bResultAsTSV) sResult = XFormats::toTSV(listItems);
        else sResult = XFormats::toFormattedString(listItems);

        printf("%s", sResult.toUtf8().data());
        file.close();
    } else {
        printf("Cannot open: %s\n", sFileName.toUtf8().data());
        result = XOptions::CR_CANNOTOPENFILE;
    }

    return result;
}

XOptions::CR XScanEngineConsole::showFileInfo(const QString &sFileName, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XOptions::CR result = XOptions::CR_SUCCESS;

    QFile file;
    file.setFileName(sFileName);

    if (file.open(QIODevice::ReadOnly)) {
        QVector<XBinary::KeyValueItem> listItems = XFormats::getFileInfo(&file, false, -1, pPdStruct, pScanOptions->fileType);

        QString sResult;
        if (pScanOptions->bResultAsJSON) sResult = XFormats::toJSON(listItems);
        else if (pScanOptions->bResultAsXML) sResult = XFormats::toXML(listItems);
        else if (pScanOptions->bResultAsCSV) sResult = XFormats::toCSV(listItems);
        else if (pScanOptions->bResultAsTSV) sResult = XFormats::toTSV(listItems);
        else sResult = XFormats::toFormattedString(listItems);

        printf("%s", sResult.toUtf8().data());
        file.close();
    } else {
        printf("Cannot open: %s\n", sFileName.toUtf8().data());
        result = XOptions::CR_CANNOTOPENFILE;
    }

    return result;
}

XOptions::CR XScanEngineConsole::showFileStruct(const QString &sFileName, XScanEngine::SCAN_OPTIONS *pScanOptions, XBinary::PDSTRUCT *pPdStruct)
{
    XOptions::CR result = XOptions::CR_SUCCESS;

    QFile file;

    file.setFileName(sFileName);

    if (file.open(QIODevice::ReadOnly)) {
        XBinary::XFHEADER xFHeader = XFormats::getXFHeaderFromStructName(&file, pScanOptions->sStruct, false, -1, pPdStruct);

        if (xFHeader.xfType != XBinary::XFTYPE_UNKNOWN) {
            XBinary *pBinary = XFormats::createClass(xFHeader.fileType, &file);

            if (pBinary) {
                QString sStructInfo;
                XBinary::INDATA inData = XFormats::createINDATA(xFHeader.fileType, &file);

                if (xFHeader.xfType == XBinary::XFTYPE_HEADER) {
                    XFModel_header modelHeader(nullptr);
                    modelHeader.setData(inData, xFHeader);

                    if (pScanOptions->bResultAsJSON) {
                        sStructInfo = modelHeader.toJSON();
                    } else if (pScanOptions->bResultAsXML) {
                        sStructInfo = modelHeader.toXML();
                    } else if (pScanOptions->bResultAsCSV) {
                        sStructInfo = XFModel::exportToString(&modelHeader, XFModel::EXPORT_CSV);
                    } else if (pScanOptions->bResultAsTSV) {
                        sStructInfo = XFModel::exportToString(&modelHeader, XFModel::EXPORT_TSV);
                    } else {
                        XOptions::printModel(&modelHeader);
                    }
                } else if (xFHeader.xfType == XBinary::XFTYPE_TABLE) {
                    XFModel_table modelTable;
                    modelTable.setData(inData, xFHeader);
                    modelTable.setShowPresentation(true);

                    if (pScanOptions->bResultAsJSON) {
                        sStructInfo = modelTable.toJSON();
                    } else if (pScanOptions->bResultAsXML) {
                        sStructInfo = modelTable.toXML();
                    } else if (pScanOptions->bResultAsCSV) {
                        sStructInfo = XFModel::exportToString(&modelTable, XFModel::EXPORT_CSV);
                    } else if (pScanOptions->bResultAsTSV) {
                        sStructInfo = XFModel::exportToString(&modelTable, XFModel::EXPORT_TSV);
                    } else {
                        XOptions::printModel(&modelTable);
                    }
                }

                if (!sStructInfo.isEmpty()) {
                    printf("%s", sStructInfo.toUtf8().data());
                }

                delete pBinary;
            } else {
                printf("Cannot read structure: %s\n", sFileName.toUtf8().data());
                result = XOptions::CR_CANNOTOPENFILE;
            }
        } else {
            printf("Cannot find struct '%s': %s\n", pScanOptions->sStruct.toUtf8().data(), sFileName.toUtf8().data());
            result = XOptions::CR_INVALIDPARAMETER;
        }

        file.close();
    } else {
        printf("Cannot open: %s\n", sFileName.toUtf8().data());
        result = XOptions::CR_CANNOTOPENFILE;
    }

    return result;
}

int XScanEngineConsole::process()
{
    qint32 nResult = XOptions::CR_SUCCESS;

    // Text codecs (e.g. cp437 for DOS-era strings) are used by the format
    // parsers; register them once for every console front end.
    XOptions::registerCodecs();

    XBinary::PDSTRUCT pdStruct = XBinary::createPdStruct();

    QCommandLineParser parser;
    parser.setApplicationDescription(m_sDescription);
    parser.addHelpOption();
    parser.addVersionOption();

    parser.addPositionalArgument("target", "The file or directory to open.");

    XScanEngine::SCANENGINETYPE engineType = m_scanEngine.getEngineType();
    bool bHasMainDb = (engineType != XScanEngine::SCANENGINETYPE_NFD);
    bool bIsDatabaseUsing = m_scanEngine.isDatabaseUsing();
    bool bHasExtraCustomDb = (engineType == XScanEngine::SCANENGINETYPE_DIE);

    QCommandLineOption clRecursiveScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_RECURSIVESCAN);
    QCommandLineOption clDeepScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_DEEPSCAN);
    QCommandLineOption clHeuristicScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_HEURISTICSCAN);
    QCommandLineOption clVerbose = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_VERBOSE);
    QCommandLineOption clAggresiveScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_AGGRESSIVESCAN);
    QCommandLineOption clResourcesScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_RESOURCESSCAN);
    QCommandLineOption clArchivesScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_ARCHIVESSCAN);
    QCommandLineOption clOverlayScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_OVERLAYSCAN);
    QCommandLineOption clAllTypesScan = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_ALLTYPES);

    QCommandLineOption clProfiling = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_PROFILING);
    QCommandLineOption clMessages = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_MESSAGES);
    QCommandLineOption clHideUnknown = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_HIDEUNKNOWN);

    QCommandLineOption clEntropy = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_ENTROPY);
    QCommandLineOption clInfo = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_INFO);

    QCommandLineOption clResultAsXml = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_XML);
    QCommandLineOption clResultAsJson = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_JSON);
    QCommandLineOption clResultAsCSV = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_CSV);
    QCommandLineOption clResultAsTSV = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_TSV);
    QCommandLineOption clResultAsPlainText = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_PLAINTEXT);
    // One option for the output layout; the five switches above stay as aliases
    // so existing scripts keep working.
    QCommandLineOption clFormat(QStringList() << "format", "Output format: text (default), json, xml, csv, or tsv.", "layout");

    QCommandLineOption clDatabaseMain = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_DATABASE);
    QCommandLineOption clDatabaseCustom = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_CUSTOMDATABASE);
    QCommandLineOption clShowDatabase = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_SHOWDATABASE);

    QCommandLineOption clStruct = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_STRUCT);
    QCommandLineOption clShowStructs = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_SHOWSTRUCTS);

    QCommandLineOption clFileType = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_FILETYPE);
    QCommandLineOption clFirstWrapperOnly = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_FIRSTWRAPPERONLY);
    QCommandLineOption clNoColor = XOptions::getCommandLineOption(XOptions::CONSOLE_OPTION_ID_NOCOLOR);
    QCommandLineOption clIncludeTags(QStringList() << "includetags" << "include-tags", "Run signatures matching any semicolon-separated tag.", "TAG1;TAG2");
    QCommandLineOption clExcludeTags(QStringList() << "excludetags" << "exclude-tags", "Skip signatures matching any semicolon-separated tag.", "TAG1;TAG2");

    parser.addOption(clRecursiveScan);
    parser.addOption(clDeepScan);
    parser.addOption(clHeuristicScan);
    parser.addOption(clVerbose);
    parser.addOption(clAggresiveScan);
    parser.addOption(clAllTypesScan);
    parser.addOption(clProfiling);
    parser.addOption(clMessages);
    parser.addOption(clHideUnknown);
    parser.addOption(clEntropy);
    parser.addOption(clInfo);
    parser.addOption(clStruct);
    parser.addOption(clResultAsXml);
    parser.addOption(clResultAsJson);
    parser.addOption(clResultAsCSV);
    parser.addOption(clResultAsTSV);
    parser.addOption(clResultAsPlainText);
    parser.addOption(clFormat);
    if (bHasMainDb) {
        parser.addOption(clDatabaseMain);
        parser.addOption(clShowDatabase);
    }
    if (bHasExtraCustomDb) {
        parser.addOption(clDatabaseCustom);
    }
    parser.addOption(clOverlayScan);
    parser.addOption(clResourcesScan);
    parser.addOption(clArchivesScan);
    parser.addOption(clFileType);
    parser.addOption(clFirstWrapperOnly);
    parser.addOption(clShowStructs);
    parser.addOption(clNoColor);
    parser.addOption(clIncludeTags);
    parser.addOption(clExcludeTags);

    addEngineOptions(&parser);

    parser.process(m_app);

    QStringList listArgs = parser.positionalArguments();

    qint32 nNumberOfResultFormats = 0;
    nNumberOfResultFormats += parser.isSet(clResultAsXml);
    nNumberOfResultFormats += parser.isSet(clResultAsJson);
    nNumberOfResultFormats += parser.isSet(clResultAsCSV);
    nNumberOfResultFormats += parser.isSet(clResultAsTSV);
    nNumberOfResultFormats += parser.isSet(clResultAsPlainText);
    nNumberOfResultFormats += parser.isSet(clFormat);

    if (nNumberOfResultFormats > 1) {
        printf("Error: select only one result format\n");
        return XOptions::CR_INVALIDPARAMETER;
    }

    const QString sFormat = parser.value(clFormat);

    if (parser.isSet(clFormat) && (sFormat != QLatin1String("text")) && (sFormat != QLatin1String("json")) && (sFormat != QLatin1String("xml")) &&
        (sFormat != QLatin1String("csv")) && (sFormat != QLatin1String("tsv"))) {
        printf("Error: --format requires text (default), json, xml, csv, or tsv\n");
        return XOptions::CR_INVALIDPARAMETER;
    }

    XScanEngine::SCAN_OPTIONS scanOptions = {};

    scanOptions.bUseCustomDatabase = (engineType == XScanEngine::SCANENGINETYPE_DIE);
    scanOptions.bShowType = true;
    scanOptions.bShowInfo = true;
    scanOptions.bShowVersion = true;
    scanOptions.bFormatResult = true;
    scanOptions.bIsRecursiveScan = parser.isSet(clRecursiveScan);
    scanOptions.bIsDeepScan = parser.isSet(clDeepScan);
    scanOptions.bIsHeuristicScan = parser.isSet(clHeuristicScan);
    scanOptions.bIsVerbose = parser.isSet(clVerbose);
    scanOptions.bIsAggressiveScan = parser.isSet(clAggresiveScan);
    scanOptions.bIsOverlayScan = parser.isSet(clOverlayScan);
    scanOptions.bIsResourcesScan = parser.isSet(clResourcesScan);
    scanOptions.bIsArchivesScan = parser.isSet(clArchivesScan);
    scanOptions.bIsAllTypesScan = parser.isSet(clAllTypesScan);
    scanOptions.bIsFirstWrapperScan = parser.isSet(clFirstWrapperOnly);
    scanOptions.bHideUnknown = parser.isSet(clHideUnknown);
    scanOptions.bLogProfiling = parser.isSet(clProfiling);
    scanOptions.bShowEntropy = parser.isSet(clEntropy);
    scanOptions.bShowFileInfo = parser.isSet(clInfo);
    scanOptions.bResultAsXML = parser.isSet(clResultAsXml);
    scanOptions.bResultAsJSON = parser.isSet(clResultAsJson);
    scanOptions.bResultAsCSV = parser.isSet(clResultAsCSV);
    scanOptions.bResultAsTSV = parser.isSet(clResultAsTSV);
    scanOptions.bResultAsPlainText = parser.isSet(clResultAsPlainText);

    if (parser.isSet(clFormat)) {
        scanOptions.bResultAsXML = (sFormat == QLatin1String("xml"));
        scanOptions.bResultAsJSON = (sFormat == QLatin1String("json"));
        scanOptions.bResultAsCSV = (sFormat == QLatin1String("csv"));
        scanOptions.bResultAsTSV = (sFormat == QLatin1String("tsv"));
        scanOptions.bResultAsPlainText = false;
        // "text" leaves every flag clear, which is the default output.
    }
    scanOptions.bIsSort = true;
    scanOptions.fileType = parser.isSet(clFileType) ? XBinary::ftStringToFileTypeId(parser.value(clFileType)) : XBinary::FT_UNKNOWN;

    if (parser.isSet(clNoColor)) {
        XOptions::setNoColor(true);
    }

    scanOptions.sStruct = parser.value(clStruct);
    scanOptions.sIncludeTags = parser.value(clIncludeTags);
    scanOptions.sExcludeTags = parser.value(clExcludeTags);

    applyEngineOptions(&parser, &scanOptions);

    if (bHasMainDb) {
        scanOptions.sMainDatabasePath = parser.value(clDatabaseMain);
    }
    if (bHasExtraCustomDb) {
        scanOptions.sCustomDatabasePath = parser.value(clDatabaseCustom);
    }

    if (scanOptions.sMainDatabasePath.isEmpty()) {
#ifdef USE_PEID
        if (engineType == XScanEngine::SCANENGINETYPE_PEID) {
            scanOptions.sMainDatabasePath = "$data/peid";
        } else
#endif
            if (engineType == XScanEngine::SCANENGINETYPE_YARA) {
            scanOptions.sMainDatabasePath = "$data/yara_rules";
        } else {
            scanOptions.sMainDatabasePath = "$data/db";
        }
    }

    if (bHasExtraCustomDb) {
        if (scanOptions.sCustomDatabasePath.isEmpty()) {
            scanOptions.sCustomDatabasePath = "$data/db_custom";
        }
    }

    XConsoleOutput consoleOutput;

    if (parser.isSet(clMessages)) {
        QObject::connect(&m_scanEngine, SIGNAL(errorMessage(QString)), &consoleOutput, SLOT(errorMessage(QString)));
        QObject::connect(&m_scanEngine, SIGNAL(warningMessage(QString)), &consoleOutput, SLOT(warningMessage(QString)));
        QObject::connect(&m_scanEngine, SIGNAL(infoMessage(QString)), &consoleOutput, SLOT(infoMessage(QString)));
    }

    bool bIsDbUsed = false;
    bool bDbLoaded = false;
    bool bProcessed = false;

    // Engine modes (diec --createtar, --test, ...) take precedence, as cdie's
    // --createtar does over --showdatabase.
    if (processEngineModes(&parser, listArgs, &scanOptions, &pdStruct, &nResult)) {
        bProcessed = true;
    }

    if (!bProcessed && bHasMainDb && parser.isSet(clShowDatabase)) {
        if (!bIsDbUsed) {
            bDbLoaded = m_scanEngine.loadDatabase(&scanOptions, &pdStruct);
            bIsDbUsed = true;
        }

        XOptions::CR crDatabase = showDatabaseState(&scanOptions, &pdStruct);

        if (crDatabase != XOptions::CR_SUCCESS) {
            nResult = crDatabase;
        }

        bProcessed = true;
    }

    if (!bProcessed && parser.isSet(clShowStructs)) {
        XOptions::CR crStructs = showStructsOverview(listArgs, &scanOptions, &pdStruct);

        if (crStructs != XOptions::CR_SUCCESS) {
            nResult = crStructs;
        }

        bProcessed = true;
    }

    if (!bProcessed && !scanOptions.sStruct.isEmpty() && listArgs.isEmpty()) {
        printf("Error: --struct requires <target>\n");
        nResult = XOptions::CR_INVALIDPARAMETER;
        bProcessed = true;
    }

    if (!bProcessed && listArgs.count()) {
        // The signature database is only needed for actual scanning; entropy,
        // file info and structure dumps must work without one.
        bool bNeedDatabase = bIsDatabaseUsing && (!(scanOptions.bShowEntropy || scanOptions.bShowFileInfo || (scanOptions.sStruct != "")));

        if (bNeedDatabase && !bIsDbUsed) {
            bDbLoaded = m_scanEngine.loadDatabase(&scanOptions, &pdStruct);
            bIsDbUsed = true;
        }

        if ((!bNeedDatabase) || bDbLoaded) {
            // Resolve only the roots explicitly selected for diec. findFiles
            // still skips links encountered while walking those directories.
            if (engineType == XScanEngine::SCANENGINETYPE_DIE) {
                for (QString &sTarget : listArgs) {
                    const QString sCanonical = QFileInfo(sTarget).canonicalFilePath();
                    if (!sCanonical.isEmpty()) {
                        sTarget = sCanonical;
                    }
                }
            }

            nResult = handleFiles(listArgs, &scanOptions, m_scanEngine, &pdStruct);
        } else {
            printf("Cannot load database: %s\n", scanOptions.sMainDatabasePath.toUtf8().data());
        }

        bProcessed = true;
    }

    if (!bProcessed) {
        parser.showHelp();
        Q_UNREACHABLE();
    }

    if (bIsDbUsed && (!bDbLoaded)) {
        nResult = XOptions::CR_CANNOTFINDDATABASE;
    }

    return nResult;
}

XOptions::CR XScanEngineConsole::handleFiles(const QStringList &listArgs, XScanEngine::SCAN_OPTIONS *pScanOptions, XScanEngine &scanEngine, XBinary::PDSTRUCT *pPdStruct)
{
    XOptions::CR result = XOptions::CR_SUCCESS;

    QStringList listFileNames;

    for (const QString &sFileName : listArgs) {
        if (QFileInfo::exists(sFileName)) {
            // Keep console traversal consistent with the documented -r /
            // --recursivescan option.  The previous overload always walked
            // subdirectories, so diec scanned a different corpus than cdie
            // for the same command line.
            XBinary::findFiles(sFileName, &listFileNames, pScanOptions->bIsRecursiveScan, 0, pPdStruct);
        } else {
            printf("Cannot find: %s\n", sFileName.toUtf8().data());

            result = XOptions::CR_CANNOTFINDFILE;
        }
    }

    bool bShowFileName = listFileNames.count() > 1;

    qint32 nNumberOfFiles = listFileNames.count();

    for (qint32 i = 0; i < nNumberOfFiles; i++) {
        QString sFileName = listFileNames.at(i);

        if (bShowFileName) {
            printf("%s:\n", QDir().toNativeSeparators(sFileName).toUtf8().data());
        }

        if (pScanOptions->bShowEntropy) {
            XOptions::CR crFile = showFileEntropy(sFileName, pScanOptions, pPdStruct);

            if (crFile != XOptions::CR_SUCCESS) {
                result = crFile;
            }
        } else if (pScanOptions->bShowFileInfo) {
            XOptions::CR crFile = showFileInfo(sFileName, pScanOptions, pPdStruct);

            if (crFile != XOptions::CR_SUCCESS) {
                result = crFile;
            }
        } else if (pScanOptions->sStruct != "") {
            XOptions::CR crFile = showFileStruct(sFileName, pScanOptions, pPdStruct);

            if (crFile != XOptions::CR_SUCCESS) {
                result = crFile;
            }
        } else {
            XScanEngine::SCAN_RESULT scanResult = scanEngine.scanFile(sFileName, pScanOptions, pPdStruct);

            ScanItemModel model(pScanOptions, &(scanResult.listRecords), 1, nullptr);

            XBinary::FORMATTYPE formatType = XBinary::FORMATTYPE_TEXT;

            if (pScanOptions->bResultAsCSV) formatType = XBinary::FORMATTYPE_CSV;
            else if (pScanOptions->bResultAsJSON) formatType = XBinary::FORMATTYPE_JSON;
            else if (pScanOptions->bResultAsTSV) formatType = XBinary::FORMATTYPE_TSV;
            else if (pScanOptions->bResultAsXML) formatType = XBinary::FORMATTYPE_XML;
            else if (pScanOptions->bResultAsPlainText) formatType = XBinary::FORMATTYPE_PLAINTEXT;

            if (formatType != XBinary::FORMATTYPE_TEXT) {
                printf("%s\n", model.toString(formatType).toUtf8().data());
            } else {
                model.coloredOutput();
            }

            if (scanResult.listErrors.count()) {
                XOptions::CR crErrors = reportScanErrors(&scanResult);

                if (crErrors != XOptions::CR_SUCCESS) {
                    result = crErrors;
                }
            }
            printf("\n");
        }
    }

    return result;
}
