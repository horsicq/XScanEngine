/* Copyright (c) 2025 hors<horsicq@gmail.com>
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
#include "xscansortwidget.h"

#include "ui_xscansortwidget.h"

#include <QDir>
#include <QFileInfo>
#include <QComboBox>
#include <QLineEdit>
#include <QVariant>

namespace {
struct DatabaseProfile {
    XOptions::ID mainPathId;
    const char *defaultPath;
    bool hasCustom;

    bool hasMain() const { return mainPathId != XOptions::ID_UNKNOWN; }
};

DatabaseProfile databaseProfile(XScanEngine::SCANENGINETYPE engineType)
{
    switch (engineType) {
        case XScanEngine::SCANENGINETYPE_DIE: return {XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH, "$data/db", true};
#ifdef USE_PEID
        case XScanEngine::SCANENGINETYPE_PEID: return {XOptions::ID_SCAN_PEID_DATABASE_PATH, "$data/peid", false};
#endif
        case XScanEngine::SCANENGINETYPE_YARA: return {XOptions::ID_SCAN_YARA_DATABASE_PATH, "$data/yara_rules", false};
        default: return {XOptions::ID_UNKNOWN, "", false};
    }
}

QVariant getOptionValue(XOptions *pOptions, XOptions::ID id, const QVariant &varDefaultValue)
{
    if (pOptions && pOptions->isIDPresent(id)) {
        const QVariant value = pOptions->getValue(id);
        if (value.isValid()) {
            return value;
        }
    }

    return varDefaultValue;
}

QString getOptionString(XOptions *pOptions, XOptions::ID id, const QString &sDefaultValue)
{
    const QString sValue = getOptionValue(pOptions, id, sDefaultValue).toString();
    return sValue.isEmpty() ? sDefaultValue : sValue;
}

bool getOptionBool(XOptions *pOptions, XOptions::ID id, bool bDefaultValue)
{
    return (pOptions && pOptions->isIDPresent(id)) ? pOptions->getValue(id).toBool() : bDefaultValue;
}

template <typename Type>
void populateFilter(XComboBoxEx *pComboBox, const QString &sTitle, const QSet<Type> &types, QString (*valueFor)(Type), QString (*labelFor)(Type))
{
    QList<XComboBoxEx::CUSTOM_FLAG> flags;
    flags.reserve(types.size());
    for (Type type : types) {
        XComboBoxEx::_addCustomFlag(&flags, valueFor(type), labelFor(type), false);
    }

    // addCustomFlags rebuilds and sorts the entire model, so populate it in one pass.
    pComboBox->addCustomFlags(sTitle, flags);
}

template <typename Type, typename Parse>
QSet<Type> selectedTypes(XComboBoxEx *pComboBox, Parse parse, Type unknown)
{
    QSet<Type> result;
    const QStringList values = pComboBox->getCustomFlagAsString().split('|', Qt::SkipEmptyParts);
    for (const QString &value : values) {
        const Type type = parse(value.trimmed());
        if (type != unknown) {
            result.insert(type);
        }
    }
    return result;
}

#ifdef USE_XSIMD
class ScanSimdSettings {
    Q_DISABLE_COPY(ScanSimdSettings)
public:
    ScanSimdSettings(bool bSSE2, bool bAVX2) : m_nSSE2(xsimd_is_sse2_enabled()), m_nAVX2(xsimd_is_avx2_enabled())
    {
        apply(bSSE2, bAVX2);
    }

    ~ScanSimdSettings() { apply(m_nSSE2, m_nAVX2); }

private:
    static void apply(qint32 nSSE2, qint32 nAVX2)
    {
        if (xsimd_is_sse2_present()) xsimd_set_sse2(nSSE2);
        if (xsimd_is_avx2_present()) xsimd_set_avx2(nAVX2);
    }

    const qint32 m_nSSE2;
    const qint32 m_nAVX2;
};
#endif

void selectDirectory(QWidget *pParent, QLineEdit *pLineEdit, const QString &sCaption)
{
    const QString path = QFileDialog::getExistingDirectory(pParent, sCaption, pLineEdit->text());
    if (!path.isEmpty()) {
        pLineEdit->setText(path);
    }
}

void selectDatabaseDirectory(QWidget *pParent, QLineEdit *pLineEdit, const QString &sCaption)
{
    QString sInitDirectory = XOptions::convertPathName(pLineEdit->text());
    QString sDirectoryName = QFileDialog::getExistingDirectory(pParent, sCaption, sInitDirectory, QFileDialog::ShowDirsOnly);

    if (!sDirectoryName.isEmpty()) {
        pLineEdit->setText(QDir().toNativeSeparators(sDirectoryName));
    }
}

qint32 getBufferSizeFromComboBox(QComboBox *pComboBox)
{
    // The buffer-size combos carry qint64 item data (up to 4 GiB). QVariant::toInt() would
    // C-truncate 2 GiB to INT_MIN and 4 GiB to 0, and PDSTRUCT treats <= 0 as "use the default".
    qint64 nResult = pComboBox->currentData().toLongLong();

    if (nResult > 0x7FFFFFFF) {
        nResult = 0x7FFFFFFF;
    }

    if (nResult < 0) {
        nResult = 0;
    }

    return (qint32)nResult;
}

QString getNormalizedPath(const QString &sFileName)
{
    QString sResult;

    if (!sFileName.isEmpty()) {
        sResult = QDir::cleanPath(QFileInfo(sFileName).absoluteFilePath());
    }

    return sResult;
}

bool isSamePath(const QString &sFileName1, const QString &sFileName2)
{
#ifdef Q_OS_WIN
    return (QString::compare(getNormalizedPath(sFileName1), getNormalizedPath(sFileName2), Qt::CaseInsensitive) == 0);
#else
    return (getNormalizedPath(sFileName1) == getNormalizedPath(sFileName2));
#endif
}

bool isFileInDirectory(const QString &sFileName, const QString &sDirectoryName, bool bSubdirectories)
{
    bool bResult = false;
    QFileInfo fileInfo(sFileName);
    QFileInfo directoryInfo(sDirectoryName);

    if (fileInfo.isFile() && directoryInfo.isDir()) {
        if (bSubdirectories) {
            QDir directory(directoryInfo.absoluteFilePath());
            QString sRelativePath = directory.relativeFilePath(fileInfo.absoluteFilePath());
            bResult = !(sRelativePath.isEmpty() || (sRelativePath == "..") || sRelativePath.startsWith("../") || sRelativePath.startsWith("..\\") ||
                        QFileInfo(sRelativePath).isAbsolute());
        } else {
            bResult = isSamePath(fileInfo.absolutePath(), directoryInfo.absoluteFilePath());
        }
    }

    return bResult;
}
}  // namespace

XScanSortWidget::XScanSortWidget(QWidget *pParent) : XShortcutsWidget(pParent), ui(new Ui::XScanSortWidget)
{
    ui->setupUi(this);
}

XScanSortWidget::~XScanSortWidget()
{
    saveOptions();

    delete ui;
}

void XScanSortWidget::saveOptions()
{
    XScanEngine::setScanFlagsToGlobalOptions(&m_sortOptions, ui->comboBoxFlags->getValue().toULongLong());
    m_sortOptions.setValue(XOptions::ID_SCAN_DIRECTORY_PATH, ui->lineEditDirectoryName->text());
    m_sortOptions.setValue(XOptions::ID_SCAN_SUBDIRECTORIES, ui->checkBoxScanSubdirectories->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_ALLTYPES, ui->checkBoxAllTypes->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_ALLFILETYPES, ui->checkBoxAllFileTypes->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_UNKNOWN, ui->checkBoxUnknown->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_FILETYPES, ui->comboBoxFileType->getCustomFlagAsString());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_TYPES, ui->comboBoxType->getCustomFlagAsString());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_CATALOG_ENABLED, ui->groupBoxCatalog->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_COPY_ENABLED, ui->groupBoxCopy->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_CATALOG_FORMAT, ui->lineEditCatalogFormat->text());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_COPY_FORMAT, ui->lineEditCopyFormat->text());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_COPY_REMOVE, ui->checkBoxCopyRemove->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_COPY_MOVETOFIRST, ui->checkBoxCopyMoveToFirst->isChecked());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_RESULT_PATH, ui->lineEditResult->text());
    m_sortOptions.setValue(XOptions::ID_SCAN_COLLECTION_LOG, ui->checkBoxScanLog->isChecked());
    m_sortOptions.getComboBox(ui->comboBoxReadBufferSize, XOptions::ID_SCAN_COLLECTION_FEATURE_READBUFFERSIZE);
    m_sortOptions.getComboBox(ui->comboBoxFileBufferSize, XOptions::ID_SCAN_COLLECTION_FEATURE_FILEBUFFERSIZE);
    m_sortOptions.getCheckBox(ui->checkBoxSSE2, XOptions::ID_SCAN_COLLECTION_FEATURE_SSE2);
    m_sortOptions.getCheckBox(ui->checkBoxAVX2, XOptions::ID_SCAN_COLLECTION_FEATURE_AVX2);

    if (m_pScanEngine) {
        const DatabaseProfile profile = databaseProfile(m_engineType);
        if (profile.hasMain()) {
            m_sortOptions.setValue(profile.mainPathId, ui->lineEditDatabaseMain->text());
        }
        if (profile.hasCustom) {
            m_sortOptions.setValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH, ui->lineEditDatabaseCustom->text());
            m_sortOptions.setValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED, ui->checkBoxDatabaseCustom->isChecked());
        }
    }

    m_sortOptions.save();
}

void XScanSortWidget::adjustView()
{
    getGlobalOptions()->adjustWidget(this, XOptions::ID_VIEW_FONT_CONTROLS);
}

void XScanSortWidget::setGlobal(XShortcuts *pShortcuts, XOptions *pXOptions)
{
    if (pXOptions) {
        if (ui->lineEditDirectoryName->text().isEmpty()) {
            QString sDirPath = pXOptions->getValue(XOptions::ID_SCAN_DIRECTORY_PATH).toString();
            ui->lineEditDirectoryName->setText(QDir().toNativeSeparators(sDirPath));
        }
    }

    XShortcutsWidget::setGlobal(pShortcuts, pXOptions);
}

void XScanSortWidget::setEngine(XScanEngine *pScanEngine)
{
    m_pScanEngine = pScanEngine;

    if (!m_pScanEngine) {
        ui->groupBoxDatabases->hide();
        return;
    }

    m_sortOptions.setName(QString("collection_%1").arg(m_pScanEngine->getEngineName()));
    m_engineType = m_pScanEngine->getEngineType();
    registerOptions();
    m_sortOptions.load();

    setupFilters();
    restoreOptions();
    restoreDatabaseControls();

    on_checkBoxAllFileTypes_stateChanged(ui->checkBoxAllFileTypes->checkState());
    on_checkBoxAllTypes_stateChanged(ui->checkBoxAllTypes->checkState());
}

void XScanSortWidget::registerOptions()
{
    XScanEngine::addScanFlagIDs(&m_sortOptions);

    m_sortOptions.addID(XOptions::ID_SCAN_DIRECTORY_PATH, "");
    m_sortOptions.addID(XOptions::ID_SCAN_SUBDIRECTORIES, true);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_ALLFILETYPES, true);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_ALLTYPES, true);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_UNKNOWN, false);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_FILETYPES, "");
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_TYPES, "");
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_CATALOG_ENABLED, false);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_CATALOG_FORMAT, "{ft}.{type}.{name}.{version}.{info}.txt");
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_COPY_ENABLED, false);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_COPY_FORMAT, "{ft}/{type}/{name}({version})[{info}]/{md5}_{original_filename}");
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_COPY_REMOVE, false);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_COPY_MOVETOFIRST, false);
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_RESULT_PATH, "collection");
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_LOG, false);

    XOptions *pGlobalOptions = getGlobalOptions();
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_FEATURE_READBUFFERSIZE, getOptionValue(pGlobalOptions, XOptions::ID_FEATURE_READBUFFERSIZE, 4 * 1024));
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_FEATURE_FILEBUFFERSIZE, getOptionValue(pGlobalOptions, XOptions::ID_FEATURE_FILEBUFFERSIZE, 64 * 1024 * 1024));
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_FEATURE_SSE2, getOptionValue(pGlobalOptions, XOptions::ID_FEATURE_SSE2, true));
    m_sortOptions.addID(XOptions::ID_SCAN_COLLECTION_FEATURE_AVX2, getOptionValue(pGlobalOptions, XOptions::ID_FEATURE_AVX2, true));

    const DatabaseProfile profile = databaseProfile(m_engineType);
    if (profile.hasMain()) {
        m_sortOptions.addID(profile.mainPathId, getOptionString(pGlobalOptions, profile.mainPathId, profile.defaultPath));
    }
    if (profile.hasCustom) {
        m_sortOptions.addID(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH, getOptionString(pGlobalOptions, XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH, "$data/db_custom"));
        m_sortOptions.addID(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED, getOptionBool(pGlobalOptions, XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED, true));
    }
}

void XScanSortWidget::setupFilters()
{
    // Do not let the longest filter label force a minimum width on the entire form.
    XComboBoxEx *comboBoxes[] = {ui->comboBoxFlags, ui->comboBoxFileType, ui->comboBoxType};
    for (XComboBoxEx *pComboBox : comboBoxes) {
        pComboBox->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        pComboBox->setMinimumContentsLength(10);
    }

    ui->comboBoxFlags->setData(XScanEngine::getScanFlags(), XComboBoxEx::CBTYPE_FLAGS, 0, tr("Flags"));

    populateFilter(ui->comboBoxFileType, tr("File types"), m_pScanEngine->getFileTypesSupported(), XBinary::fileTypeIdToFtString, XBinary::fileTypeIdToString);
    ui->comboBoxFileType->setCustomFlagsFromString(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_FILETYPES).toString());

    populateFilter(ui->comboBoxType, tr("Types"), m_pScanEngine->getTypesSupported(), XScanEngine::recordTypeIdToFtString, XScanEngine::recordTypeIdToString);
    ui->comboBoxType->setCustomFlagsFromString(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_TYPES).toString());

    ui->comboBoxFlags->setValue(XScanEngine::getScanFlagsFromGlobalOptions(&m_sortOptions));
}

void XScanSortWidget::restoreOptions()
{
    QString sDirectoryName = m_sortOptions.getValue(XOptions::ID_SCAN_DIRECTORY_PATH).toString();
    if (!sDirectoryName.isEmpty()) {
        ui->lineEditDirectoryName->setText(QDir().toNativeSeparators(sDirectoryName));
    }

    ui->checkBoxScanSubdirectories->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_SUBDIRECTORIES).toBool());

    ui->checkBoxAllFileTypes->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_ALLFILETYPES).toBool());
    ui->checkBoxAllTypes->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_ALLTYPES).toBool());
    ui->checkBoxUnknown->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_UNKNOWN).toBool());

    ui->groupBoxCatalog->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_CATALOG_ENABLED).toBool());
    ui->groupBoxCopy->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_COPY_ENABLED).toBool());
    ui->lineEditCatalogFormat->setText(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_CATALOG_FORMAT).toString());
    ui->lineEditCopyFormat->setText(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_COPY_FORMAT).toString());
    ui->checkBoxCopyRemove->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_COPY_REMOVE).toBool());
    ui->checkBoxCopyMoveToFirst->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_COPY_MOVETOFIRST).toBool());

    ui->lineEditResult->setText(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_RESULT_PATH).toString());
    ui->checkBoxScanLog->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_COLLECTION_LOG).toBool());
    m_sortOptions.setComboBox(ui->comboBoxReadBufferSize, XOptions::ID_SCAN_COLLECTION_FEATURE_READBUFFERSIZE);
    m_sortOptions.setComboBox(ui->comboBoxFileBufferSize, XOptions::ID_SCAN_COLLECTION_FEATURE_FILEBUFFERSIZE);
    m_sortOptions.setCheckBox(ui->checkBoxSSE2, XOptions::ID_SCAN_COLLECTION_FEATURE_SSE2);
    m_sortOptions.setCheckBox(ui->checkBoxAVX2, XOptions::ID_SCAN_COLLECTION_FEATURE_AVX2);
#ifdef USE_XSIMD
    if (!xsimd_is_sse2_present()) {
        ui->checkBoxSSE2->hide();
    }

    if (!xsimd_is_avx2_present()) {
        ui->checkBoxAVX2->hide();
    }
#endif
}

void XScanSortWidget::restoreDatabaseControls()
{
    const DatabaseProfile profile = databaseProfile(m_engineType);
    ui->groupBoxDatabases->setVisible(profile.hasMain());
    if (!profile.hasMain()) {
        return;
    }

    ui->labelDatabaseMain->show();
    ui->lineEditDatabaseMain->show();
    ui->pushButtonDatabaseMain->show();
    ui->checkBoxDatabaseCustom->setVisible(profile.hasCustom);
    ui->lineEditDatabaseCustom->setVisible(profile.hasCustom);
    ui->pushButtonDatabaseCustom->setVisible(profile.hasCustom);

    ui->lineEditDatabaseMain->setText(m_sortOptions.getValue(profile.mainPathId).toString());
    if (profile.hasCustom) {
        ui->lineEditDatabaseCustom->setText(m_sortOptions.getValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH).toString());
        ui->checkBoxDatabaseCustom->setChecked(m_sortOptions.getValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_ENABLED).toBool());
    }
}

void XScanSortWidget::on_pushButtonOpenDirectory_clicked()
{
    selectDirectory(this, ui->lineEditDirectoryName, tr("Open Directory"));
}

void XScanSortWidget::on_pushButtonScan_clicked()
{
    const QString sDirectory = ui->lineEditDirectoryName->text().trimmed();
    if (!m_pScanEngine || !validateScan(sDirectory)) {
        return;
    }

    // Remember the user's text exactly. Trimming only applies to this scan.
    saveOptions();
    XScanEngine::SCAN_OPTIONS options = scanOptions();
    if (confirmScan(sDirectory, options) && loadDatabase(options)) {
        runScan(sDirectory, options);
    }
}

bool XScanSortWidget::validateScan(const QString &sDirectory)
{
    if (sDirectory.isEmpty()) {
        QMessageBox::warning(this, tr("Warning"), tr("Please select a directory"));
        return false;
    }

    if (!QDir(sDirectory).exists()) {
        QMessageBox::critical(this, tr("Error"), tr("Directory does not exist"));
        return false;
    }

    // An empty format collapses the destination onto the bare "files"/"catalog" directory,
    // so it is rejected here rather than persisted by saveOptions() below.
    if (ui->groupBoxCopy->isChecked() && ui->lineEditCopyFormat->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, tr("Warning"), tr("Please specify a copy format"));
        return false;
    }

    if (ui->groupBoxCatalog->isChecked() && ui->lineEditCatalogFormat->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, tr("Warning"), tr("Please specify a catalog format"));
        return false;
    }

    return true;
}

XScanEngine::SCAN_OPTIONS XScanSortWidget::scanOptions() const
{
    XScanEngine::SCAN_OPTIONS options = {};
    options.bShowType = true;
    options.bShowVersion = true;
    options.bShowInfo = true;
    options.bSubdirectories = ui->checkBoxScanSubdirectories->isChecked();
    options.bCollection = true;
    options.bCollectionAllFileTypes = ui->checkBoxAllFileTypes->isChecked();
    options.bCollectionAllTypes = ui->checkBoxAllTypes->isChecked();
    options.bCollectionUnknown = ui->checkBoxUnknown->isChecked();
    options.bCollectionCopyFiles = ui->groupBoxCopy->isChecked();
    options.bCollectionCopyRemove = ui->checkBoxCopyRemove->isChecked();
    options.bCollectionCopyMoveToFirst = ui->checkBoxCopyMoveToFirst->isChecked();
    options.sCollectionCopyFormat = ui->lineEditCopyFormat->text().trimmed();
    options.bCollectionCreateCatalog = ui->groupBoxCatalog->isChecked();
    options.sCollectionCatalogFormat = ui->lineEditCatalogFormat->text().trimmed();
    options.sCollectionResultDirectory = ui->lineEditResult->text().trimmed();
    options.bCollectionLog = ui->checkBoxScanLog->isChecked();
    XScanEngine::setScanFlags(&options, ui->comboBoxFlags->getValue().toULongLong());

    if (!options.bCollectionAllFileTypes) {
        options.stCollectionFileTypes = selectedTypes(ui->comboBoxFileType, XBinary::ftStringToFileTypeId, XBinary::FT_UNKNOWN);
    }
    if (!options.bCollectionAllTypes) {
        options.stCollectionTypes = selectedTypes(ui->comboBoxType, XScanEngine::recordTypeStringToId, XScanEngine::RECORD_TYPE_UNKNOWN);
    }

    return options;
}

bool XScanSortWidget::confirmScan(const QString &sDirectory, XScanEngine::SCAN_OPTIONS &options)
{
    if (options.bCollectionCopyFiles && (options.bCollectionCopyRemove || options.bCollectionCopyMoveToFirst)) {
        const QString message = options.bCollectionCopyMoveToFirst ? tr("Source files will be moved to the first matching destination. Continue?")
                                                                   : tr("Source files will be removed after copying. Continue?");
        if (QMessageBox::warning(this, tr("Warning"), QString("%1\n\n%2").arg(message, QDir::toNativeSeparators(sDirectory)),
                                 QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            return false;
        }
    }

    QString sCurrentFileName = XScanEngineProcess::getCollectionCurrentFile(options.sCollectionResultDirectory);

    if (!sCurrentFileName.isEmpty() && isFileInDirectory(sCurrentFileName, sDirectory, options.bSubdirectories)) {
        if (QMessageBox::question(this, tr("Resume scan"), QString("%1\n\n%2").arg(tr("Continue from this file?"), QDir::toNativeSeparators(sCurrentFileName)),
                                  QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes) == QMessageBox::Yes) {
            options.sCollectionStartFile = sCurrentFileName;
        }
    }

    return true;
}

bool XScanSortWidget::loadDatabase(XScanEngine::SCAN_OPTIONS &options)
{
    if (!m_pScanEngine->isDatabaseUsing()) {
        return true;
    }

    const DatabaseProfile profile = databaseProfile(m_engineType);
    if (profile.hasMain()) {
        options.sMainDatabasePath = ui->lineEditDatabaseMain->text();
    }
    if (profile.hasCustom) {
        options.sCustomDatabasePath = ui->lineEditDatabaseCustom->text();
        options.bUseCustomDatabase = ui->checkBoxDatabaseCustom->isChecked();
    }

    if (!m_pScanEngine->loadDatabase(&options, nullptr)) {
        QMessageBox::critical(this, tr("Error"), QString("%1: %2").arg(tr("Cannot load database"), QDir::toNativeSeparators(options.sMainDatabasePath)));
        return false;
    }
    return true;
}

void XScanSortWidget::runScan(const QString &sDirectory, XScanEngine::SCAN_OPTIONS &options)
{
    XScanEngineProcess process(m_pScanEngine);
#ifdef USE_XSIMD
    // Declare this before the dialog. Its destructor joins the worker before
    // the process-wide SIMD settings and the borrowed scan options go away.
    ScanSimdSettings simd(ui->checkBoxSSE2->isChecked(), ui->checkBoxAVX2->isChecked());
#endif
    XDialogProcess dialog(this, &process);
    dialog.setGlobal(getShortcuts(), getGlobalOptions());
    XBinary::PDSTRUCT *pProgress = dialog.getPdStruct();
    pProgress->nBufferSize = getBufferSizeFromComboBox(ui->comboBoxReadBufferSize);
    pProgress->nFileBufferSize = getBufferSizeFromComboBox(ui->comboBoxFileBufferSize);
    process.setData(sDirectory, &options, pProgress);
    dialog.start();
    dialog.exec();
}

void XScanSortWidget::on_checkBoxAllFileTypes_stateChanged(int nState)
{
    Q_UNUSED(nState)

    ui->comboBoxFileType->setEnabled(ui->checkBoxAllFileTypes->checkState() != Qt::Checked);
}

void XScanSortWidget::on_checkBoxAllTypes_stateChanged(int nState)
{
    Q_UNUSED(nState)

    ui->comboBoxType->setEnabled(ui->checkBoxAllTypes->checkState() != Qt::Checked);
    ui->checkBoxUnknown->setEnabled(ui->checkBoxAllTypes->checkState() != Qt::Checked);
}

void XScanSortWidget::on_toolButtonCatalogInfo_clicked()
{
    QMessageBox::information(this, tr("Format"), XScanEngine::getAvailablePathVariables());
}

void XScanSortWidget::on_toolButtonCopyInfo_clicked()
{
    QMessageBox::information(this, tr("Format"), XScanEngine::getAvailablePathVariables());
}

void XScanSortWidget::on_pushButtonResult_clicked()
{
    selectDirectory(this, ui->lineEditResult, tr("Open Directory"));
}

void XScanSortWidget::on_pushButtonDatabaseMain_clicked()
{
    selectDatabaseDirectory(this, ui->lineEditDatabaseMain, tr("Open directory") + "...");
}

void XScanSortWidget::on_pushButtonDatabaseCustom_clicked()
{
    selectDatabaseDirectory(this, ui->lineEditDatabaseCustom, tr("Open directory") + "...");
}

void XScanSortWidget::on_checkBoxSSE2_toggled(bool bChecked)
{
#ifdef USE_XSIMD
    if (bChecked && (!xsimd_is_sse2_present())) {
        ui->checkBoxSSE2->setChecked(false);
    }
#else
    Q_UNUSED(bChecked)
#endif
}

void XScanSortWidget::on_checkBoxAVX2_toggled(bool bChecked)
{
#ifdef USE_XSIMD
    if (bChecked && (!xsimd_is_avx2_present())) {
        ui->checkBoxAVX2->setChecked(false);
    }
#else
    Q_UNUSED(bChecked)
#endif
}
