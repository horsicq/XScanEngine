/* Copyright (c) 2026 hors<horsicq@gmail.com>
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
#ifndef XSCANSORTWIDGET_H
#define XSCANSORTWIDGET_H

#include <QWidget>
#include <QTableView>
#include <QSortFilterProxyModel>
#include <QFileDialog>
#include <QMessageBox>
#include <QStandardItemModel>
#include "xscanengine.h"
#include "scanitemmodel.h"
#include "xshortcutswidget.h"
#include "xcomboboxex.h"
#include "xdialogprocess.h"
#include "xscanengineprocess.h"

namespace Ui {
class XScanSortWidget;
}

class XScanSortWidget : public XShortcutsWidget {
    Q_OBJECT

public:
    explicit XScanSortWidget(QWidget *pParent = nullptr);
    ~XScanSortWidget() override;

    void adjustView() override;
    void setGlobal(XShortcuts *pShortcuts, XOptions *pXOptions) override;

    void setEngine(XScanEngine *pScanEngine);

private slots:
    void on_pushButtonOpenDirectory_clicked();
    void on_pushButtonScan_clicked();
    void on_checkBoxAllFileTypes_stateChanged(int nState);
    void on_checkBoxAllTypes_stateChanged(int nState);
    void on_toolButtonCatalogInfo_clicked();
    void on_toolButtonCopyInfo_clicked();
    void on_pushButtonResult_clicked();

    void on_pushButtonDatabaseMain_clicked();
    void on_pushButtonDatabaseCustom_clicked();
    void on_checkBoxSSE2_toggled(bool bChecked);
    void on_checkBoxAVX2_toggled(bool bChecked);

private:
    void registerOptions();
    void setupFilters();
    void restoreOptions();
    void restoreDatabaseControls();
    void saveOptions();
    bool validateScan(const QString &sDirectory);
    XScanEngine::SCAN_OPTIONS scanOptions() const;
    bool confirmScan(const QString &sDirectory, XScanEngine::SCAN_OPTIONS &options);
    bool loadDatabase(XScanEngine::SCAN_OPTIONS &options);
    void runScan(const QString &sDirectory, XScanEngine::SCAN_OPTIONS &options);

    Ui::XScanSortWidget *ui;
    XScanEngine *m_pScanEngine = nullptr;
    XScanEngine::SCANENGINETYPE m_engineType = XScanEngine::SCANENGINETYPE_UNKNOWN;
    XOptions m_sortOptions;
};

#endif  // XSCANSORTWIDGET_H
