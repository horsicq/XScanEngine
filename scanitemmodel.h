/* Copyright (c) 2017-2026 hors<horsicq@gmail.com>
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
#ifndef SCANITEMMODEL_H
#define SCANITEMMODEL_H

#include <QAbstractItemModel>
#include <QXmlStreamWriter>
#ifdef QT_GUI_LIB
#include <QApplication>
#include <QColor>
#include <QPalette>
#endif
#include "scanitem.h"

class ScanItemModel : public QAbstractItemModel {
    Q_OBJECT

public:
    enum UD : qint32 {
        UD_FILETYPE = 0,
        UD_NAME,
        UD_INFO,
        UD_INFO2,
        UD_UUID,
        UD_MESSAGES
    };

    // TODO nNumberOfColumns remove, use scanOptions
    explicit ScanItemModel(XScanEngine::SCAN_OPTIONS *pScanOptions, const QList<XScanEngine::SCANSTRUCT> *pListScanStructs, qint32 nNumberOfColumns, XOptions *pOptions);
    ~ScanItemModel();

    QVariant headerData(int nSection, Qt::Orientation orientation, int nRole = Qt::DisplayRole) const override;
    QModelIndex index(int nRow, int nColumn, const QModelIndex &parent = QModelIndex()) const override;
    QModelIndex parent(const QModelIndex &index) const override;
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int nRole = Qt::DisplayRole) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    QString toXML();
    QString toJSON();
    QString toCSV();
    QString toTSV();
    QString toFormattedString();
    void coloredOutput();
    QString toString(XBinary::FORMATTYPE formatType = XBinary::FORMATTYPE_UNKNOWN);
    ScanItem *rootItem();
    // Shows each result's messages as rows under it. For display only: the exports treat a row with
    // child rows as a group, so don't call this on a model that is exported.
    void addMessageRows();

private:
    void _addMessageRows(ScanItem *pItem);
    void _toXML(QXmlStreamWriter *pXml, ScanItem *pItem, qint32 nLevel);
#if (QT_VERSION_MAJOR > 4)
    void _toJSON(QJsonObject *pJsonObject, ScanItem *pItem, qint32 nLevel);
#endif
    void _toCSV(QString *pString, ScanItem *pItem, qint32 nLevel);
    void _toTSV(QString *pString, ScanItem *pItem, qint32 nLevel);
    void _toFormattedString(QString *pString, ScanItem *pItem, qint32 nLevel);
    void _coloredOutput(ScanItem *pItem, qint32 nLevel);
    void _coloredItem(ScanItem *pItem);
    bool isHighlight() const;

private:
    ScanItem *m_pRootItem;
    XScanEngine::SCAN_OPTIONS m_scanOptions;
    XOptions *m_pOptions;
};

#endif  // SCANITEMMODEL_H
