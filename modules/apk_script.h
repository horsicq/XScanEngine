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
#ifndef APK_SCRIPT_H
#define APK_SCRIPT_H

#include "jar_script.h"
#include "xandroidbinary.h"

#if defined(QT_SCRIPT_LIB)
#include <QScriptable>
#endif

class APK_Script : public JAR_Script
#if defined(QT_SCRIPT_LIB)
    , protected QScriptable
#endif
{
    Q_OBJECT

public:
    explicit APK_Script(XAPK *pAPK, XBinary::FILEPART filePart, const OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct);
    ~APK_Script();

public slots:
    QString getAndroidManifest();
    QString getAndroidManifestRecord(const QString &sRecord);
#if defined(QT_SCRIPT_LIB)
    QScriptValue readArchiveMember(const QString &sName, const QScriptValue &maxSize);
    QScriptValue readArchiveMemberPart(const QString &sName, const QScriptValue &maxOutput, const QScriptValue &maxInput);
    QScriptValue inflateRaw(const QScriptValue &bytes, const QScriptValue &maxOutput, bool bPrefix);
    QScriptValue getSigningBlockIDs();
#elif defined(QT_QML_LIB)
    QJSValue readArchiveMember(const QString &sName, const QJSValue &maxSize);
    QJSValue readArchiveMemberPart(const QString &sName, const QJSValue &maxOutput, const QJSValue &maxInput);
    QJSValue inflateRaw(const QJSValue &bytes, const QJSValue &maxOutput, bool bPrefix);
    QJSValue getSigningBlockIDs();
#endif

private:
#if defined(QT_SCRIPT_LIB)
    QScriptEngine *scriptEngine();
#elif defined(QT_QML_LIB)
    QJSEngine *scriptEngine();
#endif
#if defined(QT_SCRIPT_LIB) || defined(QT_QML_LIB)
    bool readMember(const QString &sName, qint32 nMaxOutput, qint32 nMaxInput, bool bPrefix, QByteArray *pBytes);
#endif
    XAPK *m_pAPK;
    QString m_sAndroidManifest;
};

#endif  // APK_SCRIPT_H
