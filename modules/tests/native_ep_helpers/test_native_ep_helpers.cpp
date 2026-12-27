/* Compares the native entry-point helpers with the versions the rule itself defines. */
#include <QCoreApplication>
#include <QFile>
#include <QJSEngine>
#include <QStringList>
#include <cstdio>
#include <random>
#include "../../native_ep_helpers.h"

static int g_nErrors = 0, g_nChecks = 0, g_nSettled = 0;

static void check(const char *pName, const QJSValue &expected, const QVariant &actual, const QString &sInput)
{
    g_nChecks++;
    if (!expected.isError() && expected.toVariant().toString() == actual.toString()) return;
    if (g_nErrors++ < 10) std::fprintf(stderr, "%s(%s): script %s, native %s\n", pName, qPrintable(sInput), qPrintable(expected.toString()), qPrintable(actual.toString()));
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QFile file(argc > 1 ? QString::fromLocal8Bit(argv[1]) : QString());
    if (!file.open(QIODevice::ReadOnly)) {
        std::fprintf(stderr, "cannot read the rule\n");
        return 1;
    }
    const QString sRule = QString::fromUtf8(file.readAll()).remove('\r');
    QJSEngine engine;
    engine.evaluate("var hasNativeEpHelpers = false, PE_Cached = { isArchX86: true, isDriver: false, is64bit: true };");

    const QStringList listNames = {"getAsmOpCode",  "advanceEpZeroFlag", "advanceEpCarryFlag", "getEpKnownBranchResult", "isEpProvenFaultingInstruction", "advanceEpStackPointerZero",
                                   "getNativeRegisterKey", "getEpPartialRegisterKey"};
    for (const QString &sName : listNames) {
        const int nStart = (int)sRule.indexOf("\nfunction " + sName + "("), nEnd = (int)sRule.indexOf("\n}\n", nStart);
        if (nStart < 0 || nEnd < 0 || engine.evaluate(sRule.mid(nStart, nEnd + 3 - nStart)).isError()) {
            std::fprintf(stderr, "the rule has no usable %s\n", qPrintable(sName));
            return 1;
        }
    }
    auto script = [&](const char *pName, const QJSValueList &args) { return engine.globalObject().property(pName).call(args); };

    std::mt19937 random(20261227);
    auto rnd = [&](int n) { return (int)(random() % (unsigned)n); };
    auto pick = [&](const QStringList &list) { return list.at(rnd((int)list.size())); };
    const QStringList listOps =
        QString("MOV MOVABS MOVSX MOVSXD MOVZX LEA PUSH POP NOP FNOP PAUSE XCHG NOT BSWAP ROL ROR RCL RCR ENDBR32 ENDBR64 CLC STC CMC JE JZ JNE JNZ JB JC JNAE JAE JNB JNC JA JNBE "
                "JBE JNA JG JNLE JLE JNG JMP JMPF J JCXZ JO LOOP LOOPE LOOPNE LOOPNZ LOOPZ LOOPX INC DEC XOR SUB CMP ADD AND OR NEG SHL SAR CALL CALLF LCALL LJMP LRET LRETF RET RETF "
                "RETN ENTER LEAVE PUSHA PUSHAL PUSHAD PUSHF PUSHFD PUSHFQ POPA POPF POPAX DIV IDIV IMUL MUL TEST BT XADD CMPXCHG LOCK CMOVE SETNE mov xor je Jz DB")
            .split(' ');
    const QStringList listRegisters = QString("EAX RAX AX AL AH ESP RSP SP SPL ESPX EBP RBP R8 R8D R15W ESI SIL 1AX A esp").split(' ');
    const QStringList listNumbers = QString("0 0X0 0X00 00 0X10 16 0X0A -1").split(' ');
    const QStringList listKnown = {"undefined", "undefined", "({})", "({ RSP: 0 })", "({ RAX: 0, RSP: { Value: 0 } })", "({ RAX: 5, R8: 0 })"};
    auto operand = [&]() -> QString {
        if (rnd(3)) return rnd(3) ? pick(listRegisters) : pick(listNumbers);
        const QString sInside = rnd(3) ? (rnd(2) ? pick(listRegisters) : pick(listNumbers)) : pick(listRegisters) + " + " + pick(listNumbers);
        return QString(rnd(2) ? "DWORD PTR [" : "QWORD PTR FS:[") + sInside + (rnd(8) ? "]" : "");
    };

    for (int i = 0; i < 60000; i++) {
        const QString sFirst = operand();
        QString sInstruction = pick(listOps);
        if (!rnd(12)) sInstruction += " " + pick(listOps);
        if (rnd(8)) sInstruction += " " + sFirst;
        if (sInstruction.contains(' ') && rnd(3)) sInstruction += (rnd(20) ? ", " : ",") + (rnd(2) ? sFirst : operand());
        const QString sOpCode = rnd(20) ? XScanNativeEp::asmOpCode(sInstruction) : pick(listOps);
        const int nZero = rnd(3) - 1, nCarry = rnd(3) - 1;
        const bool bZero = rnd(2);
        const QJSValue known = engine.evaluate(pick(listKnown));

        check("getAsmOpCode", script("getAsmOpCode", {sInstruction}), XScanNativeEp::asmOpCode(sInstruction), sInstruction);
        check("advanceEpZeroFlag", script("advanceEpZeroFlag", {sInstruction, sOpCode, nZero}), XScanNativeEp::advanceZeroFlag(sInstruction, sOpCode, nZero), sInstruction);
        check("advanceEpCarryFlag", script("advanceEpCarryFlag", {sInstruction, sOpCode, nCarry}), XScanNativeEp::advanceCarryFlag(sInstruction, sOpCode, nCarry), sInstruction);
        check("getEpKnownBranchResult", script("getEpKnownBranchResult", {sOpCode, nZero, nCarry}), XScanNativeEp::knownBranchResult(sOpCode, nZero, nCarry), sOpCode);

        QVariant quick = XScanNativeEp::quickProvenFaulting(sInstruction, sOpCode, bZero, known.toBool());
        if (quick.isValid()) {
            g_nSettled++;
            check("isEpProvenFaultingInstruction", QJSValue(script("isEpProvenFaultingInstruction", {sInstruction, sOpCode, bZero, known}).toBool()), quick, sInstruction);
        }
        quick = XScanNativeEp::quickStackPointerZero(sInstruction, sOpCode, bZero, known.toBool());
        if (quick.isValid()) {
            g_nSettled++;
            check("advanceEpStackPointerZero", script("advanceEpStackPointerZero", {sInstruction, sOpCode, bZero, known}), quick, sInstruction);
        }
    }

    std::printf("%d checks, %d settled natively, %d errors\n", g_nChecks, g_nSettled, g_nErrors);
    return g_nErrors || g_nSettled < 10000 ? 1 : 0;
}
