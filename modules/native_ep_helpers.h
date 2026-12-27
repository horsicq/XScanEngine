/* Native entry-point flow helpers of the PE heuristics.
 *
 * __GenericHeuristicAnalysis_By_DosX defines small helpers that it calls for every
 * instruction it walks over. These are native versions of them; the script keeps its
 * own for engines without these, so both must give the same answers. A helper whose
 * name starts with "quick" settles the common cases and returns an invalid QVariant
 * (undefined) for the rest, which the script then works out. */
#ifndef XSCAN_NATIVE_EP_HELPERS_H
#define XSCAN_NATIVE_EP_HELPERS_H

#include <QString>
#include <QVariant>

namespace XScanNativeEp {
inline ushort upper(QChar c)
{
    const ushort code = c.unicode();
    return (code >= 'a' && code <= 'z') ? (ushort)(code - 32) : code;
}

inline bool isAlnum(QChar c)
{
    const ushort code = upper(c);
    return (code >= 'A' && code <= 'Z') || (code >= '0' && code <= '9');
}

// The first nSize characters are exactly pText.
inline bool isText(const QChar *p, int nSize, const char *pText)
{
    int i = 0;
    for (; pText[i]; i++) {
        if (i >= nSize || p[i].unicode() != (ushort)pText[i]) return false;
    }
    return i == nSize;
}

inline bool isText(const QString &sText, const char *pText)
{
    return isText(sText.constData(), (int)sText.size(), pText);
}

inline bool isAny(const QString &sText, const char *const *ppTexts)
{
    for (; *ppTexts; ppTexts++) {
        if (isText(sText, *ppTexts)) return true;
    }
    return false;
}

// /^pText/i; the length matched, or 0
inline int startsWith(const QChar *p, int nSize, const char *pText)
{
    int i = 0;
    for (; pText[i]; i++) {
        if (i >= nSize || upper(p[i]) != (ushort)pText[i]) return 0;
    }
    return i;
}

// /^(?:XOR|SUB|CMP) ([A-Z][A-Z0-9]*), \1$/i
inline bool isSelfOperation(const QString &sInstruction)
{
    const QChar *p = sInstruction.constData();
    int nSize = (int)sInstruction.size();

    if (!startsWith(p, nSize, "XOR ") && !startsWith(p, nSize, "SUB ") && !startsWith(p, nSize, "CMP ")) return false;
    p += 4;
    nSize -= 4;
    if (nSize < 4 || (nSize & 1)) return false;
    const int nRegister = (nSize - 2) / 2;
    if (p[nRegister].unicode() != ',' || p[nRegister + 1].unicode() != ' ' || upper(p[0]) < 'A' || upper(p[0]) > 'Z') return false;
    for (int i = 0; i < nRegister; i++) {
        if (!isAlnum(p[i]) || upper(p[i]) != upper(p[nRegister + 2 + i])) return false;
    }
    return true;
}

// /^J[A-Z]+$/
inline bool isJump(const QChar *p, int nSize)
{
    if (nSize < 2 || p[0].unicode() != 'J') return false;
    for (int i = 1; i < nSize; i++) {
        if (p[i].unicode() < 'A' || p[i].unicode() > 'Z') return false;
    }
    return true;
}

inline bool isJump(const QString &sOpCode)
{
    return isJump(sOpCode.constData(), (int)sOpCode.size());
}

// The instructions that keep both flags.
inline bool keepsFlags(const QString &sOpCode)
{
    static const char *const aNames[] = {"MOV", "MOVABS", "MOVSX", "MOVSXD", "MOVZX", "LEA",    "PUSH",   "POP",   "NOP",     "FNOP",    "PAUSE",
                                         "XCHG", "NOT",   "BSWAP", "LOOP",   "LOOPE", "LOOPNE", "LOOPNZ", "LOOPZ", "ENDBR32", "ENDBR64", nullptr};
    return isJump(sOpCode) || isAny(sOpCode, aNames);
}

inline bool movesStack(const QString &sOpCode)
{
    static const char *const aNames[] = {"CALL",  "CALLF", "PUSH",  "PUSHA", "PUSHAL", "PUSHAD", "PUSHF", "PUSHFD", "PUSHFQ", "POP",   "POPA", "POPAL",
                                         "POPAD", "POPF",  "POPFD", "POPFQ", "RET",    "RETF",   "RETN",  "ENTER",  "LEAVE",  nullptr};
    return isAny(sOpCode, aNames);
}

// Flags are 0, 1 or -1 when unknown.
inline int inverted(int nFlag)
{
    return nFlag == -1 ? -1 : 1 - nFlag;
}

inline int advanceZeroFlag(const QString &sInstruction, const QString &sOpCode, int nFlag)
{
    // Rotates update CF/OF, but preserve ZF.
    static const char *const aNames[] = {"ROL", "ROR", "RCL", "RCR", "CLC", "STC", "CMC", nullptr};
    if (isSelfOperation(sInstruction)) return 1;
    return keepsFlags(sOpCode) || isAny(sOpCode, aNames) ? nFlag : -1;
}

inline int advanceCarryFlag(const QString &sInstruction, const QString &sOpCode, int nFlag)
{
    if (isText(sOpCode, "CLC")) return 0;
    if (isText(sOpCode, "STC")) return 1;
    if (isText(sOpCode, "CMC")) return inverted(nFlag);
    if (isSelfOperation(sInstruction)) return 0;
    return keepsFlags(sOpCode) || isText(sOpCode, "INC") || isText(sOpCode, "DEC") ? nFlag : -1;
}

// Whether a conditional branch is taken: 1, 0, or -1 when the flags do not tell.
inline int knownBranchResult(const QString &sOpCode, int nZero, int nCarry)
{
    if (sOpCode.isEmpty()) return -1;
    const ushort nFirst = sOpCode.at(0).unicode();

    if (nFirst == 'J') {
        if (isText(sOpCode, "JE") || isText(sOpCode, "JZ")) return nZero;
        if (isText(sOpCode, "JNE") || isText(sOpCode, "JNZ")) return inverted(nZero);
        if (isText(sOpCode, "JB") || isText(sOpCode, "JC") || isText(sOpCode, "JNAE")) return nCarry;
        if (isText(sOpCode, "JAE") || isText(sOpCode, "JNB") || isText(sOpCode, "JNC")) return inverted(nCarry);
        const bool bAbove = isText(sOpCode, "JA") || isText(sOpCode, "JNBE");
        if (bAbove || isText(sOpCode, "JBE") || isText(sOpCode, "JNA")) {
            if (nZero == 1 || nCarry == 1) return bAbove ? 0 : 1;
            return nZero == 0 && nCarry == 0 ? (bAbove ? 1 : 0) : -1;
        }
        if (nZero == 1) {
            if (isText(sOpCode, "JG") || isText(sOpCode, "JNLE")) return 0;
            if (isText(sOpCode, "JLE") || isText(sOpCode, "JNG")) return 1;
        }
    } else if (nFirst == 'L') {
        if (nZero == 0 && (isText(sOpCode, "LOOPE") || isText(sOpCode, "LOOPZ"))) return 0;
        if (nZero == 1 && (isText(sOpCode, "LOOPNE") || isText(sOpCode, "LOOPNZ"))) return 0;
    }
    return -1;
}

// The mnemonic, with the far forms under their plain names.
inline QString asmOpCode(const QString &sInstruction)
{
    const int nSize = (int)sInstruction.indexOf(QLatin1Char(' '));
    const QString sResult = nSize == -1 ? sInstruction : sInstruction.left(nSize);

    if (isText(sResult, "LCALL")) return QStringLiteral("CALL");
    if (isText(sResult, "LJMP")) return QStringLiteral("JMP");
    if (isText(sResult, "LRET")) return QStringLiteral("RETF");
    return sResult;
}

struct EpSection {
    quint32 nRva, nRawSize, nRawOffset, nFlags;
};

// Every byte of the range is read from the file, inside the first section that
// holds it and has the flags. Translate maps a virtual address to a file offset.
template <typename Sections, typename Translate>
bool isRangeFileBacked(double dAddress, double dSize, quint32 nFlags, double dImageBase, double dFileSize, const Sections &sections, Translate translate)
{
    const double dRva = dAddress - dImageBase;

    if (!(dAddress >= dImageBase) || !(dSize > 0) || !(dAddress + dSize > dAddress)) return false;
    for (const EpSection &section : sections) {
        const double dInside = dRva - (double)section.nRva;

        if (dInside >= 0 && dInside + dSize <= (double)section.nRawSize && (section.nFlags & nFlags) == nFlags) {
            const double dOffset = (double)section.nRawOffset + dInside;

            return dOffset + dSize <= dFileSize && (double)translate((qint64)dAddress) == dOffset &&
                   (double)translate((qint64)(dAddress + dSize - 1)) == dOffset + dSize - 1;
        }
    }
    return false;
}

enum TRANSFER { TRANSFER_NONE = 0, TRANSFER_CALL, TRANSFER_RETURN, TRANSFER_BRANCH };

// Near calls, returns, jumps and loops; far forms start with L or are JMPF.
inline TRANSFER nearTransfer(const QString &sInstruction)
{
    static const char *const aLoops[] = {"LOOP", "LOOPE", "LOOPNE", "LOOPNZ", "LOOPZ", nullptr};
    const QChar *p = sInstruction.constData();
    int nSize = (int)sInstruction.indexOf(QLatin1Char(' '));
    if (nSize == -1) nSize = (int)sInstruction.size();

    if (isText(p, nSize, "CALL")) return TRANSFER_CALL;
    if (isText(p, nSize, "RET") || isText(p, nSize, "RETN")) return TRANSFER_RETURN;
    if (isJump(p, nSize)) return startsWith(p, nSize, "JMPF") ? TRANSFER_NONE : TRANSFER_BRANCH;
    for (const char *const *ppLoop = aLoops; *ppLoop; ppLoop++) {
        if (isText(p, nSize, *ppLoop)) return TRANSFER_BRANCH;
    }
    return TRANSFER_NONE;
}

// The encoding of a near transfer in 32-bit code: an operand-size prefix would
// truncate EIP. Read returns the byte at an index of the instruction.
template <typename Read>
bool isNearEncoding(TRANSFER transfer, double dLength, Read read)
{
    bool bWord = false;

    for (int i = 0; i < dLength; i++) {
        quint8 nByte = read(i);

        if (nByte == 0x66) {
            bWord = true;
            continue;
        }
        if (nByte == 0xF2 || nByte == 0xF3 || nByte == 0x2E || nByte == 0x36 || nByte == 0x3E || nByte == 0x26 || nByte == 0x64 || nByte == 0x65 || nByte == 0x67) continue;
        if (transfer == TRANSFER_CALL) return !bWord && (nByte == 0xE8 || nByte == 0xFF);
        if (transfer == TRANSFER_RETURN) return !bWord && (nByte == 0xC2 || nByte == 0xC3);
        if (nByte == 0xEB || (nByte >= 0xE0 && nByte <= 0xE3) || (nByte >= 0x70 && nByte <= 0x7F) || nByte == 0xE9 || nByte == 0xFF) return !bWord;
        if (nByte == 0x0F && i + 1 < dLength) {
            nByte = read(i + 1);
            return !bWord && nByte >= 0x80 && nByte <= 0x8F;
        }
        return false;
    }
    return false;
}

// Whether some [...] holds one name or number: the only operands the script's
// expressions for a null access accept.
inline bool hasPlainAddress(const QString &sInstruction)
{
    const QChar *p = sInstruction.constData();
    const int nSize = (int)sInstruction.size();

    for (int i = 0; i < nSize; i++) {
        if (p[i].unicode() != '[') continue;
        int j = i + 1;
        while (j < nSize && isAlnum(p[j])) j++;
        if (j < nSize && p[j].unicode() == ']') return true;
    }
    return false;
}

inline QVariant quickProvenFaulting(const QString &sInstruction, const QString &sOpCode, bool bStackPointerZero, bool bKnownValues)
{
    if (sInstruction.isEmpty() || sOpCode.isEmpty() || hasPlainAddress(sInstruction)) return QVariant();
    if ((bStackPointerZero || bKnownValues) && (isText(sOpCode, "DIV") || isText(sOpCode, "IDIV") || movesStack(sOpCode))) return QVariant();
    return QVariant(false);
}

// An instruction that names the stack pointer and may make it zero.
inline bool mayZeroStackPointer(const QChar *p, int nSize, bool bKnownValues)
{
    static const char *const aOperations[] = {"MOV ", "MOVABS ", "AND ", "XOR ", "SUB ", nullptr};
    int nStart = 0;

    if (bKnownValues && (startsWith(p, nSize, "MOV ") || startsWith(p, nSize, "XCHG "))) return true;
    for (int i = 0; aOperations[i] && !nStart; i++) nStart = startsWith(p, nSize, aOperations[i]);
    if (!nStart || (!startsWith(p + nStart, nSize - nStart, "ESP, ") && !startsWith(p + nStart, nSize - nStart, "RSP, "))) return false;
    nStart += 5;
    return nStart < nSize && (p[nStart].unicode() == '0' || startsWith(p + nStart, nSize - nStart, "ESP") || startsWith(p + nStart, nSize - nStart, "RSP"));
}

inline QVariant quickStackPointerZero(const QString &sInstruction, const QString &sOpCode, bool bZero, bool bKnownValues)
{
    const QChar *p = sInstruction.constData();
    const int nSize = (int)sInstruction.size();

    if (!nSize) return QVariant();
    // Nothing but the stack moves and an instruction that names it changes it.
    for (int i = 0; i + 1 < nSize; i++) {
        if (upper(p[i]) == 'S' && upper(p[i + 1]) == 'P') return bZero || mayZeroStackPointer(p, nSize, bKnownValues) ? QVariant() : QVariant(false);
    }
    return QVariant(bZero && !movesStack(sOpCode));
}
}  // namespace XScanNativeEp
#endif
