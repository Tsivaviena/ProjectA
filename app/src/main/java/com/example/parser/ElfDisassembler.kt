package com.example.parser

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class NativeLibDisasmReport(
    val name: String,
    val abi: String,
    val sourcePath: String,
    val is64Bit: Boolean,
    val soname: String?,
    val dtNeeded: List<String>,
    val jniSymbols: List<String>,
    val exportedSymbolsCount: Int,
    val importedSymbolsCount: Int,
    val rodataStringsCount: Int,
    val instructionsDecodedCount: Int,
    val asmOutputRelPath: String,
    val pseudoCOutputRelPath: String,
    val keyStringsSample: List<String>,
    val errorNote: String? = null
)

object ElfDisassembler {

    private const val SHT_SYMTAB = 2
    private const val SHT_STRTAB = 3
    private const val SHT_RELA = 4
    private const val SHT_DYNAMIC = 6
    private const val SHT_REL = 9
    private const val SHT_DYNSYM = 11
    private const val SHT_INIT_ARRAY = 14
    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_SONAME = 14L
    private const val MAX_TEXT_BYTES_TO_DISASM = 2 * 1024 * 1024 // safety bound per lib

    private data class ElfSec(
        val index: Int,
        val name: String,
        val type: Int,
        val flags: Long,
        val vaddr: Long,
        val offset: Long,
        val size: Long,
        val link: Int,
        val info: Int,
        val entSize: Long
    )

    private data class ElfSym(val name: String, val vaddr: Long, val size: Long, val type: Int, val isExport: Boolean)

    fun disassembleToFiles(
        bytes: ByteArray,
        libName: String,
        abiHint: String,
        sourcePath: String,
        asmOutFile: File,
        pseudoCOutFile: File,
        asmRelPath: String,
        pseudoCRelPath: String
    ): NativeLibDisasmReport {
        if (bytes.size < 64 || bytes[0] != 0x7F.toByte() || bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
        ) {
            val msg = "En-tête ELF invalide (${bytes.size} octets)"
            asmOutFile.parentFile?.mkdirs()
            asmOutFile.writeText("; $libName — $msg\n", Charsets.UTF_8)
            pseudoCOutFile.writeText("// $libName — $msg\n", Charsets.UTF_8)
            return NativeLibDisasmReport(
                name = libName, abi = abiHint, sourcePath = sourcePath, is64Bit = false, soname = null,
                dtNeeded = emptyList(), jniSymbols = emptyList(), exportedSymbolsCount = 0,
                importedSymbolsCount = 0, rodataStringsCount = 0, instructionsDecodedCount = 0,
                asmOutputRelPath = asmRelPath, pseudoCOutputRelPath = pseudoCRelPath,
                keyStringsSample = emptyList(), errorNote = msg
            )
        }

        val is64 = (bytes[4].toInt() and 0xFF) == 2
        val order = if ((bytes[5].toInt() and 0xFF) == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        val buf = ByteBuffer.wrap(bytes).order(order)
        val machine = buf.getShort(18).toInt() and 0xFFFF
        val arch = when (machine) {
            0x03 -> "x86"
            0x28 -> "armeabi-v7a (ARM32)"
            0x3E -> "x86_64"
            0xB7 -> "arm64-v8a (AArch64)"
            0xF3 -> "riscv64"
            else -> "ELF_0x${machine.toString(16)}"
        }

        val shOff = if (is64) buf.getLong(40) else (buf.getInt(32).toLong() and 0xFFFFFFFFL)
        val shEntSize = (if (is64) buf.getShort(58) else buf.getShort(46)).toInt() and 0xFFFF
        val shNum = (if (is64) buf.getShort(60) else buf.getShort(48)).toInt() and 0xFFFF
        val shStrNdx = (if (is64) buf.getShort(62) else buf.getShort(50)).toInt() and 0xFFFF

        val rawSections = mutableListOf<ElfSec>()
        if (shOff > 0 && shEntSize >= 40 && shNum in 1..4096) {
            for (i in 0 until shNum) {
                val off = (shOff + i.toLong() * shEntSize).toInt()
                if (off < 0 || off + shEntSize > bytes.size) break
                val nameOff = buf.getInt(off)
                val type = buf.getInt(off + 4)
                val flags = if (is64) buf.getLong(off + 8) else (buf.getInt(off + 8).toLong() and 0xFFFFFFFFL)
                val vaddr = if (is64) buf.getLong(off + 16) else (buf.getInt(off + 12).toLong() and 0xFFFFFFFFL)
                val sOff = if (is64) buf.getLong(off + 24) else (buf.getInt(off + 16).toLong() and 0xFFFFFFFFL)
                val size = if (is64) buf.getLong(off + 32) else (buf.getInt(off + 20).toLong() and 0xFFFFFFFFL)
                val link = buf.getInt(off + (if (is64) 40 else 24))
                val info = buf.getInt(off + (if (is64) 44 else 28))
                val ent = if (is64) buf.getLong(off + 56) else (buf.getInt(off + 36).toLong() and 0xFFFFFFFFL)
                rawSections.add(ElfSec(i, "sec_$i#$nameOff", type, flags, vaddr, sOff, size, link, info, ent))
            }
        }

        val shStrTab = rawSections.getOrNull(shStrNdx)
        val sections = rawSections.map { sec ->
            val nameIdx = sec.name.substringAfter('#').toIntOrNull() ?: -1
            val resolvedName = if (shStrTab != null && nameIdx >= 0) readCString(bytes, shStrTab, nameIdx) ?: sec.name else sec.name
            sec.copy(name = resolvedName)
        }

        val dtNeeded = linkedSetOf<String>()
        var soname: String? = null
        sections.firstOrNull { it.type == SHT_DYNAMIC }?.let { dyn ->
            val strSec = sections.getOrNull(dyn.link)
            if (strSec != null && dyn.offset >= 0) {
                val step = if (is64) 16 else 8
                val maxEnd = (dyn.offset + dyn.size).coerceAtMost(bytes.size.toLong()).toInt()
                var pos = dyn.offset.toInt()
                while (pos + step <= maxEnd) {
                    val tag = if (is64) buf.getLong(pos) else buf.getInt(pos).toLong()
                    val v = if (is64) buf.getLong(pos + 8) else (buf.getInt(pos + 4).toLong() and 0xFFFFFFFFL)
                    if (tag == DT_NULL) break
                    if (tag == DT_NEEDED) readCString(bytes, strSec, v.toInt())?.let { dtNeeded.add(it) }
                    else if (tag == DT_SONAME) soname = readCString(bytes, strSec, v.toInt())
                    pos += step
                }
            }
        }

        val allSyms = mutableListOf<ElfSym>()
        val funcAddrMap = HashMap<Long, String>()
        val exportedNames = linkedSetOf<String>()
        val importedNames = linkedSetOf<String>()
        val jniSymbols = linkedSetOf<String>()

        for (symSec in sections.filter { it.type == SHT_DYNSYM || it.type == SHT_SYMTAB }) {
            val strSec = sections.getOrNull(symSec.link) ?: continue
            val entSize = symSec.entSize.toInt().coerceAtLeast(if (is64) 24 else 16)
            val maxEnd = (symSec.offset + symSec.size).coerceAtMost(bytes.size.toLong()).toInt()
            var pos = symSec.offset.toInt()
            while (pos + entSize <= maxEnd) {
                val stName = buf.getInt(pos)
                val stInfo = if (is64) (bytes[pos + 4].toInt() and 0xFF) else (bytes[pos + 12].toInt() and 0xFF)
                val stShndx = (if (is64) buf.getShort(pos + 6) else buf.getShort(pos + 14)).toInt() and 0xFFFF
                val stValue = if (is64) buf.getLong(pos + 8) else (buf.getInt(pos + 4).toLong() and 0xFFFFFFFFL)
                val stSize = if (is64) buf.getLong(pos + 16) else (buf.getInt(pos + 8).toLong() and 0xFFFFFFFFL)
                val name = if (stName > 0) readCString(bytes, strSec, stName) else null
                if (!name.isNullOrBlank()) {
                    val symType = stInfo and 0x0F
                    val isExp = stShndx != 0
                    allSyms.add(ElfSym(name, stValue, stSize, symType, isExp))
                    if (isExp) {
                        exportedNames.add(name)
                        if (stValue > 0L) funcAddrMap.putIfAbsent(stValue, name)
                        if (name.startsWith("Java_") || name == "JNI_OnLoad" || name == "JNI_OnUnload") {
                            jniSymbols.add(name)
                        }
                    } else {
                        importedNames.add(name)
                    }
                }
                pos += entSize
            }
        }

        // Map .rodata strings by virtual address for ADRP+ADD/LDR correlation
        val rodataStrings = linkedMapOf<Long, String>()
        sections.filter { it.name == ".rodata" || it.name.startsWith(".rodata.") }.forEach { ro ->
            val start = ro.offset.toInt().coerceIn(0, bytes.size)
            val end = (ro.offset + ro.size).toInt().coerceIn(start, bytes.size)
            var s = start
            while (s < end && rodataStrings.size < 12_000) {
                while (s < end && bytes[s] == 0.toByte()) s++
                val strStart = s
                var printable = true
                while (s < end && bytes[s] != 0.toByte()) {
                    val b = bytes[s].toInt() and 0xFF
                    if (b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D) printable = false
                    s++
                }
                if (printable && s - strStart in 3..512) {
                    val txt = String(bytes, strStart, s - strStart, Charsets.UTF_8).replace("\n", "\\n")
                    val vaddr = ro.vaddr + (strStart - ro.offset)
                    rodataStrings[vaddr] = txt
                }
            }
        }

        // Write .asm and .pseudo.c outputs directly to disk
        asmOutFile.parentFile?.mkdirs()
        pseudoCOutFile.parentFile?.mkdirs()

        var decodedInsns = 0
        val pseudoFunctions = StringBuilder()
        var truncatedTextNote: String? = null

        asmOutFile.bufferedWriter(Charsets.UTF_8).use { asm ->
            asm.appendLine("; ===========================================================================")
            asm.appendLine("; Désassemblage ELF complet : $libName")
            asm.appendLine("; Architecture : $arch (${if (is64) "64-bit" else "32-bit"}) | Taille : ${bytes.size} octets")
            asm.appendLine("; Source       : $sourcePath")
            if (soname != null) asm.appendLine("; DT_SONAME    : $soname")
            asm.appendLine("; DT_NEEDED    : ${dtNeeded.joinToString(", ").ifEmpty { "aucune" }}")
            asm.appendLine("; Exports      : ${exportedNames.size} | Imports : ${importedNames.size} | Chaînes .rodata : ${rodataStrings.size}")
            asm.appendLine("; ===========================================================================")
            asm.appendLine()

            asm.appendLine("; [SECTIONS ELF]")
            sections.forEach { s ->
                asm.appendLine(";   %-18s vaddr=0x%08x  off=0x%08x  size=%d".format(s.name, s.vaddr, s.offset, s.size))
            }
            asm.appendLine()

            if (importedNames.isNotEmpty()) {
                asm.appendLine("; [SYMBOLES IMPORTÉS (${importedNames.size})]")
                importedNames.forEach { asm.appendLine(";   extern $it") }
                asm.appendLine()
            }

            if (exportedNames.isNotEmpty()) {
                asm.appendLine("; [SYMBOLES EXPORTÉS (${exportedNames.size})]")
                allSyms.filter { it.isExport }.distinctBy { it.name }.forEach { sym ->
                    asm.appendLine(";   0x%08x  %s (size=%d)".format(sym.vaddr, sym.name, sym.size))
                }
                asm.appendLine()
            }

            if (rodataStrings.isNotEmpty()) {
                asm.appendLine("; [CHAÎNES .rodata (${rodataStrings.size})]")
                rodataStrings.entries.take(2000).forEach { (va, str) ->
                    asm.appendLine(";   0x%08x: \"${str.take(160)}\"".format(va))
                }
                asm.appendLine()
            }

            val execSections = sections.filter {
                it.name == ".plt" || it.name == ".text" || ((it.flags and 0x4L) != 0L && it.size > 0 && it.type == 1)
            }.ifEmpty {
                sections.filter { it.name.contains("text") }
            }

            for (sec in execSections) {
                val start = sec.offset.toInt().coerceIn(0, bytes.size)
                val fullLen = sec.size.toInt().coerceIn(0, bytes.size - start)
                val disasmLen = if (fullLen > MAX_TEXT_BYTES_TO_DISASM) {
                    truncatedTextNote = "${sec.name} tronqué à $MAX_TEXT_BYTES_TO_DISASM / $fullLen octets"
                    MAX_TEXT_BYTES_TO_DISASM
                } else fullLen

                asm.appendLine("; ---------------- SECTION ${sec.name} (0x%08x, %d / %d octets) ----------------".format(sec.vaddr, disasmLen, fullLen))
                if (machine == 0xB7) {
                    val adrpPages = LongArray(32) { -1L }
                    var currentFuncName = sec.name
                    val funcCalls = linkedSetOf<String>()
                    val funcStrings = linkedSetOf<String>()

                    var off = 0
                    while (off + 4 <= disasmLen) {
                        val pc = sec.vaddr + off
                        funcAddrMap[pc]?.let { symName ->
                            if (funcCalls.isNotEmpty() || funcStrings.isNotEmpty()) {
                                appendPseudoFunction(pseudoFunctions, currentFuncName, funcCalls, funcStrings)
                                funcCalls.clear()
                                funcStrings.clear()
                            }
                            currentFuncName = symName
                            asm.appendLine()
                            asm.appendLine("<$symName>:")
                        }
                        val insn = buf.getInt(start + off)
                        val decoded = decodeArm64(pc, insn, adrpPages, funcAddrMap, rodataStrings)
                        decoded.resolvedCall?.let { funcCalls.add(it) }
                        decoded.resolvedString?.let { funcStrings.add(it) }
                        asm.appendLine("  %08x:  %08x  %s".format(pc, insn, decoded.text))
                        decodedInsns++
                        off += 4
                    }
                    if (funcCalls.isNotEmpty() || funcStrings.isNotEmpty()) {
                        appendPseudoFunction(pseudoFunctions, currentFuncName, funcCalls, funcStrings)
                    }
                } else if (machine == 0x28) {
                    var off = 0
                    while (off + 4 <= disasmLen) {
                        val pc = sec.vaddr + off
                        funcAddrMap[pc]?.let { symName ->
                            asm.appendLine()
                            asm.appendLine("<$symName>:")
                        }
                        val insn = buf.getInt(start + off)
                        asm.appendLine("  %08x:  %08x  %s".format(pc, insn, decodeArm32(pc, insn, funcAddrMap)))
                        decodedInsns++
                        off += 4
                    }
                } else {
                    var off = 0
                    while (off < disasmLen) {
                        val pc = sec.vaddr + off
                        funcAddrMap[pc]?.let { symName ->
                            asm.appendLine()
                            asm.appendLine("<$symName>:")
                        }
                        val b = bytes[start + off].toInt() and 0xFF
                        val mnem = when (b) {
                            0xC3 -> "ret"
                            0x90 -> "nop"
                            0xE8 -> "call rel32"
                            0xE9 -> "jmp rel32"
                            0xCC -> "int3"
                            else -> "db 0x%02x".format(b)
                        }
                        asm.appendLine("  %08x:  %02x  %s".format(pc, b, mnem))
                        decodedInsns++
                        off += if (b == 0xE8 || b == 0xE9) 5 else 1
                    }
                }
                asm.appendLine()
            }
        }

        val pseudoHeader = buildString {
            appendLine("// ===========================================================================")
            appendLine("// Reconstruction Pseudo-C / JNI pour : $libName ($arch)")
            appendLine("// DT_NEEDED : ${dtNeeded.joinToString(", ").ifEmpty { "aucune" }}")
            appendLine("// ===========================================================================")
            dtNeeded.forEach { appendLine("// #link \"$it\"") }
            appendLine()
            if (jniSymbols.isNotEmpty()) {
                appendLine("#include <jni.h>")
                jniSymbols.forEach { sym ->
                    when (sym) {
                        "JNI_OnLoad" -> appendLine("jint JNI_OnLoad(JavaVM* vm, void* reserved);")
                        "JNI_OnUnload" -> appendLine("void JNI_OnUnload(JavaVM* vm, void* reserved);")
                        else -> appendLine("JNIEXPORT void JNICALL $sym(JNIEnv* env, jobject thiz, ...); // -> ${sym.removePrefix("Java_").replace('_', '.')}")
                    }
                }
                appendLine()
            }
            if (exportedNames.isNotEmpty()) {
                appendLine("// Fonctions & symboles exportés (${exportedNames.size}) :")
                exportedNames.take(300).forEach { appendLine("extern void $it();") }
                appendLine()
            }
            if (pseudoFunctions.isNotEmpty()) {
                appendLine("// Corps pseudo-C reconstruits par corrélation d'appels & chaînes .rodata :")
                append(pseudoFunctions)
            } else if (rodataStrings.isNotEmpty()) {
                appendLine("// Chaînes clés .rodata extraites (${rodataStrings.size}) :")
                rodataStrings.values.take(120).forEach { appendLine("//   \"${it.take(140)}\"") }
            }
        }
        pseudoCOutFile.writeText(pseudoHeader, Charsets.UTF_8)

        val keyStrings = rodataStrings.values
            .filter { it.contains("/") || it.contains(".") || it.contains("JNI") || it.contains("persist.") || it.contains("ro.") || it.contains("vendor.") }
            .distinct()
            .take(25)

        return NativeLibDisasmReport(
            name = libName,
            abi = arch,
            sourcePath = sourcePath,
            is64Bit = is64,
            soname = soname,
            dtNeeded = dtNeeded.toList(),
            jniSymbols = jniSymbols.toList(),
            exportedSymbolsCount = exportedNames.size,
            importedSymbolsCount = importedNames.size,
            rodataStringsCount = rodataStrings.size,
            instructionsDecodedCount = decodedInsns,
            asmOutputRelPath = asmRelPath,
            pseudoCOutputRelPath = pseudoCRelPath,
            keyStringsSample = keyStrings,
            errorNote = truncatedTextNote
        )
    }

    private data class DecodedInsn(val text: String, val resolvedCall: String? = null, val resolvedString: String? = null)

    private fun decodeArm64(
        pc: Long,
        insn: Int,
        adrpPages: LongArray,
        funcMap: Map<Long, String>,
        rodataStrings: Map<Long, String>
    ): DecodedInsn {
        val rd = insn and 0x1F
        val rn = (insn ushr 5) and 0x1F
        val rm = (insn ushr 16) and 0x1F
        fun xReg(r: Int) = if (r == 31) "sp/xzr" else "x$r"

        return when {
            insn == 0xD503201F.toInt() -> DecodedInsn("nop")
            insn == 0xD65F03C0.toInt() -> DecodedInsn("ret")
            // ADRP Xd, page
            (insn and 0x9F000000.toInt()) == 0x90000000.toInt() -> {
                val immlo = ((insn ushr 29) and 0x3).toLong()
                val immhi = ((insn shr 5) and 0x7FFFF).toLong()
                val immSigned = ((immhi shl 2) or immlo) shl 43 shr 43
                val targetPage = (pc and -4096L) + (immSigned shl 12)
                if (rd < 31) adrpPages[rd] = targetPage
                DecodedInsn("adrp ${xReg(rd)}, #0x${targetPage.toString(16)}")
            }
            // ADD Xd, Xn, #imm12
            (insn and 0x7F000000) == 0x11000000 -> {
                val sf = (insn ushr 31) and 1
                val shift = ((insn ushr 22) and 1) * 12
                val imm12 = ((insn ushr 10) and 0xFFF).toLong() shl shift
                val sub = (insn and 0x40000000) != 0
                val mnem = if (sub) "sub" else "add"
                val rPrefix = if (sf == 1) "x" else "w"
                val basePage = if (!sub && sf == 1 && rn < 31) adrpPages[rn] else -1L
                val resolvedAddr = if (basePage >= 0L) basePage + imm12 else -1L
                val strHit = if (resolvedAddr >= 0L) rodataStrings[resolvedAddr] else null
                val comment = when {
                    strHit != null -> "  ; \"$strHit\""
                    resolvedAddr >= 0L -> "  ; @0x${resolvedAddr.toString(16)}"
                    else -> ""
                }
                DecodedInsn("$mnem $rPrefix$rd, $rPrefix$rn, #0x${imm12.toString(16)}$comment", resolvedString = strHit)
            }
            // B / BL imm26
            (insn and 0x7C000000) == 0x14000000 -> {
                val isCall = (insn ushr 31) != 0
                val imm26 = ((insn and 0x03FFFFFF) shl 6) shr 6
                val target = pc + (imm26.toLong() * 4L)
                val sym = funcMap[target]
                val mnem = if (isCall) "bl" else "b"
                val note = sym?.let { " <$it>" } ?: ""
                DecodedInsn("$mnem 0x${target.toString(16)}$note", resolvedCall = if (isCall) sym ?: "sub_${target.toString(16)}" else null)
            }
            // BR / BLR / RET Rn
            (insn and 0xFF9FFC1F.toInt()) == 0xD61F0000.toInt() -> {
                val opc = (insn ushr 21) and 0x3
                val mnem = when (opc) { 0 -> "br"; 1 -> "blr"; 2 -> "ret"; else -> "eret" }
                DecodedInsn("$mnem ${xReg(rn)}", resolvedCall = if (opc == 1) "indirect_${xReg(rn)}" else null)
            }
            // B.cond
            (insn and 0xFF000010.toInt()) == 0x54000000 -> {
                val imm19 = (((insn ushr 5) and 0x7FFFF) shl 13) shr 13
                val target = pc + (imm19.toLong() * 4L)
                val cond = COND_CODES[insn and 0xF]
                DecodedInsn("b.$cond 0x${target.toString(16)}")
            }
            // CBZ / CBNZ
            (insn and 0x7E000000) == 0x34000000 -> {
                val nz = (insn ushr 24) and 1
                val imm19 = (((insn ushr 5) and 0x7FFFF) shl 13) shr 13
                val target = pc + (imm19.toLong() * 4L)
                DecodedInsn("${if (nz == 1) "cbnz" else "cbz"} ${xReg(rd)}, 0x${target.toString(16)}")
            }
            // SVC #imm16
            (insn and 0xFFE0001F.toInt()) == 0xD4000001.toInt() -> {
                val imm16 = (insn ushr 5) and 0xFFFF
                DecodedInsn("svc #0x${imm16.toString(16)}  ; syscall", resolvedCall = "syscall_0x${imm16.toString(16)}")
            }
            // MOVZ / MOVK / MOVN
            (insn and 0x1F800000) == 0x12800000 -> {
                val imm16 = (insn ushr 5) and 0xFFFF
                val hw = ((insn ushr 21) and 3) * 16
                val opc = (insn ushr 29) and 3
                val mnem = when (opc) { 0 -> "movn"; 2 -> "movz"; 3 -> "movk"; else -> "mov" }
                DecodedInsn("$mnem ${xReg(rd)}, #0x${imm16.toString(16)}, lsl #$hw")
            }
            // LDR / STR unsigned offset (64/32-bit)
            (insn and 0x3B000000) == 0x39000000 -> {
                val isLoad = ((insn ushr 22) and 1) != 0
                val sizeShift = (insn ushr 30) and 3
                val imm = (((insn ushr 10) and 0xFFF).toLong()) shl sizeShift
                val basePage = if (rn < 31) adrpPages[rn] else -1L
                val resolvedAddr = if (basePage >= 0L) basePage + imm else -1L
                val symOrStr = rodataStrings[resolvedAddr]?.let { "  ; \"$it\"" }
                    ?: funcMap[resolvedAddr]?.let { "  ; <$it>" }
                    ?: ""
                DecodedInsn("${if (isLoad) "ldr" else "str"} ${xReg(rd)}, [${xReg(rn)}, #0x${imm.toString(16)}]$symOrStr")
            }
            // STP / LDP
            (insn and 0x3E000000) == 0x28000000 -> {
                val isLoad = ((insn ushr 22) and 1) != 0
                val rt2 = (insn ushr 10) and 0x1F
                val imm7 = (((insn ushr 15) and 0x7F) shl 25) shr 25
                DecodedInsn("${if (isLoad) "ldp" else "stp"} ${xReg(rd)}, ${xReg(rt2)}, [${xReg(rn)}, #${imm7 * 8}]")
            }
            // MOV / ORR shifted reg
            (insn and 0x7FE0FC00) == 0x2A0003E0 -> {
                DecodedInsn("mov ${xReg(rd)}, ${xReg(rm)}")
            }
            else -> DecodedInsn(".word 0x%08x".format(insn))
        }
    }

    private fun decodeArm32(pc: Long, insn: Int, funcMap: Map<Long, String>): String {
        val opClass = (insn ushr 24) and 0xF
        return when {
            insn == 0xE12FFF1E.toInt() -> "bx lr"
            (opClass == 0xA || opClass == 0xB) -> {
                val link = opClass == 0xB
                val imm24 = ((insn and 0x00FFFFFF) shl 8) shr 8
                val target = pc + 8L + (imm24.toLong() shl 2)
                val sym = funcMap[target]?.let { " <$it>" } ?: ""
                "${if (link) "bl" else "b"} 0x${target.toString(16)}$sym"
            }
            opClass == 0xF -> "svc #0x${(insn and 0xFFFFFF).toString(16)}"
            (insn and 0x0E000000) == 0x04000000 -> {
                val isLoad = (insn and (1 shl 20)) != 0
                val rd = (insn ushr 12) and 0xF
                val rn = (insn ushr 16) and 0xF
                "${if (isLoad) "ldr" else "str"} r$rd, [r$rn, #0x${(insn and 0xFFF).toString(16)}]"
            }
            (insn and 0x0FE00000) == 0x03A00000 -> "mov r${(insn ushr 12) and 0xF}, #0x${(insn and 0xFF).toString(16)}"
            else -> ".word 0x%08x".format(insn)
        }
    }

    private fun appendPseudoFunction(
        out: StringBuilder,
        funcName: String,
        calls: Set<String>,
        strings: Set<String>
    ) {
        out.appendLine("void $funcName(...) {")
        strings.take(20).forEach { s -> out.appendLine("    // const char* s = \"${s.take(120)}\";") }
        calls.take(30).forEach { c -> out.appendLine("    $c(...);") }
        out.appendLine("}\n")
    }

    private fun readCString(bytes: ByteArray, strTab: ElfSec, strOffset: Int): String? {
        if (strOffset < 0 || strOffset >= strTab.size) return null
        val start = (strTab.offset + strOffset).toInt()
        if (start < 0 || start >= bytes.size) return null
        var end = start
        val limit = (strTab.offset + strTab.size).coerceAtMost(bytes.size.toLong()).toInt()
        while (end < limit && bytes[end] != 0.toByte()) end++
        return if (end > start) String(bytes, start, end - start, Charsets.UTF_8) else null
    }

    private val COND_CODES = arrayOf(
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    )
}
