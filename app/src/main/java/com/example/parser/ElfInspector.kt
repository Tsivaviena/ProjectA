package com.example.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ElfInspectionResult(
    val isValidElf: Boolean,
    val arch: String,
    val is64Bit: Boolean,
    val soname: String?,
    val dtNeeded: List<String>,
    val jniSymbols: List<String>,
    val exportedSymbols: List<String>,
    val quasiHeaderText: String
)

object ElfInspector {

    private const val SHT_STRTAB = 3
    private const val SHT_DYNAMIC = 6
    private const val SHT_DYNSYM = 11

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_SONAME = 14L

    fun inspect(bytes: ByteArray, libName: String): ElfInspectionResult {
        if (bytes.size < 64 ||
            bytes[0] != 0x7F.toByte() ||
            bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() ||
            bytes[3] != 'F'.code.toByte()
        ) {
            return ElfInspectionResult(
                isValidElf = false,
                arch = "Inconnu",
                is64Bit = false,
                soname = null,
                dtNeeded = emptyList(),
                jniSymbols = emptyList(),
                exportedSymbols = emptyList(),
                quasiHeaderText = "// $libName : En-tête ELF invalide ou fichier tronqué"
            )
        }

        val eiClass = bytes[4].toInt() and 0xFF // 1 = 32-bit, 2 = 64-bit
        val eiData = bytes[5].toInt() and 0xFF  // 1 = LE, 2 = BE
        val is64 = eiClass == 2
        val order = if (eiData == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        val buf = ByteBuffer.wrap(bytes).order(order)

        val machine = buf.getShort(18).toInt() and 0xFFFF
        val arch = when (machine) {
            0x03 -> "x86"
            0x28 -> "armeabi-v7a (ARM32)"
            0x3E -> "x86_64"
            0xB7 -> "arm64-v8a (AArch64)"
            0xF3 -> "riscv64"
            else -> "ELF Machine 0x${machine.toString(16)}"
        }

        val shOff = if (is64) buf.getLong(40) else (buf.getInt(32).toLong() and 0xFFFFFFFFL)
        val shEntSize = (if (is64) buf.getShort(58) else buf.getShort(46)).toInt() and 0xFFFF
        val shNum = (if (is64) buf.getShort(60) else buf.getShort(48)).toInt() and 0xFFFF

        val sections = mutableListOf<SectionHeader>()
        if (shOff > 0 && shEntSize >= 40 && shNum in 1..4096) {
            for (i in 0 until shNum) {
                val off = (shOff + i.toLong() * shEntSize).toInt()
                if (off < 0 || off + shEntSize > bytes.size) break
                val shType = buf.getInt(off + 4)
                val shOffset = if (is64) buf.getLong(off + 24) else (buf.getInt(off + 16).toLong() and 0xFFFFFFFFL)
                val shSize = if (is64) buf.getLong(off + 32) else (buf.getInt(off + 20).toLong() and 0xFFFFFFFFL)
                val shLink = buf.getInt(off + (if (is64) 40 else 24))
                val shEntrySize = if (is64) buf.getLong(off + 56) else (buf.getInt(off + 36).toLong() and 0xFFFFFFFFL)
                sections.add(SectionHeader(i, shType, shOffset, shSize, shLink, shEntrySize))
            }
        }

        val dtNeeded = linkedSetOf<String>()
        var soname: String? = null
        val jniSymbols = linkedSetOf<String>()
        val exportedSymbols = linkedSetOf<String>()

        // Parse SHT_DYNAMIC for DT_NEEDED & DT_SONAME
        val dynSection = sections.firstOrNull { it.type == SHT_DYNAMIC }
        if (dynSection != null) {
            val strSec = sections.getOrNull(dynSection.link)
            if (strSec != null && dynSection.offset >= 0) {
                val step = if (is64) 16 else 8
                val maxEnd = (dynSection.offset + dynSection.size).coerceAtMost(bytes.size.toLong()).toInt()
                var pos = dynSection.offset.toInt()
                while (pos + step <= maxEnd) {
                    val tag = if (is64) buf.getLong(pos) else buf.getInt(pos).toLong()
                    val value = if (is64) buf.getLong(pos + 8) else (buf.getInt(pos + 4).toLong() and 0xFFFFFFFFL)
                    if (tag == DT_NULL) break
                    if (tag == DT_NEEDED) {
                        readCString(bytes, strSec, value.toInt())?.let { dtNeeded.add(it) }
                    } else if (tag == DT_SONAME) {
                        soname = readCString(bytes, strSec, value.toInt())
                    }
                    pos += step
                }
            }
        }

        // Parse SHT_DYNSYM for JNI & exported symbols
        val dynSymSection = sections.firstOrNull { it.type == SHT_DYNSYM }
        if (dynSymSection != null) {
            val strSec = sections.getOrNull(dynSymSection.link)
            val symEntSize = dynSymSection.entSize.toInt().coerceAtLeast(if (is64) 24 else 16)
            if (strSec != null && dynSymSection.offset >= 0) {
                val maxEnd = (dynSymSection.offset + dynSymSection.size).coerceAtMost(bytes.size.toLong()).toInt()
                var pos = dynSymSection.offset.toInt()
                var count = 0
                while (pos + symEntSize <= maxEnd && count < 8000) {
                    val stNameIdx = buf.getInt(pos)
                    val stInfo = if (is64) (bytes[pos + 4].toInt() and 0xFF) else (bytes[pos + 12].toInt() and 0xFF)
                    val stShndx = (if (is64) buf.getShort(pos + 6) else buf.getShort(pos + 14)).toInt() and 0xFFFF
                    val bind = stInfo ushr 4 // 1 = STB_GLOBAL, 2 = STB_WEAK
                    if (stNameIdx > 0 && stShndx != 0 && (bind == 1 || bind == 2)) {
                        val symName = readCString(bytes, strSec, stNameIdx)
                        if (!symName.isNullOrBlank()) {
                            if (symName.startsWith("Java_") || symName == "JNI_OnLoad" || symName == "JNI_OnUnload") {
                                jniSymbols.add(symName)
                            }
                            if (exportedSymbols.size < 250) {
                                exportedSymbols.add(symName)
                            }
                        }
                    }
                    pos += symEntSize
                    count++
                }
            }
        }

        val quasi = buildString {
            appendLine("// =====================================================")
            appendLine("// Quasi-Header C/JNI généré hors-ligne pour : $libName")
            appendLine("// Architecture : $arch (${if (is64) "64-bit" else "32-bit"})")
            if (soname != null) appendLine("// DT_SONAME    : $soname")
            appendLine("// =====================================================")
            appendLine()
            if (dtNeeded.isNotEmpty()) {
                appendLine("// Dépendances dynamiques obligatoires (DT_NEEDED) :")
                dtNeeded.forEach { appendLine("//   #link \"$it\"") }
                appendLine()
            }
            if (jniSymbols.isNotEmpty()) {
                appendLine("#include <jni.h>")
                appendLine()
                appendLine("// Points d'entrée JNI détectés :")
                jniSymbols.forEach { sym ->
                    if (sym == "JNI_OnLoad") {
                        appendLine("jint JNI_OnLoad(JavaVM* vm, void* reserved);")
                    } else if (sym.startsWith("Java_")) {
                        val readable = sym.removePrefix("Java_").replace("_", ".")
                        appendLine("// Méthode Java liée : $readable")
                        appendLine("JNIEXPORT void JNICALL $sym(JNIEnv* env, jobject thiz, ...);")
                    } else {
                        appendLine("extern \"C\" void $sym(void);")
                    }
                }
                appendLine()
            }
            if (exportedSymbols.isNotEmpty()) {
                appendLine("// Symboles exportés (échantillon ${exportedSymbols.size}) :")
                exportedSymbols.take(100).forEach { sym ->
                    appendLine("extern \"C\" /* exported */ void $sym();")
                }
            }
        }

        return ElfInspectionResult(
            isValidElf = true,
            arch = arch,
            is64Bit = is64,
            soname = soname,
            dtNeeded = dtNeeded.toList(),
            jniSymbols = jniSymbols.toList(),
            exportedSymbols = exportedSymbols.toList(),
            quasiHeaderText = quasi
        )
    }

    private fun readCString(bytes: ByteArray, strTab: SectionHeader, strOffset: Int): String? {
        if (strOffset < 0 || strOffset >= strTab.size) return null
        val start = (strTab.offset + strOffset).toInt()
        if (start < 0 || start >= bytes.size) return null
        var end = start
        val limit = (strTab.offset + strTab.size).coerceAtMost(bytes.size.toLong()).toInt()
        while (end < limit && bytes[end] != 0.toByte()) {
            end++
        }
        return if (end > start) String(bytes, start, end - start, Charsets.UTF_8) else null
    }

    private data class SectionHeader(
        val index: Int,
        val type: Int,
        val offset: Long,
        val size: Long,
        val link: Int,
        val entSize: Long
    )
}
