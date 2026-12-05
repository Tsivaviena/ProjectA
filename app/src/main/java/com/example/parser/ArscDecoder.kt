package com.example.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ArscEntry(
    val resourceId: Int,
    val packageName: String,
    val typeName: String,
    val entryName: String,
    val valueText: String,
    val configDesc: String
)

data class DecodedArscTable(
    val idToRef: Map<Int, String>,
    val idToValue: Map<Int, String>,
    val entries: List<ArscEntry>
) {
    fun buildTableSummary(): String = buildString {
        appendLine("# Table des ressources ARSC (${entries.size} entrées résolues)")
        entries.groupBy { it.typeName }.forEach { (type, list) ->
            appendLine("\n## [$type] (${list.size})")
            list.distinctBy { it.resourceId to it.valueText }.take(1500).forEach { e ->
                val hex = "0x${e.resourceId.toUInt().toString(16).padStart(8, '0')}"
                appendLine("$hex  @${e.typeName}/${e.entryName}  =  ${e.valueText}")
            }
        }
    }

    fun buildValuesXmlFiles(): Map<String, String> {
        val out = linkedMapOf<String, String>()
        val grouped = entries.distinctBy { it.resourceId }.groupBy { it.typeName }
        for (type in listOf("string", "bool", "integer", "color", "dimen")) {
            val list = grouped[type] ?: continue
            val tag = type
            val xml = buildString {
                appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
                appendLine("<resources>")
                list.forEach { e ->
                    appendLine("    <$tag name=\"${escapeXml(e.entryName)}\">${escapeXml(e.valueText)}</$tag>")
                }
                appendLine("</resources>")
            }
            out["res/values/${type}s.xml"] = xml
        }
        return out
    }

    private fun escapeXml(s: String): String =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
}

object ArscDecoder {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201
    private const val RES_TABLE_TYPE_SPEC_TYPE = 0x0202

    private const val FLAG_UTF8 = 1 shl 8
    private const val ENTRY_FLAG_COMPLEX = 0x0001
    private const val TYPE_FLAG_SPARSE = 0x01

    fun parse(bytes: ByteArray): DecodedArscTable {
        if (bytes.size < 12) return DecodedArscTable(emptyMap(), emptyMap(), emptyList())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.getShort(0).toInt() and 0xFFFF
        if (rootType != RES_TABLE_TYPE) return DecodedArscTable(emptyMap(), emptyMap(), emptyList())
        val rootHeaderSize = (buf.getShort(2).toInt() and 0xFFFF).coerceAtLeast(12)
        val totalSize = buf.getInt(4).coerceIn(12, bytes.size)

        var globalStrings: List<String> = emptyList()
        val idToRef = linkedMapOf<Int, String>()
        val idToValue = linkedMapOf<Int, String>()
        val entries = mutableListOf<ArscEntry>()

        var offset = rootHeaderSize
        while (offset + 8 <= totalSize) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val chunkHeaderSize = (buf.getShort(offset + 2).toInt() and 0xFFFF).coerceAtLeast(8)
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || offset + chunkSize > totalSize) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    globalStrings = parseStringPool(bytes, offset)
                }
                RES_TABLE_PACKAGE_TYPE -> {
                    parsePackageChunk(
                        bytes = bytes,
                        buf = buf,
                        pkgOffset = offset,
                        pkgHeaderSize = chunkHeaderSize,
                        pkgEnd = offset + chunkSize,
                        globalStrings = globalStrings,
                        idToRef = idToRef,
                        idToValue = idToValue,
                        outEntries = entries
                    )
                }
            }
            offset += chunkSize
        }

        return DecodedArscTable(idToRef, idToValue, entries)
    }

    private fun parsePackageChunk(
        bytes: ByteArray,
        buf: ByteBuffer,
        pkgOffset: Int,
        pkgHeaderSize: Int,
        pkgEnd: Int,
        globalStrings: List<String>,
        idToRef: MutableMap<Int, String>,
        idToValue: MutableMap<Int, String>,
        outEntries: MutableList<ArscEntry>
    ) {
        if (pkgOffset + 268 > pkgEnd) return
        val pkgId = buf.getInt(pkgOffset + 8)
        val pkgNameBytes = ByteArray(256)
        System.arraycopy(bytes, pkgOffset + 12, pkgNameBytes, 0, 256)
        val pkgName = String(pkgNameBytes, Charsets.UTF_16LE).substringBefore('\u0000')

        val typeStringsRel = buf.getInt(pkgOffset + 268)
        val keyStringsRel = buf.getInt(pkgOffset + 276)

        val typeStrings = if (typeStringsRel > 0 && pkgOffset + typeStringsRel < pkgEnd) {
            parseStringPool(bytes, pkgOffset + typeStringsRel)
        } else emptyList()

        val keyStrings = if (keyStringsRel > 0 && pkgOffset + keyStringsRel < pkgEnd) {
            parseStringPool(bytes, pkgOffset + keyStringsRel)
        } else emptyList()

        var offset = pkgOffset + pkgHeaderSize
        while (offset + 8 <= pkgEnd) {
            val cType = buf.getShort(offset).toInt() and 0xFFFF
            val cHeaderSize = (buf.getShort(offset + 2).toInt() and 0xFFFF).coerceAtLeast(8)
            val cSize = buf.getInt(offset + 4)
            if (cSize < 8 || offset + cSize > pkgEnd) break

            if (cType == RES_TABLE_TYPE_TYPE && offset + 20 <= offset + cSize) {
                val typeId = bytes[offset + 8].toInt() and 0xFF
                val flags = bytes[offset + 9].toInt() and 0xFF
                val entryCount = buf.getInt(offset + 12).coerceIn(0, 100_000)
                val entriesStart = buf.getInt(offset + 16)
                val typeName = typeStrings.getOrNull(typeId - 1) ?: "type_$typeId"
                val isSparse = (flags and TYPE_FLAG_SPARSE) != 0

                val offsetsTableStart = offset + cHeaderSize
                val entriesDataBase = offset + entriesStart

                for (i in 0 until entryCount) {
                    if (outEntries.size >= 40_000) break
                    val entryIndex: Int
                    val entryRelOffset: Int
                    if (isSparse) {
                        val slot = offsetsTableStart + i * 4
                        if (slot + 4 > offset + cSize) break
                        entryIndex = buf.getShort(slot).toInt() and 0xFFFF
                        entryRelOffset = (buf.getShort(slot + 2).toInt() and 0xFFFF) * 4
                    } else {
                        val slot = offsetsTableStart + i * 4
                        if (slot + 4 > offset + cSize) break
                        entryIndex = i
                        entryRelOffset = buf.getInt(slot)
                    }
                    if (entryRelOffset == -1 || entryRelOffset < 0) continue

                    val entryPos = entriesDataBase + entryRelOffset
                    if (entryPos + 8 > offset + cSize) continue

                    val resEntrySize = (buf.getShort(entryPos).toInt() and 0xFFFF).coerceAtLeast(8)
                    val resFlags = buf.getShort(entryPos + 2).toInt() and 0xFFFF
                    val keyIdx = buf.getInt(entryPos + 4)
                    val entryName = keyStrings.getOrNull(keyIdx) ?: "res_${entryIndex}"
                    val resId = (pkgId shl 24) or (typeId shl 16) or entryIndex

                    idToRef.putIfAbsent(resId, "@$typeName/$entryName")

                    val valText = if ((resFlags and ENTRY_FLAG_COMPLEX) != 0) {
                        "<bag/style>"
                    } else {
                        val valPos = entryPos + resEntrySize
                        if (valPos + 8 <= offset + cSize) {
                            val dataType = bytes[valPos + 3].toInt() and 0xFF
                            val data = buf.getInt(valPos + 4)
                            formatResValue(dataType, data, globalStrings, idToRef)
                        } else ""
                    }
                    if (valText.isNotEmpty()) {
                        idToValue.putIfAbsent(resId, valText)
                    }
                    outEntries.add(
                        ArscEntry(
                            resourceId = resId,
                            packageName = pkgName,
                            typeName = typeName,
                            entryName = entryName,
                            valueText = valText,
                            configDesc = if (isSparse) "sparse" else "default"
                        )
                    )
                }
            } else if (cType == RES_TABLE_TYPE_SPEC_TYPE) {
                // Spec metadata only
            }
            offset += cSize
        }
    }

    private fun formatResValue(
        dataType: Int,
        data: Int,
        globalStrings: List<String>,
        idToRef: Map<Int, String>
    ): String {
        return when (dataType) {
            0x01 -> idToRef[data] ?: "@0x${data.toUInt().toString(16).padStart(8, '0')}"
            0x03 -> globalStrings.getOrNull(data) ?: ""
            0x04 -> java.lang.Float.intBitsToFloat(data).toString()
            0x05 -> "${(data ushr 8)}px/dp"
            0x10 -> data.toString()
            0x11 -> "0x${data.toUInt().toString(16)}"
            0x12 -> if (data != 0) "true" else "false"
            in 0x1C..0x1F -> "#${data.toUInt().toString(16).padStart(8, '0')}"
            else -> ""
        }
    }

    private fun parseStringPool(bytes: ByteArray, offset: Int): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        if (offset + 28 > bytes.size) return emptyList()
        val stringCount = buf.getInt(offset + 8).coerceIn(0, 200_000)
        val flags = buf.getInt(offset + 16)
        val stringsStart = buf.getInt(offset + 20)
        val isUtf8 = (flags and FLAG_UTF8) != 0

        val result = ArrayList<String>(stringCount)
        val offsetsStart = offset + 28
        val dataBase = offset + stringsStart

        for (i in 0 until stringCount) {
            if (offsetsStart + i * 4 + 4 > bytes.size) break
            val strRelOffset = buf.getInt(offsetsStart + i * 4)
            val strPos = dataBase + strRelOffset
            if (strPos < 0 || strPos >= bytes.size) {
                result.add("")
                continue
            }
            val decoded = if (isUtf8) readUtf8(bytes, strPos) else readUtf16(bytes, strPos)
            result.add(decoded)
        }
        return result
    }

    private fun readUtf8(bytes: ByteArray, start: Int): String {
        var pos = start
        if (pos >= bytes.size) return ""
        val cLen = bytes[pos++].toInt() and 0xFF
        if ((cLen and 0x80) != 0 && pos < bytes.size) pos++
        if (pos >= bytes.size) return ""
        var bLen = bytes[pos++].toInt() and 0xFF
        if ((bLen and 0x80) != 0 && pos < bytes.size) {
            val low = bytes[pos++].toInt() and 0xFF
            bLen = ((bLen and 0x7F) shl 8) or low
        }
        val safeLen = bLen.coerceIn(0, (bytes.size - pos).coerceAtLeast(0))
        return String(bytes, pos, safeLen, Charsets.UTF_8)
    }

    private fun readUtf16(bytes: ByteArray, start: Int): String {
        if (start + 2 > bytes.size) return ""
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var pos = start
        var len = buf.getShort(pos).toInt() and 0xFFFF
        pos += 2
        if ((len and 0x8000) != 0) {
            if (pos + 2 > bytes.size) return ""
            val low = buf.getShort(pos).toInt() and 0xFFFF
            pos += 2
            len = ((len and 0x7FFF) shl 16) or low
        }
        val byteLen = (len * 2).coerceIn(0, (bytes.size - pos).coerceAtLeast(0))
        return String(bytes, pos, byteLen, Charsets.UTF_16LE)
    }
}
