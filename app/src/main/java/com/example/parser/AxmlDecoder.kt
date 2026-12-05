package com.example.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class DecodedManifest(
    val xmlText: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val sharedUserId: String?,
    val appLabel: String?,
    val usesPermissions: List<String>,
    val declaredPermissions: List<String>,
    val usesLibraries: List<String>,
    val usesOptionalLibraries: List<String>,
    val usesNativeLibraries: List<String> = emptyList(),
    val usesOptionalNativeLibraries: List<String> = emptyList(),
    val usesFeatures: List<String> = emptyList(),
    val metaData: Map<String, String> = emptyMap(),
    val providerAuthorities: List<String> = emptyList(),
    val intentActions: List<String> = emptyList(),
    val minSdkVersion: String? = null,
    val targetSdkVersion: String? = null,
    val processName: String? = null,
    val activities: List<String>,
    val services: List<String>,
    val receivers: List<String>,
    val providers: List<String>,
    val isOverlay: Boolean,
    val overlayTargetPackage: String?
)

object AxmlDecoder {

    private const val CHUNK_AXML_FILE = 0x00080003
    private const val CHUNK_STRING_POOL = 0x001C0001
    private const val CHUNK_RESOURCE_MAP = 0x00080180
    private const val CHUNK_START_NAMESPACE = 0x00100100
    private const val CHUNK_END_NAMESPACE = 0x00100101
    private const val CHUNK_START_TAG = 0x00100102
    private const val CHUNK_END_TAG = 0x00100103
    private const val CHUNK_TEXT = 0x00100104

    private const val FLAG_UTF8 = 1 shl 8

    private const val TYPE_NULL = 0x00
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_FLOAT = 0x04
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    fun parseManifest(
        bytes: ByteArray,
        resourceNames: Map<Int, String> = emptyMap()
    ): DecodedManifest {
        if (bytes.size < 8) {
            val plain = bytes.toString(Charsets.UTF_8)
            if (plain.trimStart().startsWith("<")) {
                return parsePlainXmlFallback(plain)
            }
            return emptyManifest("<manifest-invalide/>")
        }

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val header = buf.getInt(0)
        // Standard AXML header type is 0x0003 (lower 16 bits)
        if ((header and 0xFFFF) != 0x0003) {
            val plain = bytes.toString(Charsets.UTF_8)
            if (plain.trimStart().startsWith("<")) {
                return parsePlainXmlFallback(plain)
            }
            return emptyManifest("<!-- Format AXML non reconnu (header=0x${header.toString(16)}) -->")
        }

        val fileSize = buf.getInt(4).coerceAtMost(bytes.size)
        var offset = 8
        var strings: List<String> = emptyList()
        val xmlBuilder = StringBuilder()
        var indent = 0

        var packageName = ""
        var versionName = ""
        var versionCode = 0L
        var sharedUserId: String? = null
        var appLabel: String? = null
        val usesPermissions = linkedSetOf<String>()
        val declaredPermissions = linkedSetOf<String>()
        val usesLibraries = linkedSetOf<String>()
        val usesOptionalLibraries = linkedSetOf<String>()
        val usesNativeLibraries = linkedSetOf<String>()
        val usesOptionalNativeLibraries = linkedSetOf<String>()
        val usesFeatures = linkedSetOf<String>()
        val metaData = linkedMapOf<String, String>()
        val providerAuthorities = linkedSetOf<String>()
        val intentActions = linkedSetOf<String>()
        var minSdkVersion: String? = null
        var targetSdkVersion: String? = null
        var processName: String? = null
        val activities = linkedSetOf<String>()
        val services = linkedSetOf<String>()
        val receivers = linkedSetOf<String>()
        val providers = linkedSetOf<String>()
        var isOverlay = false
        var overlayTargetPackage: String? = null

        val namespaces = mutableMapOf<String, String>()
        var rootTagEmitted = false

        try {
            while (offset + 8 <= fileSize) {
                val chunkType = buf.getInt(offset)
                val chunkHeaderSize = (buf.getShort(offset + 2).toInt() and 0xFFFF).coerceAtLeast(16)
                val chunkSize = buf.getInt(offset + 4)
                if (chunkSize < 8 || offset + chunkSize > fileSize) break

                when (chunkType and 0xFFFF) {
                    0x0001 -> { // RES_STRING_POOL_TYPE
                        strings = parseStringPool(bytes, offset)
                    }
                    0x0180 -> { // RES_XML_RESOURCE_MAP_TYPE
                        // Skip resource ID map
                    }
                    0x0100 -> { // START_NAMESPACE
                        if (offset + 24 <= fileSize) {
                            val prefixIdx = buf.getInt(offset + 16)
                            val uriIdx = buf.getInt(offset + 20)
                            val prefix = strings.getOrNull(prefixIdx)
                            val uri = strings.getOrNull(uriIdx)
                            if (!prefix.isNullOrEmpty() && !uri.isNullOrEmpty()) {
                                namespaces[uri] = prefix
                            }
                        }
                    }
                    0x0102 -> { // START_TAG
                        if (offset + 36 <= fileSize) {
                            val nsIdx = buf.getInt(offset + 16)
                            val nameIdx = buf.getInt(offset + 20)
                            val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                            val attrSize = (buf.getShort(offset + 26).toInt() and 0xFFFF).coerceAtLeast(20)
                            val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF

                            val tagName = strings.getOrNull(nameIdx) ?: "tag"
                            val tagNs = strings.getOrNull(nsIdx)
                            val tagPrefix = tagNs?.let { namespaces[it] }
                            val fullTag = if (!tagPrefix.isNullOrEmpty()) "$tagPrefix:$tagName" else tagName

                            val attrs = mutableMapOf<String, String>()
                            xmlBuilder.append("  ".repeat(indent)).append("<").append(fullTag)

                            if (!rootTagEmitted && namespaces.isNotEmpty()) {
                                namespaces.forEach { (uri, prefix) ->
                                    xmlBuilder.append(" xmlns:").append(prefix).append("=\"").append(uri).append("\"")
                                }
                                rootTagEmitted = true
                            }

                            var attrOffset = offset + chunkHeaderSize + attrStart
                            for (i in 0 until attrCount) {
                                if (attrOffset + 20 > offset + chunkSize) break
                                val aNsIdx = buf.getInt(attrOffset)
                                val aNameIdx = buf.getInt(attrOffset + 4)
                                val aRawValIdx = buf.getInt(attrOffset + 8)
                                val aDataType = (buf.get(attrOffset + 15).toInt() and 0xFF)
                                val aData = buf.getInt(attrOffset + 16)

                                val aName = strings.getOrNull(aNameIdx) ?: "attr_$i"
                                val aNs = strings.getOrNull(aNsIdx)
                                val aPrefix = aNs?.let { namespaces[it] }
                                val displayAttrName = if (!aPrefix.isNullOrEmpty()) "$aPrefix:$aName" else aName

                                val valueStr = formatAttrValue(aDataType, aData, aRawValIdx, strings, resourceNames)
                                attrs[aName] = valueStr
                                xmlBuilder.append("\n").append("  ".repeat(indent + 1))
                                    .append(displayAttrName).append("=\"").append(escapeXml(valueStr)).append("\"")

                                attrOffset += attrSize
                            }
                            xmlBuilder.append(">\n")
                            indent++

                            // Collect semantic metadata
                            when (tagName) {
                                "manifest" -> {
                                    packageName = attrs["package"].orEmpty()
                                    versionName = attrs["versionName"].orEmpty()
                                    versionCode = attrs["versionCode"]?.toLongOrNull() ?: 0L
                                    sharedUserId = attrs["sharedUserId"]?.takeIf { it.isNotBlank() }
                                }
                                "uses-sdk" -> {
                                    minSdkVersion = attrs["minSdkVersion"]
                                    targetSdkVersion = attrs["targetSdkVersion"]
                                }
                                "application" -> {
                                    val lbl = attrs["label"]
                                    if (!lbl.isNullOrBlank() && !lbl.startsWith("@0x")) {
                                        appLabel = lbl
                                    }
                                    processName = attrs["process"]?.takeIf { it.isNotBlank() }
                                }
                                "uses-permission", "uses-permission-sdk-23" -> {
                                    attrs["name"]?.let { usesPermissions.add(it) }
                                }
                                "permission" -> {
                                    attrs["name"]?.let { declaredPermissions.add(it) }
                                }
                                "uses-library" -> {
                                    val libName = attrs["name"]
                                    val required = attrs["required"]?.lowercase() != "false"
                                    if (!libName.isNullOrBlank()) {
                                        if (required) usesLibraries.add(libName)
                                        else usesOptionalLibraries.add(libName)
                                    }
                                }
                                "uses-native-library" -> {
                                    val libName = attrs["name"]
                                    val required = attrs["required"]?.lowercase() != "false"
                                    if (!libName.isNullOrBlank()) {
                                        if (required) usesNativeLibraries.add(libName)
                                        else usesOptionalNativeLibraries.add(libName)
                                    }
                                }
                                "uses-feature" -> {
                                    attrs["name"]?.takeIf { it.isNotBlank() }?.let { usesFeatures.add(it) }
                                }
                                "meta-data" -> {
                                    val k = attrs["name"]
                                    val v = attrs["value"] ?: attrs["resource"]
                                    if (!k.isNullOrBlank() && !v.isNullOrBlank()) {
                                        metaData[k] = v
                                    }
                                }
                                "action" -> {
                                    attrs["name"]?.takeIf { it.isNotBlank() }?.let { intentActions.add(it) }
                                }
                                "activity", "activity-alias" -> attrs["name"]?.let { activities.add(it) }
                                "service" -> attrs["name"]?.let { services.add(it) }
                                "receiver" -> attrs["name"]?.let { receivers.add(it) }
                                "provider" -> {
                                    attrs["name"]?.let { providers.add(it) }
                                    attrs["authorities"]?.split(';')?.map { it.trim() }?.filter { it.isNotEmpty() }
                                        ?.forEach { providerAuthorities.add(it) }
                                }
                                "overlay" -> {
                                    isOverlay = true
                                    overlayTargetPackage = attrs["targetPackage"]
                                }
                            }
                        }
                    }
                    0x0103 -> { // END_TAG
                        if (offset + 24 <= fileSize) {
                            val nsIdx = buf.getInt(offset + 16)
                            val nameIdx = buf.getInt(offset + 20)
                            val tagName = strings.getOrNull(nameIdx) ?: "tag"
                            val tagNs = strings.getOrNull(nsIdx)
                            val tagPrefix = tagNs?.let { namespaces[it] }
                            val fullTag = if (!tagPrefix.isNullOrEmpty()) "$tagPrefix:$tagName" else tagName
                            indent = (indent - 1).coerceAtLeast(0)
                            xmlBuilder.append("  ".repeat(indent)).append("</").append(fullTag).append(">\n")
                        }
                    }
                    0x0104 -> { // TEXT
                        if (offset + 20 <= fileSize) {
                            val textIdx = buf.getInt(offset + 16)
                            val txt = strings.getOrNull(textIdx)
                            if (!txt.isNullOrBlank()) {
                                xmlBuilder.append("  ".repeat(indent)).append(escapeXml(txt)).append("\n")
                            }
                        }
                    }
                }
                offset += chunkSize
            }
        } catch (_: Exception) {
            // Keep partial decoded manifest cleanly
        }

        return DecodedManifest(
            xmlText = xmlBuilder.toString().ifBlank { "<!-- AndroidManifest décodé vide -->" },
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            sharedUserId = sharedUserId,
            appLabel = appLabel,
            usesPermissions = usesPermissions.toList(),
            declaredPermissions = declaredPermissions.toList(),
            usesLibraries = usesLibraries.toList(),
            usesOptionalLibraries = usesOptionalLibraries.toList(),
            usesNativeLibraries = usesNativeLibraries.toList(),
            usesOptionalNativeLibraries = usesOptionalNativeLibraries.toList(),
            usesFeatures = usesFeatures.toList(),
            metaData = metaData,
            providerAuthorities = providerAuthorities.toList(),
            intentActions = intentActions.toList(),
            minSdkVersion = minSdkVersion,
            targetSdkVersion = targetSdkVersion,
            processName = processName,
            activities = activities.toList(),
            services = services.toList(),
            receivers = receivers.toList(),
            providers = providers.toList(),
            isOverlay = isOverlay,
            overlayTargetPackage = overlayTargetPackage
        )
    }

    private fun parseStringPool(bytes: ByteArray, offset: Int): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        if (offset + 28 > bytes.size) return emptyList()
        val stringCount = buf.getInt(offset + 8).coerceIn(0, 100_000)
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
            val decoded = if (isUtf8) readUtf8String(bytes, strPos) else readUtf16String(bytes, strPos)
            result.add(decoded)
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, start: Int): String {
        var pos = start
        // 1. UTF-16 char length (varint)
        if (pos >= bytes.size) return ""
        var charLen = bytes[pos++].toInt() and 0xFF
        if ((charLen and 0x80) != 0 && pos < bytes.size) {
            pos++
        }
        // 2. UTF-8 byte length (varint)
        if (pos >= bytes.size) return ""
        var byteLen = bytes[pos++].toInt() and 0xFF
        if ((byteLen and 0x80) != 0 && pos < bytes.size) {
            val low = bytes[pos++].toInt() and 0xFF
            byteLen = ((byteLen and 0x7F) shl 8) or low
        }
        val safeLen = byteLen.coerceIn(0, (bytes.size - pos).coerceAtLeast(0))
        return String(bytes, pos, safeLen, Charsets.UTF_8)
    }

    private fun readUtf16String(bytes: ByteArray, start: Int): String {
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

    private fun formatAttrValue(
        type: Int,
        data: Int,
        rawStringIdx: Int,
        strings: List<String>,
        resourceNames: Map<Int, String>
    ): String {
        if (rawStringIdx >= 0 && rawStringIdx < strings.size) {
            return strings[rawStringIdx]
        }
        return when (type) {
            TYPE_STRING -> strings.getOrNull(data) ?: ""
            TYPE_REFERENCE -> resourceNames[data] ?: "@0x${data.toUInt().toString(16).padStart(8, '0')}"
            TYPE_INT_DEC -> data.toString()
            TYPE_INT_HEX -> "0x${data.toUInt().toString(16)}"
            TYPE_INT_BOOLEAN -> if (data != 0) "true" else "false"
            TYPE_FLOAT -> java.lang.Float.intBitsToFloat(data).toString()
            TYPE_NULL -> ""
            else -> "0x${data.toUInt().toString(16)}"
        }
    }

    private fun escapeXml(input: String): String {
        return input
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
    }

    private fun parsePlainXmlFallback(plain: String): DecodedManifest {
        val pkg = Regex("package=\"([^\"]+)\"").find(plain)?.groupValues?.get(1).orEmpty()
        val verName = Regex("versionName=\"([^\"]+)\"").find(plain)?.groupValues?.get(1).orEmpty()
        val verCode = Regex("versionCode=\"(\\d+)\"").find(plain)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
        val sharedUid = Regex("sharedUserId=\"([^\"]+)\"").find(plain)?.groupValues?.get(1)
        val perms = Regex("<uses-permission[^>]*android:name=\"([^\"]+)\"").findAll(plain).map { it.groupValues[1] }.toList()
        val libs = Regex("<uses-library[^>]*android:name=\"([^\"]+)\"").findAll(plain).map { it.groupValues[1] }.toList()
        return DecodedManifest(
            xmlText = plain,
            packageName = pkg,
            versionName = verName,
            versionCode = verCode,
            sharedUserId = sharedUid,
            appLabel = null,
            usesPermissions = perms,
            declaredPermissions = emptyList(),
            usesLibraries = libs,
            usesOptionalLibraries = emptyList(),
            activities = emptyList(),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            isOverlay = "<overlay" in plain,
            overlayTargetPackage = Regex("targetPackage=\"([^\"]+)\"").find(plain)?.groupValues?.get(1)
        )
    }

    private fun emptyManifest(xml: String) = DecodedManifest(
        xmlText = xml,
        packageName = "",
        versionName = "",
        versionCode = 0L,
        sharedUserId = null,
        appLabel = null,
        usesPermissions = emptyList(),
        declaredPermissions = emptyList(),
        usesLibraries = emptyList(),
        usesOptionalLibraries = emptyList(),
        activities = emptyList(),
        services = emptyList(),
        receivers = emptyList(),
        providers = emptyList(),
        isOverlay = false,
        overlayTargetPackage = null
    )
}
