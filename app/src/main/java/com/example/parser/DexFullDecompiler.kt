package com.example.parser

import com.example.system.PathConfinement
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class DexFullDumpStats(
    val dexFilesProcessed: Int = 0,
    val totalClassesDecompiled: Int = 0,
    val totalMethodsCount: Int = 0,
    val totalFieldsCount: Int = 0,
    val packageClassCounts: Map<String, Int> = emptyMap(),
    val referencedExternalTypes: Set<String> = emptySet(),
    val aidlAndBinderClasses: List<String> = emptyList(),
    val reflectionHints: List<String> = emptyList(),
    val urlsAndEndpoints: List<String> = emptyList(),
    val nativeMethods: List<String> = emptyList(),
    val oemApis: List<String> = emptyList(),
    val systemProperties: List<String> = emptyList(),
    val settingsKeys: List<String> = emptyList(),
    val serviceBindings: List<String> = emptyList(),
    val sampleClassPaths: List<String> = emptyList()
)

object DexFullDecompiler {

    fun decompileDexToDirectories(
        bytes: ByteArray,
        dexLabel: String,
        srcOutDir: File,
        smaliOutDir: File,
        appPackagePrefix: String = ""
    ): DexFullDumpStats {
        if (bytes.size < 112 ||
            bytes[0] != 'd'.code.toByte() ||
            bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() ||
            bytes[3] != '\n'.code.toByte()
        ) {
            return DexFullDumpStats()
        }

        val version = String(bytes, 4, 3, Charsets.US_ASCII)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val stringIdsSize = buf.getInt(56).coerceIn(0, 300_000)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64).coerceIn(0, 150_000)
        val typeIdsOff = buf.getInt(68)
        val protoIdsSize = buf.getInt(72).coerceIn(0, 150_000)
        val protoIdsOff = buf.getInt(76)
        val fieldIdsSize = buf.getInt(80).coerceIn(0, 250_000)
        val fieldIdsOff = buf.getInt(84)
        val methodIdsSize = buf.getInt(88).coerceIn(0, 300_000)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96).coerceIn(0, 150_000)
        val classDefsOff = buf.getInt(100)

        val strings = Array(stringIdsSize) { idx ->
            val idOff = stringIdsOff + idx * 4
            if (idOff + 4 > bytes.size) "" else readMutf8String(bytes, buf.getInt(idOff))
        }
        val types = Array(typeIdsSize) { idx ->
            val idOff = typeIdsOff + idx * 4
            if (idOff + 4 > bytes.size) "" else strings.getOrNull(buf.getInt(idOff)) ?: ""
        }

        val definedClassNames = HashSet<String>(classDefsSize * 2 + 1)
        val aidlClasses = linkedSetOf<String>()
        val packageCounts = linkedMapOf<String, Int>()
        val nativeMethods = linkedSetOf<String>()
        val reflectionHints = linkedSetOf<String>()
        val urlsAndEndpoints = linkedSetOf<String>()
        val oemApis = linkedSetOf<String>()
        val sysProps = linkedSetOf<String>()
        val settingsKeys = linkedSetOf<String>()
        val services = linkedSetOf<String>()
        val samplePaths = mutableListOf<String>()

        for (s in strings) {
            when {
                (s.startsWith("http://") || s.startsWith("https://") || s.startsWith("content://") ||
                    s.startsWith("file:///")) && s.length in 10..180 && !s.contains(' ') -> {
                    urlsAndEndpoints.add(s)
                }
                (s.startsWith("ro.") || s.startsWith("persist.") || s.startsWith("sys.") ||
                    s.startsWith("vendor.") || s.startsWith("debug.")) &&
                    s.length in 5..90 && !s.contains(' ') && s.count { it == '.' } >= 2 -> {
                    sysProps.add(s)
                }
            }
        }

        fun resolveType(idx: Int): String = descriptorToJava(types.getOrNull(idx) ?: "java.lang.Object")

        fun resolveProtoParams(protoIdx: Int): Pair<String, List<String>> {
            val pOff = protoIdsOff + protoIdx * 12
            if (protoIdx !in 0 until protoIdsSize || pOff + 12 > bytes.size) return "void" to emptyList()
            val retType = resolveType(buf.getInt(pOff + 4))
            val paramsOff = buf.getInt(pOff + 8)
            if (paramsOff <= 0 || paramsOff + 4 > bytes.size) return retType to emptyList()
            val count = buf.getInt(paramsOff).coerceIn(0, 32)
            val params = (0 until count).mapNotNull { i ->
                val tPos = paramsOff + 4 + i * 2
                if (tPos + 2 <= bytes.size) resolveType(buf.getShort(tPos).toInt() and 0xFFFF) else null
            }
            return retType to params
        }

        fun resolveMethodFull(idx: Int): MethodMeta {
            val mOff = methodIdsOff + idx * 8
            if (idx < 0 || mOff + 8 > bytes.size) return MethodMeta("Unknown", "m#$idx", "void", emptyList())
            val classIdx = buf.getShort(mOff).toInt() and 0xFFFF
            val protoIdx = buf.getShort(mOff + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(mOff + 4)
            val owner = resolveType(classIdx)
            val name = strings.getOrNull(nameIdx) ?: "m"
            val (ret, params) = resolveProtoParams(protoIdx)
            return MethodMeta(owner, name, ret, params)
        }

        fun resolveFieldFull(idx: Int): Triple<String, String, String> {
            val fOff = fieldIdsOff + idx * 8
            if (idx < 0 || fOff + 8 > bytes.size) return Triple("Unknown", "Object", "f#$idx")
            val classIdx = buf.getShort(fOff).toInt() and 0xFFFF
            val typeIdx = buf.getShort(fOff + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(fOff + 4)
            return Triple(resolveType(classIdx), resolveType(typeIdx), strings.getOrNull(nameIdx) ?: "f")
        }

        var classesDecompiled = 0
        var totalMethods = 0
        var totalFields = 0

        for (i in 0 until classDefsSize) {
            val cOff = classDefsOff + i * 32
            if (cOff + 32 > bytes.size) break
            val classIdx = buf.getInt(cOff)
            val accessFlags = buf.getInt(cOff + 4)
            val superIdx = buf.getInt(cOff + 8)
            val interfacesOff = buf.getInt(cOff + 12)
            val sourceFileIdx = buf.getInt(cOff + 16)
            val classDataOff = buf.getInt(cOff + 24)

            val fullClassName = resolveType(classIdx).ifBlank { "unknown.Class_$i" }
            definedClassNames.add(fullClassName)
            val pkg = fullClassName.substringBeforeLast('.', "")
            val simpleName = fullClassName.substringAfterLast('.')
            val superName = if (superIdx >= 0) resolveType(superIdx) else "java.lang.Object"
            val srcFileName = if (sourceFileIdx >= 0) strings.getOrNull(sourceFileIdx) else null

            packageCounts[pkg.ifEmpty { "(default)" }] = (packageCounts[pkg.ifEmpty { "(default)" }] ?: 0) + 1

            val ifaceList = mutableListOf<String>()
            if (interfacesOff > 0 && interfacesOff + 4 <= bytes.size) {
                val count = buf.getInt(interfacesOff).coerceIn(0, 64)
                for (j in 0 until count) {
                    val tPos = interfacesOff + 4 + j * 2
                    if (tPos + 2 <= bytes.size) ifaceList.add(resolveType(buf.getShort(tPos).toInt() and 0xFFFF))
                }
            }

            if (simpleName.endsWith("\$Stub") || simpleName.endsWith("\$Proxy") ||
                ifaceList.any { it == "android.os.IInterface" } || superName == "android.os.Binder"
            ) {
                aidlClasses.add(fullClassName)
            }

            val javaSb = StringBuilder()
            val smaliSb = StringBuilder()

            javaSb.appendLine("// Source extrait depuis $dexLabel (DEX v$version)${srcFileName?.let { " | SourceFile: $it" } ?: ""}")
            if (pkg.isNotEmpty()) javaSb.appendLine("package $pkg;\n")
            val mods = formatAccessFlags(accessFlags)
            val kind = when {
                (accessFlags and 0x0200) != 0 -> "interface"
                (accessFlags and 0x4000) != 0 -> "enum"
                else -> "class"
            }
            javaSb.append("$mods$kind $simpleName")
            if (superName != "java.lang.Object" && kind == "class") javaSb.append(" extends $superName")
            if (ifaceList.isNotEmpty()) javaSb.append(" implements ${ifaceList.joinToString(", ")}")
            javaSb.appendLine(" {")

            smaliSb.appendLine(".class ${formatSmaliFlags(accessFlags)}${types.getOrNull(classIdx) ?: "L${fullClassName.replace('.', '/')};"}")
            smaliSb.appendLine(".super ${if (superIdx >= 0) types.getOrNull(superIdx) ?: "Ljava/lang/Object;" else "Ljava/lang/Object;"}")
            if (srcFileName != null) smaliSb.appendLine(".source \"$srcFileName\"")
            ifaceList.forEach { smaliSb.appendLine(".implements L${it.replace('.', '/')};") }
            smaliSb.appendLine()

            if (classDataOff > 0 && classDataOff < bytes.size) {
                val cursor = UlebCursor(bytes, classDataOff)
                val staticCount = cursor.readUleb128().coerceIn(0, 8000)
                val instanceCount = cursor.readUleb128().coerceIn(0, 8000)
                val directCount = cursor.readUleb128().coerceIn(0, 8000)
                val virtualCount = cursor.readUleb128().coerceIn(0, 8000)

                var fIdx = 0
                repeat(staticCount) {
                    fIdx += cursor.readUleb128()
                    val fFlags = cursor.readUleb128()
                    val (_, fType, fName) = resolveFieldFull(fIdx)
                    javaSb.appendLine("    ${formatAccessFlags(fFlags)}static $fType $fName;")
                    smaliSb.appendLine(".field ${formatSmaliFlags(fFlags)}static $fName:$fType")
                    totalFields++
                }
                fIdx = 0
                repeat(instanceCount) {
                    fIdx += cursor.readUleb128()
                    val fFlags = cursor.readUleb128()
                    val (_, fType, fName) = resolveFieldFull(fIdx)
                    javaSb.appendLine("    ${formatAccessFlags(fFlags)}$fType $fName;")
                    smaliSb.appendLine(".field ${formatSmaliFlags(fFlags)}$fName:$fType")
                    totalFields++
                }
                if (staticCount + instanceCount > 0) {
                    javaSb.appendLine()
                    smaliSb.appendLine()
                }

                fun handleMethod(mIdx: Int, mFlags: Int, codeOff: Int) {
                    totalMethods++
                    val meta = resolveMethodFull(mIdx)
                    val paramsStr = meta.params.mapIndexed { pIdx, pType -> "$pType p$pIdx" }.joinToString(", ")
                    if ((mFlags and 0x0100) != 0) nativeMethods.add("$fullClassName.${meta.name}($paramsStr): ${meta.returnType}")

                    javaSb.appendLine("    ${formatAccessFlags(mFlags)}${meta.returnType} ${meta.name}($paramsStr) {")
                    smaliSb.appendLine(".method ${formatSmaliFlags(mFlags)}${meta.name}(${meta.params.joinToString("")}):${meta.returnType}")

                    if (codeOff > 0 && codeOff + 16 <= bytes.size) {
                        val regCount = buf.getShort(codeOff).toInt() and 0xFFFF
                        val insnsSize = buf.getInt(codeOff + 12).coerceIn(0, 8192)
                        val insnsStart = codeOff + 16
                        smaliSb.appendLine("    .registers $regCount")
                        if (insnsStart + insnsSize * 2 <= bytes.size) {
                            decodeMethodBody(
                                bytes = bytes,
                                buf = buf,
                                startByte = insnsStart,
                                codeUnits = insnsSize,
                                strings = strings,
                                resolveMethod = { mid ->
                                    val m = resolveMethodFull(mid)
                                    "${m.owner}.${m.name}(${m.params.joinToString(",") { it.substringAfterLast('.') }}): ${m.returnType.substringAfterLast('.')}"
                                },
                                resolveField = { fid ->
                                    val (ow, ft, fn) = resolveFieldFull(fid)
                                    "${ow.substringAfterLast('.')}.$fn: ${ft.substringAfterLast('.')}"
                                },
                                resolveType = ::resolveType,
                                javaLines = javaSb,
                                smaliLines = smaliSb,
                                onSysProp = { sysProps.add(it) },
                                onService = { services.add(it) },
                                onSettingsKey = { settingsKeys.add(it) },
                                onReflection = { if (reflectionHints.size < 400) reflectionHints.add("$fullClassName.${meta.name} -> $it") }
                            )
                        }
                    } else {
                        javaSb.appendLine("        // native / abstract (sans code DEX)")
                    }
                    javaSb.appendLine("    }\n")
                    smaliSb.appendLine(".end method\n")
                }

                var mIdx = 0
                repeat(directCount) {
                    mIdx += cursor.readUleb128()
                    val mFlags = cursor.readUleb128()
                    val codeOff = cursor.readUleb128()
                    handleMethod(mIdx, mFlags, codeOff)
                }
                mIdx = 0
                repeat(virtualCount) {
                    mIdx += cursor.readUleb128()
                    val mFlags = cursor.readUleb128()
                    val codeOff = cursor.readUleb128()
                    handleMethod(mIdx, mFlags, codeOff)
                }
            }
            javaSb.appendLine("}")

            val relPath = sanitizeClassRelPath(fullClassName)
            val javaFile = PathConfinement.resolveSafeChild(srcOutDir, "$relPath.java")
            if (javaFile != null) {
                javaFile.parentFile?.mkdirs()
                javaFile.writeText(javaSb.toString(), Charsets.UTF_8)
                if (samplePaths.size < 40) samplePaths.add("src/$relPath.java")
            }
            val smaliFile = PathConfinement.resolveSafeChild(smaliOutDir, "$relPath.smali")
            if (smaliFile != null) {
                smaliFile.parentFile?.mkdirs()
                smaliFile.writeText(smaliSb.toString(), Charsets.UTF_8)
            }
            classesDecompiled++
        }

        val externalTypes = linkedSetOf<String>()
        for (rawType in types) {
            val jt = descriptorToJava(rawType).removeSuffix("[]")
            if ('.' !in jt || jt in definedClassNames) continue
            externalTypes.add(jt)
            if (isOemOrSystemApi(jt) && (appPackagePrefix.isBlank() || !jt.startsWith(appPackagePrefix))) {
                oemApis.add(jt)
            }
        }

        return DexFullDumpStats(
            dexFilesProcessed = 1,
            totalClassesDecompiled = classesDecompiled,
            totalMethodsCount = totalMethods,
            totalFieldsCount = totalFields,
            packageClassCounts = packageCounts,
            referencedExternalTypes = externalTypes,
            aidlAndBinderClasses = aidlClasses.toList(),
            reflectionHints = reflectionHints.toList(),
            urlsAndEndpoints = urlsAndEndpoints.toList(),
            nativeMethods = nativeMethods.toList(),
            oemApis = oemApis.toList(),
            systemProperties = sysProps.toList(),
            settingsKeys = settingsKeys.toList(),
            serviceBindings = services.toList(),
            sampleClassPaths = samplePaths
        )
    }

    private fun decodeMethodBody(
        bytes: ByteArray,
        buf: ByteBuffer,
        startByte: Int,
        codeUnits: Int,
        strings: Array<String>,
        resolveMethod: (Int) -> String,
        resolveField: (Int) -> String,
        resolveType: (Int) -> String,
        javaLines: StringBuilder,
        smaliLines: StringBuilder,
        onSysProp: (String) -> Unit,
        onService: (String) -> Unit,
        onSettingsKey: (String) -> Unit,
        onReflection: (String) -> Unit
    ) {
        var pc = 0
        var lastString: String? = null
        while (pc < codeUnits) {
            val addr = startByte + pc * 2
            if (addr + 2 > bytes.size) break
            val u0 = buf.getShort(addr).toInt() and 0xFFFF
            val op = u0 and 0xFF
            val hi = (u0 ushr 8) and 0xFF
            val vA = hi and 0x0F
            val vB = (hi ushr 4) and 0x0F
            val offHex = pc.toString(16).padStart(4, '0')

            val step = when (op) {
                0x00 -> { smaliLines.appendLine("    $offHex: nop"); 1 }
                0x01, 0x04, 0x07 -> { smaliLines.appendLine("    $offHex: move v$vA, v$vB"); 1 }
                0x0A, 0x0B, 0x0C, 0x0D -> { smaliLines.appendLine("    $offHex: move-result v$hi"); 1 }
                0x0E -> { smaliLines.appendLine("    $offHex: return-void"); javaLines.appendLine("        return;"); 1 }
                0x0F, 0x10, 0x11 -> { smaliLines.appendLine("    $offHex: return v$hi"); javaLines.appendLine("        return v$hi;"); 1 }
                0x12 -> { val lit = (vB shl 28) shr 28; smaliLines.appendLine("    $offHex: const/4 v$vA, #$lit"); 1 }
                0x1A -> {
                    val str = if (pc + 1 < codeUnits) strings.getOrNull(buf.getShort(addr + 2).toInt() and 0xFFFF).orEmpty() else ""
                    lastString = str
                    val esc = str.replace("\n", "\\n").take(140)
                    smaliLines.appendLine("    $offHex: const-string v$hi, \"$esc\"")
                    javaLines.appendLine("        v$hi = \"$esc\";")
                    if (str.startsWith("ro.") || str.startsWith("persist.") || str.startsWith("vendor.")) onSysProp(str)
                    2
                }
                0x1B -> {
                    val str = if (pc + 2 < codeUnits) strings.getOrNull(buf.getInt(addr + 2)).orEmpty() else ""
                    lastString = str
                    val esc = str.replace("\n", "\\n").take(140)
                    smaliLines.appendLine("    $offHex: const-string/jumbo v$hi, \"$esc\"")
                    javaLines.appendLine("        v$hi = \"$esc\";")
                    2
                }
                0x1C, 0x1F, 0x20, 0x22 -> {
                    val tName = if (pc + 1 < codeUnits) resolveType(buf.getShort(addr + 2).toInt() and 0xFFFF) else "?"
                    val mnem = when (op) { 0x1C -> "const-class"; 0x1F -> "check-cast"; 0x20 -> "instance-of"; else -> "new-instance" }
                    smaliLines.appendLine("    $offHex: $mnem v$vA, $tName")
                    if (op == 0x22) javaLines.appendLine("        v$vA = new $tName();")
                    2
                }
                0x21, 0x23 -> 2
                0x27 -> { smaliLines.appendLine("    $offHex: throw v$hi"); javaLines.appendLine("        throw v$hi;"); 1 }
                0x28 -> { val tgt = pc + (hi.toByte().toInt()); smaliLines.appendLine("    $offHex: goto :${tgt.toString(16).padStart(4, '0')}"); 1 }
                in 0x32..0x3D -> {
                    val rel = if (pc + 1 < codeUnits) buf.getShort(addr + 2).toInt() else 0
                    smaliLines.appendLine("    $offHex: if-cond v$vA, v$vB, :${(pc + rel).toString(16).padStart(4, '0')}")
                    2
                }
                in 0x52..0x6D -> {
                    if (pc + 1 < codeUnits) {
                        val fDesc = resolveField(buf.getShort(addr + 2).toInt() and 0xFFFF)
                        val isWrite = op in 0x59..0x5F || op in 0x67..0x6D
                        smaliLines.appendLine("    $offHex: ${if (isWrite) "put" else "get"} $fDesc")
                        javaLines.appendLine("        ${if (isWrite) "set" else "get"} $fDesc;")
                    }
                    2
                }
                in 0x6E..0x72, in 0x74..0x78 -> {
                    if (pc + 2 < codeUnits) {
                        val mDesc = resolveMethod(buf.getShort(addr + 2).toInt() and 0xFFFF)
                        smaliLines.appendLine("    $offHex: invoke $mDesc")
                        javaLines.appendLine("        call $mDesc;")
                        val str = lastString
                        if (!str.isNullOrBlank()) {
                            if (mDesc.contains("SystemProperties.get")) onSysProp(str)
                            if (mDesc.contains("ServiceManager") || mDesc.contains("getSystemService")) onService(str)
                            if (mDesc.contains("Settings\$System.") || mDesc.contains("Settings\$Secure.") || mDesc.contains("Settings\$Global.")) {
                                if (str.length in 3..80) onSettingsKey(str)
                            }
                            if (mDesc.contains("Class.forName") || mDesc.contains("getMethod") || mDesc.contains("getDeclaredMethod")) {
                                onReflection(str)
                            }
                        }
                    }
                    3
                }
                in 0x7B..0x8F, in 0xB0..0xCF -> { smaliLines.appendLine("    $offHex: alu-op v$vA, v$vB"); 1 }
                0x13, 0x15, 0x16, 0x19, 0x29, in 0xD0..0xE2 -> 2
                0x14, 0x17, 0x18, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, in 0x2F..0x31 -> if (op == 0x18) 5 else 3
                0x02, 0x05, 0x08 -> 2
                0x03, 0x06, 0x09 -> 3
                else -> 1
            }
            pc += step.coerceAtLeast(1)
        }
    }

    private fun isOemOrSystemApi(jt: String): Boolean =
        jt.startsWith("vendor.") || jt.startsWith("com.qualcomm.") || jt.startsWith("com.qti.") ||
            jt.startsWith("com.mediatek.") || jt.startsWith("com.samsung.") || jt.startsWith("com.sec.") ||
            jt.startsWith("com.oplus.") || jt.startsWith("com.coloros.") || jt.startsWith("com.heytap.") ||
            jt.startsWith("miui.") || jt.startsWith("com.miui.") || jt.startsWith("com.xiaomi.") ||
            jt.startsWith("com.huawei.") || jt.startsWith("com.hihonor.") || jt.startsWith("com.motorola.") ||
            jt.startsWith("com.oneplus.") || jt.startsWith("com.sony.") ||
            jt.startsWith("android.os.SystemProperties") || jt.startsWith("android.os.ServiceManager") ||
            jt.startsWith("android.os.HwBinder") || jt.startsWith("android.hardware.") ||
            jt.startsWith("android.hidl.") || jt.startsWith("com.android.internal.")

    private fun sanitizeClassRelPath(className: String): String {
        val parts = className.split('.').map { seg ->
            seg.replace(Regex("[^A-Za-z0-9_$-]"), "_").ifBlank { "cls" }
        }
        return parts.joinToString("/")
    }

    private fun readMutf8String(bytes: ByteArray, dataOffset: Int): String {
        if (dataOffset <= 0 || dataOffset >= bytes.size) return ""
        val cursor = UlebCursor(bytes, dataOffset)
        cursor.readUleb128()
        val start = cursor.pos
        var end = start
        while (end < bytes.size && bytes[end] != 0.toByte() && (end - start) < 4096) end++
        return String(bytes, start, (end - start).coerceAtLeast(0), Charsets.UTF_8)
    }

    private fun descriptorToJava(desc: String): String = when {
        desc.startsWith("L") && desc.endsWith(";") -> desc.substring(1, desc.length - 1).replace('/', '.')
        desc.startsWith("[") -> descriptorToJava(desc.substring(1)) + "[]"
        desc == "V" -> "void"
        desc == "Z" -> "boolean"
        desc == "B" -> "byte"
        desc == "S" -> "short"
        desc == "C" -> "char"
        desc == "I" -> "int"
        desc == "J" -> "long"
        desc == "F" -> "float"
        desc == "D" -> "double"
        else -> desc
    }

    private fun formatAccessFlags(flags: Int): String = buildString {
        if ((flags and 0x0001) != 0) append("public ")
        if ((flags and 0x0002) != 0) append("private ")
        if ((flags and 0x0004) != 0) append("protected ")
        if ((flags and 0x0008) != 0) append("static ")
        if ((flags and 0x0010) != 0) append("final ")
        if ((flags and 0x0100) != 0) append("native ")
        if ((flags and 0x0400) != 0 && (flags and 0x0200) == 0) append("abstract ")
    }

    private fun formatSmaliFlags(flags: Int): String = formatAccessFlags(flags)

    private data class MethodMeta(val owner: String, val name: String, val returnType: String, val params: List<String>)

    private class UlebCursor(private val bytes: ByteArray, var pos: Int) {
        fun readUleb128(): Int {
            var result = 0
            var shift = 0
            while (pos < bytes.size && shift < 35) {
                val b = bytes[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) break
                shift += 7
            }
            return result
        }
    }
}
