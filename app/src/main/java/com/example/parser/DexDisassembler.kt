package com.example.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class DexClassQuasi(
    val className: String,
    val superClass: String,
    val interfaces: List<String>,
    val quasiSource: String,
    val nativeLibrariesLoaded: List<String>,
    val systemPropertyKeys: List<String>,
    val serviceBindings: List<String>
)

data class DexInspectionResult(
    val isValidDex: Boolean,
    val dexVersion: String,
    val stringCount: Int,
    val classCount: Int,
    val methodCount: Int,
    val detectedNativeLibs: List<String>,
    val detectedSystemProperties: List<String>,
    val detectedServices: List<String>,
    val detectedAuthorities: List<String> = emptyList(),
    val detectedIntentActions: List<String> = emptyList(),
    val detectedOemApis: List<String> = emptyList(),
    val detectedSettingsKeys: List<String> = emptyList(),
    val detectedNativeMethods: List<String> = emptyList(),
    val classQuasiSources: List<DexClassQuasi>,
    val fullQuasiSummary: String
)

object DexDisassembler {

    fun inspect(
        bytes: ByteArray,
        dexLabel: String = "classes.dex",
        maxClassesToDecompile: Int = 160,
        priorityPackagePrefix: String = ""
    ): DexInspectionResult {
        if (bytes.size < 112 ||
            bytes[0] != 'd'.code.toByte() ||
            bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() ||
            bytes[3] != '\n'.code.toByte()
        ) {
            return DexInspectionResult(
                isValidDex = false,
                dexVersion = "?",
                stringCount = 0,
                classCount = 0,
                methodCount = 0,
                detectedNativeLibs = emptyList(),
                detectedSystemProperties = emptyList(),
                detectedServices = emptyList(),
                classQuasiSources = emptyList(),
                fullQuasiSummary = "// $dexLabel : En-tête DEX non valide"
            )
        }

        val version = String(bytes, 4, 3, Charsets.US_ASCII)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        val stringIdsSize = buf.getInt(56).coerceIn(0, 200_000)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64).coerceIn(0, 100_000)
        val typeIdsOff = buf.getInt(68)
        val protoIdsSize = buf.getInt(72).coerceIn(0, 100_000)
        val protoIdsOff = buf.getInt(76)
        val fieldIdsSize = buf.getInt(80).coerceIn(0, 150_000)
        val fieldIdsOff = buf.getInt(84)
        val methodIdsSize = buf.getInt(88).coerceIn(0, 200_000)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96).coerceIn(0, 100_000)
        val classDefsOff = buf.getInt(100)

        // 1. Read strings lazily/indexed
        val strings = Array(stringIdsSize) { idx ->
            val idOff = stringIdsOff + idx * 4
            if (idOff + 4 > bytes.size) "" else readMutf8String(bytes, buf.getInt(idOff))
        }

        // 2. Read types
        val types = Array(typeIdsSize) { idx ->
            val idOff = typeIdsOff + idx * 4
            if (idOff + 4 > bytes.size) "" else strings.getOrNull(buf.getInt(idOff)) ?: ""
        }

        // 3. Scan strings for ROM / native / property / service / provider / intent clues
        val nativeLibs = linkedSetOf<String>()
        val sysProps = linkedSetOf<String>()
        val services = linkedSetOf<String>()
        val authorities = linkedSetOf<String>()
        val intentActions = linkedSetOf<String>()

        for (s in strings) {
            when {
                s.startsWith("ro.") || s.startsWith("persist.") || s.startsWith("sys.") ||
                    s.startsWith("vendor.") || s.startsWith("debug.") -> {
                    if (s.length in 5..80 && !s.contains(' ') && s.count { it == '.' } >= 2) {
                        sysProps.add(s)
                    }
                }
                s.endsWith(".so") && !s.contains(' ') && s.length < 100 -> {
                    nativeLibs.add(s.substringAfterLast('/'))
                }
                s.contains("ServiceManager") || (s.endsWith("Service") && s.contains('.')) -> {
                    if (s.length < 120) services.add(s)
                }
                s.startsWith("content://") && s.length in 12..140 -> {
                    authorities.add(s.removePrefix("content://").substringBefore('/'))
                }
                (".action." in s || s.startsWith("android.intent.action.")) && !s.contains(' ') && s.length < 120 -> {
                    intentActions.add(s)
                }
            }
        }

        val oemApis = linkedSetOf<String>()
        val settingsKeys = linkedSetOf<String>()
        val nativeMethods = linkedSetOf<String>()

        for (rawType in types) {
            val jt = descriptorToJava(rawType).removeSuffix("[]")
            if ('.' !in jt) continue
            val isHiddenOrOem = jt.startsWith("vendor.") ||
                jt.startsWith("com.qualcomm.") ||
                jt.startsWith("com.qti.") ||
                jt.startsWith("com.mediatek.") ||
                jt.startsWith("com.samsung.") ||
                jt.startsWith("com.sec.") ||
                jt.startsWith("com.oplus.") ||
                jt.startsWith("com.coloros.") ||
                jt.startsWith("com.heytap.") ||
                jt.startsWith("miui.") ||
                jt.startsWith("com.miui.") ||
                jt.startsWith("com.xiaomi.") ||
                jt.startsWith("com.huawei.") ||
                jt.startsWith("com.hihonor.") ||
                jt.startsWith("com.motorola.") ||
                jt.startsWith("com.oneplus.") ||
                jt.startsWith("com.sony.") ||
                jt.startsWith("android.os.SystemProperties") ||
                jt.startsWith("android.os.ServiceManager") ||
                jt.startsWith("android.os.HwBinder") ||
                jt.startsWith("android.hardware.") ||
                jt.startsWith("android.hidl.") ||
                jt.startsWith("com.android.internal.")
            if (isHiddenOrOem && (priorityPackagePrefix.isBlank() || !jt.startsWith(priorityPackagePrefix))) {
                oemApis.add(jt)
            }
        }

        // 4. Helper resolvers for fields & methods
        fun resolveType(idx: Int): String = descriptorToJava(types.getOrNull(idx) ?: "Object")

        fun resolveMethod(idx: Int): String {
            val mOff = methodIdsOff + idx * 8
            if (idx < 0 || mOff + 8 > bytes.size) return "method#$idx()"
            val classIdx = buf.getShort(mOff).toInt() and 0xFFFF
            val protoIdx = buf.getShort(mOff + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(mOff + 4)
            val owner = resolveType(classIdx).substringAfterLast('.')
            val name = strings.getOrNull(nameIdx) ?: "m"
            val pOff = protoIdsOff + protoIdx * 12
            val retType = if (protoIdx in 0 until protoIdsSize && pOff + 12 <= bytes.size) {
                resolveType(buf.getInt(pOff + 4)).substringAfterLast('.')
            } else "void"
            return "$owner.$name(): $retType"
        }

        fun resolveField(idx: Int): String {
            val fOff = fieldIdsOff + idx * 8
            if (idx < 0 || fOff + 8 > bytes.size) return "field#$idx"
            val classIdx = buf.getShort(fOff).toInt() and 0xFFFF
            val typeIdx = buf.getShort(fOff + 2).toInt() and 0xFFFF
            val nameIdx = buf.getInt(fOff + 4)
            val owner = resolveType(classIdx).substringAfterLast('.')
            val fType = resolveType(typeIdx).substringAfterLast('.')
            val name = strings.getOrNull(nameIdx) ?: "f"
            return "$owner.$name: $fType"
        }

        // 5. Decompile primary app classes (prioritize non-androidx/non-kotlin boilerplate first)
        data class ClassHeader(
            val className: String,
            val superName: String,
            val accessFlags: Int,
            val interfacesOff: Int,
            val classDataOff: Int
        )

        val headers = ArrayList<ClassHeader>(classDefsSize)
        for (i in 0 until classDefsSize) {
            val cOff = classDefsOff + i * 32
            if (cOff + 32 > bytes.size) break
            val classIdx = buf.getInt(cOff)
            val accessFlags = buf.getInt(cOff + 4)
            val superIdx = buf.getInt(cOff + 8)
            val interfacesOff = buf.getInt(cOff + 12)
            val classDataOff = buf.getInt(cOff + 24)
            val name = resolveType(classIdx)
            val superName = if (superIdx >= 0) resolveType(superIdx) else "java.lang.Object"
            headers.add(ClassHeader(name, superName, accessFlags, interfacesOff, classDataOff))
        }

        val prioritized = headers.sortedBy { ch ->
            when {
                priorityPackagePrefix.isNotBlank() && ch.className.startsWith(priorityPackagePrefix) -> 0
                ch.className.startsWith("androidx.") ||
                    ch.className.startsWith("kotlin.") ||
                    ch.className.startsWith("kotlinx.") ||
                    ch.className.startsWith("com.google.android.material") -> 2
                else -> 1
            }
        }.take(maxClassesToDecompile)

        val quasiList = mutableListOf<DexClassQuasi>()

        for (ch in prioritized) {
            val ifaceList = mutableListOf<String>()
            if (ch.interfacesOff > 0 && ch.interfacesOff + 4 <= bytes.size) {
                val count = buf.getInt(ch.interfacesOff).coerceIn(0, 64)
                for (j in 0 until count) {
                    val tPos = ch.interfacesOff + 4 + j * 2
                    if (tPos + 2 <= bytes.size) {
                        ifaceList.add(resolveType(buf.getShort(tPos).toInt() and 0xFFFF))
                    }
                }
            }

            val classBuilder = StringBuilder()
            val pkg = ch.className.substringBeforeLast('.', "")
            val simpleName = ch.className.substringAfterLast('.')
            if (pkg.isNotEmpty()) {
                classBuilder.appendLine("package $pkg;")
                classBuilder.appendLine()
            }
            val mods = formatAccessFlags(ch.accessFlags)
            val kind = if ((ch.accessFlags and 0x0200) != 0) "interface" else "class"
            classBuilder.append("$mods$kind $simpleName")
            if (ch.superName != "java.lang.Object" && kind == "class") {
                classBuilder.append(" extends ${ch.superName.substringAfterLast('.')}")
            }
            if (ifaceList.isNotEmpty()) {
                classBuilder.append(" implements ${ifaceList.joinToString(", ") { it.substringAfterLast('.') }}")
            }
            classBuilder.appendLine(" {")

            val classLibs = linkedSetOf<String>()
            val classProps = linkedSetOf<String>()
            val classServices = linkedSetOf<String>()

            if (ch.classDataOff > 0 && ch.classDataOff < bytes.size) {
                val cursor = UlebCursor(bytes, ch.classDataOff)
                val staticFieldsCount = cursor.readUleb128().coerceIn(0, 5000)
                val instanceFieldsCount = cursor.readUleb128().coerceIn(0, 5000)
                val directMethodsCount = cursor.readUleb128().coerceIn(0, 5000)
                val virtualMethodsCount = cursor.readUleb128().coerceIn(0, 5000)

                var fieldIdx = 0
                repeat(staticFieldsCount) {
                    fieldIdx += cursor.readUleb128()
                    val fFlags = cursor.readUleb128()
                    classBuilder.appendLine("    ${formatAccessFlags(fFlags)}static ${resolveField(fieldIdx)};")
                }
                fieldIdx = 0
                repeat(instanceFieldsCount) {
                    fieldIdx += cursor.readUleb128()
                    val fFlags = cursor.readUleb128()
                    classBuilder.appendLine("    ${formatAccessFlags(fFlags)}${resolveField(fieldIdx)};")
                }

                if (staticFieldsCount + instanceFieldsCount > 0) classBuilder.appendLine()

                fun processMethod(mIdx: Int, mFlags: Int, codeOff: Int) {
                    val sig = resolveMethod(mIdx)
                    if ((mFlags and 0x0100) != 0) {
                        nativeMethods.add("${ch.className} -> $sig")
                    }
                    classBuilder.appendLine("    ${formatAccessFlags(mFlags)}$sig {")
                    if (codeOff > 0 && codeOff + 16 <= bytes.size) {
                        val insnsSize = buf.getInt(codeOff + 12).coerceIn(0, 4096)
                        val insnsStart = codeOff + 16
                        if (insnsStart + insnsSize * 2 <= bytes.size) {
                            val pseudoLines = disassembleInsns(
                                bytes = bytes,
                                buf = buf,
                                startByte = insnsStart,
                                codeUnits = insnsSize,
                                strings = strings,
                                resolveMethod = ::resolveMethod,
                                resolveField = ::resolveField,
                                onNativeLib = { lib ->
                                    classLibs.add(lib)
                                    nativeLibs.add(if (lib.endsWith(".so")) lib else "lib$lib.so")
                                },
                                onSysProp = { prop ->
                                    classProps.add(prop)
                                    sysProps.add(prop)
                                },
                                onService = { svc ->
                                    classServices.add(svc)
                                    services.add(svc)
                                },
                                onSettingsKey = { key ->
                                    settingsKeys.add(key)
                                }
                            )
                            pseudoLines.take(120).forEach { line ->
                                classBuilder.appendLine("        $line")
                            }
                            if (pseudoLines.size > 120) {
                                classBuilder.appendLine("        // ... (${pseudoLines.size - 120} instructions supplémentaires)")
                            }
                        }
                    } else {
                        classBuilder.appendLine("        // native / abstract")
                    }
                    classBuilder.appendLine("    }")
                }

                var methodIdx = 0
                repeat(directMethodsCount) {
                    methodIdx += cursor.readUleb128()
                    val mFlags = cursor.readUleb128()
                    val codeOff = cursor.readUleb128()
                    processMethod(methodIdx, mFlags, codeOff)
                }
                methodIdx = 0
                repeat(virtualMethodsCount) {
                    methodIdx += cursor.readUleb128()
                    val mFlags = cursor.readUleb128()
                    val codeOff = cursor.readUleb128()
                    processMethod(methodIdx, mFlags, codeOff)
                }
            }
            classBuilder.appendLine("}")

            quasiList.add(
                DexClassQuasi(
                    className = ch.className,
                    superClass = ch.superName,
                    interfaces = ifaceList,
                    quasiSource = classBuilder.toString(),
                    nativeLibrariesLoaded = classLibs.toList(),
                    systemPropertyKeys = classProps.toList(),
                    serviceBindings = classServices.toList()
                )
            )
        }

        val summary = buildString {
            appendLine("// ========================================================")
            appendLine("// Résumé DEX hors-ligne ($dexLabel — DEX v$version)")
            appendLine("// Classes: $classDefsSize | Méthodes: $methodIdsSize | Chaînes: $stringIdsSize")
            appendLine("// ========================================================")
            if (nativeLibs.isNotEmpty()) {
                appendLine("\n// Bibliothèques natives référencées (System.loadLibrary / .so) :")
                nativeLibs.forEach { appendLine("//   • $it") }
            }
            if (sysProps.isNotEmpty()) {
                appendLine("\n// Propriétés système (build.prop / SystemProperties) détectées :")
                sysProps.take(40).forEach { appendLine("//   • $it") }
            }
            if (services.isNotEmpty()) {
                appendLine("\n// Bindings Services / SystemServer détectés :")
                services.take(30).forEach { appendLine("//   • $it") }
            }
            if (authorities.isNotEmpty()) {
                appendLine("\n// ContentProviders (content://) référencés :")
                authorities.take(30).forEach { appendLine("//   • content://$it") }
            }
            if (intentActions.isNotEmpty()) {
                appendLine("\n// Actions Intent détectées :")
                intentActions.take(30).forEach { appendLine("//   • $it") }
            }
            if (oemApis.isNotEmpty()) {
                appendLine("\n// APIs OEM / Cachées (@hide) / Vendor / HAL utilisées :")
                oemApis.take(60).forEach { appendLine("//   • $it") }
            }
            if (nativeMethods.isNotEmpty()) {
                appendLine("\n// Méthodes Java 'native' (liaisons JNI) :")
                nativeMethods.take(40).forEach { appendLine("//   • $it") }
            }
            if (settingsKeys.isNotEmpty()) {
                appendLine("\n// Clés Settings (System / Secure / Global) lues ou écrites :")
                settingsKeys.take(30).forEach { appendLine("//   • $it") }
            }
            appendLine("\n// Aperçu quasi-code source (${quasiList.size} classes principales) :")
            quasiList.take(12).forEach { q ->
                appendLine()
                appendLine(q.quasiSource)
            }
        }

        return DexInspectionResult(
            isValidDex = true,
            dexVersion = version,
            stringCount = stringIdsSize,
            classCount = classDefsSize,
            methodCount = methodIdsSize,
            detectedNativeLibs = nativeLibs.toList(),
            detectedSystemProperties = sysProps.toList(),
            detectedServices = services.toList(),
            detectedAuthorities = authorities.toList(),
            detectedIntentActions = intentActions.toList(),
            detectedOemApis = oemApis.toList(),
            detectedSettingsKeys = settingsKeys.toList(),
            detectedNativeMethods = nativeMethods.toList(),
            classQuasiSources = quasiList,
            fullQuasiSummary = summary
        )
    }

    private fun disassembleInsns(
        bytes: ByteArray,
        buf: ByteBuffer,
        startByte: Int,
        codeUnits: Int,
        strings: Array<String>,
        resolveMethod: (Int) -> String,
        resolveField: (Int) -> String,
        onNativeLib: (String) -> Unit,
        onSysProp: (String) -> Unit,
        onService: (String) -> Unit,
        onSettingsKey: (String) -> Unit
    ): List<String> {
        val out = mutableListOf<String>()
        var pc = 0
        var lastConstString: String? = null

        while (pc < codeUnits) {
            val addr = startByte + pc * 2
            if (addr + 2 > bytes.size) break
            val unit0 = buf.getShort(addr).toInt() and 0xFFFF
            val op = unit0 and 0xFF
            val hi = (unit0 ushr 8) and 0xFF

            val step = when (op) {
                0x00, 0x01, 0x04, 0x07, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11,
                0x12, 0x1D, 0x1E, 0x27, 0x28, in 0x7B..0x8F, in 0xB0..0xCF -> {
                    when (op) {
                        0x0E -> out.add("return;")
                        0x0F, 0x10, 0x11 -> out.add("return v$hi;")
                        0x27 -> out.add("throw v$hi;")
                    }
                    1
                }
                0x1A -> { // const-string vAA, string@BBBB
                    if (pc + 1 < codeUnits) {
                        val strIdx = buf.getShort(addr + 2).toInt() and 0xFFFF
                        val s = strings.getOrNull(strIdx).orEmpty()
                        lastConstString = s
                        val escaped = s.replace("\n", "\\n").take(90)
                        out.add("v$hi = \"$escaped\";")
                        if (s.startsWith("ro.") || s.startsWith("persist.") || s.startsWith("vendor.")) {
                            onSysProp(s)
                        }
                    }
                    2
                }
                0x1B -> { // const-string/jumbo
                    if (pc + 2 < codeUnits) {
                        val strIdx = buf.getInt(addr + 2)
                        val s = strings.getOrNull(strIdx).orEmpty()
                        lastConstString = s
                        out.add("v$hi = \"${s.take(90)}\";")
                    }
                    3
                }
                0x1C, 0x1F, 0x20, 0x22 -> 2 // type ops
                0x21, 0x23 -> 2
                in 0x52..0x6D -> { // iget/iput/sget/sput
                    if (pc + 1 < codeUnits) {
                        val fIdx = buf.getShort(addr + 2).toInt() and 0xFFFF
                        val fDesc = resolveField(fIdx)
                        val verb = if (op in 0x59..0x5F || op in 0x67..0x6D) "set" else "get"
                        out.add("$verb $fDesc;")
                    }
                    2
                }
                in 0x6E..0x72, in 0x74..0x78 -> { // invoke-*
                    if (pc + 2 < codeUnits) {
                        val mIdx = buf.getShort(addr + 2).toInt() and 0xFFFF
                        val mDesc = resolveMethod(mIdx)
                        out.add("call $mDesc;")
                        if ((mDesc.contains("System.loadLibrary") || mDesc.contains("System.load(")) && !lastConstString.isNullOrBlank()) {
                            onNativeLib(lastConstString!!)
                        }
                        if (mDesc.contains("SystemProperties.get") && !lastConstString.isNullOrBlank()) {
                            onSysProp(lastConstString!!)
                        }
                        if ((mDesc.contains("ServiceManager") || mDesc.contains("getSystemService")) && !lastConstString.isNullOrBlank()) {
                            onService(lastConstString!!)
                        }
                        if ((mDesc.contains("Settings\$System.") ||
                                mDesc.contains("Settings\$Secure.") ||
                                mDesc.contains("Settings\$Global.")) &&
                            !lastConstString.isNullOrBlank() &&
                            lastConstString!!.length in 3..80
                        ) {
                            onSettingsKey(lastConstString!!)
                        }
                    }
                    3
                }
                0x13, 0x15, 0x16, 0x19, 0x29, in 0x32..0x3D, in 0xD0..0xE2 -> 2
                0x14, 0x17, 0x18, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, in 0x2F..0x31 -> {
                    if (op == 0x18) 5 else 3
                }
                0x02, 0x05, 0x08 -> 2
                0x03, 0x06, 0x09 -> 3
                else -> 1
            }
            pc += step.coerceAtLeast(1)
        }
        return out
    }

    private fun readMutf8String(bytes: ByteArray, dataOffset: Int): String {
        if (dataOffset <= 0 || dataOffset >= bytes.size) return ""
        val cursor = UlebCursor(bytes, dataOffset)
        cursor.readUleb128() // utf16 length
        val start = cursor.pos
        var end = start
        while (end < bytes.size && bytes[end] != 0.toByte() && (end - start) < 4096) {
            end++
        }
        return String(bytes, start, (end - start).coerceAtLeast(0), Charsets.UTF_8)
    }

    private fun descriptorToJava(desc: String): String {
        return when {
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
    }

    private fun formatAccessFlags(flags: Int): String {
        val parts = mutableListOf<String>()
        if ((flags and 0x0001) != 0) parts.add("public")
        if ((flags and 0x0002) != 0) parts.add("private")
        if ((flags and 0x0004) != 0) parts.add("protected")
        if ((flags and 0x0008) != 0) parts.add("static")
        if ((flags and 0x0010) != 0) parts.add("final")
        if ((flags and 0x0100) != 0) parts.add("native")
        return if (parts.isEmpty()) "" else parts.joinToString(" ") + " "
    }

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
