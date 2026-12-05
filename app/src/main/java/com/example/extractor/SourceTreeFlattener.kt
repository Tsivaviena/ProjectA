package com.example.extractor

import com.example.model.ScannedApp
import com.example.parser.ArscDecoder
import com.example.parser.AxmlDecoder
import com.example.parser.DecodedArscTable
import com.example.parser.DexFullDecompiler
import com.example.parser.DexFullDumpStats
import com.example.parser.ElfDisassembler
import com.example.parser.NativeLibDisasmReport
import com.example.system.PathConfinement
import java.io.File
import java.util.zip.ZipFile

data class FlattenedApkResult(
    val dexStats: DexFullDumpStats,
    val arscEntriesCount: Int,
    val decodedResXmlCount: Int,
    val metaInfSummary: List<String>,
    val embeddedNativeReports: List<NativeLibDisasmReport>,
    val diagnostics: List<String>
)

object SourceTreeFlattener {

    fun flattenAndDisassembleApk(
        apkFile: File,
        app: ScannedApp,
        sourceTreeDir: File,
        nativeDisasmDir: File,
        onProgress: (String) -> Unit
    ): FlattenedApkResult {
        sourceTreeDir.mkdirs()
        nativeDisasmDir.mkdirs()
        val srcDir = File(sourceTreeDir, "src").apply { mkdirs() }
        val smaliDir = File(sourceTreeDir, "smali").apply { mkdirs() }

        val diagnostics = mutableListOf<String>()
        val metaInfSummary = mutableListOf<String>()
        val embeddedNativeReports = mutableListOf<NativeLibDisasmReport>()

        var arscTable = DecodedArscTable(emptyMap(), emptyMap(), emptyList())
        var decodedXmlCount = 0
        var dexCount = 0
        var totalClasses = 0
        var totalMethods = 0
        var totalFields = 0
        val packageCounts = linkedMapOf<String, Int>()
        val externalTypes = linkedSetOf<String>()
        val aidlClasses = linkedSetOf<String>()
        val reflectionHints = linkedSetOf<String>()
        val urlsAndEndpoints = linkedSetOf<String>()
        val nativeMethods = linkedSetOf<String>()
        val oemApis = linkedSetOf<String>()
        val sysProps = linkedSetOf<String>()
        val settingsKeys = linkedSetOf<String>()
        val services = linkedSetOf<String>()
        val samplePaths = mutableListOf<String>()

        ZipFile(apkFile).use { zip ->
            // Pass 1: decode resources.arsc first so @0x7fXXXXXX IDs resolve in all XMLs
            val arscEntry = zip.getEntry("resources.arsc")
            if (arscEntry != null) {
                runCatching {
                    onProgress("Décodage resources.arsc…")
                    val bytes = zip.getInputStream(arscEntry).use { it.readBytes() }
                    arscTable = ArscDecoder.parse(bytes)
                    File(sourceTreeDir, "resources_table.txt")
                        .writeText(arscTable.buildTableSummary(), Charsets.UTF_8)
                    arscTable.buildValuesXmlFiles().forEach { (rel, xml) ->
                        PathConfinement.resolveSafeChild(sourceTreeDir, rel)?.let { f ->
                            f.parentFile?.mkdirs()
                            f.writeText(xml, Charsets.UTF_8)
                        }
                    }
                }.onFailure { err ->
                    diagnostics.add("Erreur décodage resources.arsc : ${err.localizedMessage ?: err::class.simpleName}")
                }
            }

            // Pass 2: flatten all APK entries cleanly
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name

                if (name.startsWith("META-INF/")) {
                    metaInfSummary.add("$name (${entry.size.coerceAtLeast(0L)} o)")
                }

                when {
                    name == "AndroidManifest.xml" -> {
                        runCatching {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val decoded = AxmlDecoder.parseManifest(bytes, arscTable.idToRef)
                            File(sourceTreeDir, "AndroidManifest.xml").writeText(decoded.xmlText, Charsets.UTF_8)
                            decodedXmlCount++
                        }.onFailure { err ->
                            diagnostics.add("Erreur décodage AndroidManifest.xml : ${err.localizedMessage}")
                        }
                    }
                    name.startsWith("classes") && name.endsWith(".dex") -> {
                        runCatching {
                            onProgress("Décompilation complète de $name…")
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val stats = DexFullDecompiler.decompileDexToDirectories(
                                bytes = bytes,
                                dexLabel = name,
                                srcOutDir = srcDir,
                                smaliOutDir = smaliDir,
                                appPackagePrefix = app.packageName
                            )
                            dexCount += stats.dexFilesProcessed
                            totalClasses += stats.totalClassesDecompiled
                            totalMethods += stats.totalMethodsCount
                            totalFields += stats.totalFieldsCount
                            stats.packageClassCounts.forEach { (k, v) -> packageCounts[k] = (packageCounts[k] ?: 0) + v }
                            externalTypes.addAll(stats.referencedExternalTypes)
                            aidlClasses.addAll(stats.aidlAndBinderClasses)
                            reflectionHints.addAll(stats.reflectionHints)
                            urlsAndEndpoints.addAll(stats.urlsAndEndpoints)
                            nativeMethods.addAll(stats.nativeMethods)
                            oemApis.addAll(stats.oemApis)
                            sysProps.addAll(stats.systemProperties)
                            settingsKeys.addAll(stats.settingsKeys)
                            services.addAll(stats.serviceBindings)
                            if (samplePaths.size < 40) samplePaths.addAll(stats.sampleClassPaths.take(40 - samplePaths.size))
                        }.onFailure { err ->
                            diagnostics.add("Erreur décompilation $name : ${err.localizedMessage ?: err::class.simpleName}")
                        }
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        runCatching {
                            val parts = name.split('/')
                            val abi = parts.getOrNull(1) ?: "unknown"
                            val libName = parts.last()
                            onProgress("Désassemblage natif $libName ($abi)…")
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val asmRel = "native_disasm/$abi/$libName.asm"
                            val pseudoRel = "native_disasm/$abi/$libName.pseudo.c"
                            val asmOut = PathConfinement.resolveSafeChild(nativeDisasmDir, "$abi/$libName.asm")
                            val pseudoOut = PathConfinement.resolveSafeChild(nativeDisasmDir, "$abi/$libName.pseudo.c")
                            if (asmOut != null && pseudoOut != null) {
                                val rep = ElfDisassembler.disassembleToFiles(
                                    bytes = bytes,
                                    libName = libName,
                                    abiHint = abi,
                                    sourcePath = "${app.apkPath}!/$name",
                                    asmOutFile = asmOut,
                                    pseudoCOutFile = pseudoOut,
                                    asmRelPath = asmRel,
                                    pseudoCRelPath = pseudoRel
                                )
                                embeddedNativeReports.add(rep)
                            }
                        }.onFailure { err ->
                            diagnostics.add("Erreur désassemblage .so ($name) : ${err.localizedMessage}")
                        }
                    }
                    name.startsWith("res/") && name.endsWith(".xml", ignoreCase = true) -> {
                        runCatching {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val parsed = AxmlDecoder.parseManifest(bytes, arscTable.idToRef)
                            val out = PathConfinement.resolveSafeChild(sourceTreeDir, name)
                            if (out != null) {
                                out.parentFile?.mkdirs()
                                if (parsed.xmlText.isNotBlank() && !parsed.xmlText.startsWith("<!-- Format AXML non reconnu")) {
                                    out.writeText(parsed.xmlText, Charsets.UTF_8)
                                } else {
                                    out.writeBytes(bytes)
                                }
                                decodedXmlCount++
                            }
                        }.onFailure { err ->
                            diagnostics.add("Erreur décodage XML ($name) : ${err.localizedMessage}")
                        }
                    }
                    name != "resources.arsc" -> {
                        runCatching {
                            val out = PathConfinement.resolveSafeChild(sourceTreeDir, name) ?: return@runCatching
                            out.parentFile?.mkdirs()
                            zip.getInputStream(entry).use { input ->
                                out.outputStream().use { output -> input.copyTo(output, bufferSize = 16 * 1024) }
                            }
                        }.onFailure { err ->
                            diagnostics.add("Erreur copie entrée APK ($name) : ${err.localizedMessage}")
                        }
                    }
                }
            }
        }

        val combinedStats = DexFullDumpStats(
            dexFilesProcessed = dexCount,
            totalClassesDecompiled = totalClasses,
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

        return FlattenedApkResult(
            dexStats = combinedStats,
            arscEntriesCount = arscTable.entries.size,
            decodedResXmlCount = decodedXmlCount,
            metaInfSummary = metaInfSummary,
            embeddedNativeReports = embeddedNativeReports,
            diagnostics = diagnostics
        )
    }
}
