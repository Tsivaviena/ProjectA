package com.example.extractor

import android.content.Context
import android.os.Environment
import com.example.analyzer.AppAnalyserEngine
import com.example.analyzer.PartitionIndex
import com.example.model.AccessMode
import com.example.model.AppAnalysisReport
import com.example.model.ExtractionResult
import com.example.model.ScannedApp
import com.example.parser.ElfDisassembler
import com.example.parser.NativeLibDisasmReport
import com.example.system.PathConfinement
import com.example.system.RootBridge
import com.example.system.SymlinkSafeFileGateway
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

object AppExtractor {

    private const val EXTRACT_SUBDIR = "APPPORT/ExtractAPP"

    fun resolveExtractRoot(context: Context): File {
        val sdcardTarget = File(Environment.getExternalStorageDirectory(), EXTRACT_SUBDIR)
        if (isDirectoryWritable(sdcardTarget)) return sdcardTarget
        return File(context.getExternalFilesDir(null), EXTRACT_SUBDIR).apply { mkdirs() }
    }

    private fun isDirectoryWritable(dir: File): Boolean {
        return try {
            if (!dir.exists() && !dir.mkdirs()) return false
            val probe = File(dir, ".appi_write_probe_${System.nanoTime()}")
            probe.writeText("ok")
            val ok = probe.exists() && probe.length() > 0L
            probe.delete()
            ok
        } catch (_: Exception) {
            false
        }
    }

    suspend fun extractApp(
        context: Context,
        app: ScannedApp,
        index: PartitionIndex,
        existingReport: AppAnalysisReport?,
        rootGranted: Boolean,
        customOutputRoot: File? = null,
        onProgress: (String) -> Unit = {}
    ): Result<ExtractionResult> = withContext(Dispatchers.IO) {
        var stagingDirToCleanup: File? = null
        try {
            val report = existingReport ?: AppAnalyserEngine.analyze(
                app = app,
                index = index,
                rootGranted = rootGranted,
                tempDir = context.cacheDir,
                onProgress = onProgress
            )
            val source = index.sources.firstOrNull { it.id == app.sourceId }
            val useRoot = (source?.accessMode == AccessMode.ROOT_SU) || rootGranted

            val safeName = "${app.appName}_${app.packageName}"
                .replace(Regex("[^A-Za-z0-9._-]"), "_")
                .take(80)
                .ifBlank { "extracted_app" }

            val relativeSubdir = "$EXTRACT_SUBDIR/$safeName"
            val directSdcardTarget = if (customOutputRoot != null) {
                PathConfinement.resolveSafeChild(customOutputRoot, safeName)
            } else {
                PathConfinement.resolveSafeChild(Environment.getExternalStorageDirectory(), relativeSubdir)
            } ?: return@withContext Result.failure(IllegalArgumentException("Nom de dossier d'export invalide."))

            var publishViaRoot = false
            val workOutDir: File
            var displayedOutputDir: String

            if (customOutputRoot != null) {
                directSdcardTarget.mkdirs()
                workOutDir = directSdcardTarget
                displayedOutputDir = directSdcardTarget.absolutePath
            } else if (isDirectoryWritable(directSdcardTarget)) {
                workOutDir = directSdcardTarget
                displayedOutputDir = directSdcardTarget.absolutePath
            } else if (useRoot) {
                val stageBase = File(context.cacheDir, "appi_export_stage").apply { mkdirs() }
                val stageDir = PathConfinement.resolveSafeChild(stageBase, safeName)
                    ?: return@withContext Result.failure(IllegalArgumentException("Dossier temporaire invalide."))
                stageDir.deleteRecursively()
                stageDir.mkdirs()
                stagingDirToCleanup = stageDir
                publishViaRoot = true
                workOutDir = stageDir
                displayedOutputDir = "/storage/emulated/0/$relativeSubdir"
            } else {
                val fallbackRoot = File(context.getExternalFilesDir(null), EXTRACT_SUBDIR).apply { mkdirs() }
                val fallbackDir = PathConfinement.resolveSafeChild(fallbackRoot, safeName)
                    ?: return@withContext Result.failure(IllegalArgumentException("Dossier d'export de secours invalide."))
                fallbackDir.mkdirs()
                workOutDir = fallbackDir
                displayedOutputDir = fallbackDir.absolutePath
            }

            val result = extractToDirectory(
                workOutDir = workOutDir,
                tempDir = context.cacheDir,
                app = app,
                report = report,
                index = index,
                useRoot = useRoot,
                displayedOutputDir = displayedOutputDir,
                onProgress = onProgress
            ).getOrElse { err ->
                return@withContext Result.failure(err)
            }

            if (publishViaRoot) {
                onProgress("Publication vers /sdcard/APPPORT/ExtractAPP via Root…")
                val publishRes = RootBridge.publishDirectoryDetailed(workOutDir, relativeSubdir)
                val publishedRoot = publishRes.getOrElse { err ->
                    return@withContext Result.failure(
                        IllegalStateException(
                            err.localizedMessage ?: "Échec de publication vers /sdcard/$relativeSubdir."
                        )
                    )
                }
                val apkName = File(result.apkFilePath).name
                val qApk1 = RootBridge.shellQuote("/data/media/0/$relativeSubdir/$apkName")
                val qApk2 = RootBridge.shellQuote("$publishedRoot/$apkName")
                val verifyApk = RootBridge.runSuCommand("test -s $qApk1 || test -s $qApk2")
                if (verifyApk.exitCode != 0) {
                    return@withContext Result.failure(
                        IllegalStateException(
                            "APK copié introuvable dans $publishedRoot/$apkName (${verifyApk.stderr.ifBlank { "exit=${verifyApk.exitCode}" }})."
                        )
                    )
                }
                return@withContext Result.success(
                    result.copy(
                        outputDir = publishedRoot,
                        summaryPath = "$publishedRoot/RAPPORT_FACTUEL_COMPLET.md",
                        apkFilePath = "$publishedRoot/$apkName"
                    )
                )
            }

            Result.success(result)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            stagingDirToCleanup?.deleteRecursively()
        }
    }

    suspend fun extractToDirectory(
        workOutDir: File,
        tempDir: File,
        app: ScannedApp,
        report: AppAnalysisReport,
        useRoot: Boolean,
        index: PartitionIndex? = null,
        displayedOutputDir: String = workOutDir.absolutePath,
        onProgress: (String) -> Unit = {}
    ): Result<ExtractionResult> = withContext(Dispatchers.IO) {
        try {
            workOutDir.mkdirs()
            val rawDir = File(workOutDir, "raw").apply { mkdirs() }
            val quasiDir = File(workOutDir, "unpacked_quasi_source").apply { mkdirs() }
            val sourceTreeDir = File(workOutDir, "source_tree").apply { mkdirs() }
            val nativeDisasmDir = File(workOutDir, "native_disasm").apply { mkdirs() }
            val frameworkDir = File(workOutDir, "framework_deps").apply { mkdirs() }
            val aospDir = File(workOutDir, "aosp_source_graft").apply { mkdirs() }
            val magiskDir = File(workOutDir, "magisk_ksu_module").apply { mkdirs() }

            val diagnostics = mutableListOf<String>()
            var rawCount = 0

            // 1. Copy verified base APK (only fatal step if APK itself is unreadable or empty)
            onProgress("Extraction de l'APK principal (${app.appName})…")
            val moduleName = RomPortingGuideBuilder.computeModuleName(app)
            val apkFileName = app.apkPath.substringAfterLast('/').ifBlank { "$moduleName.apk" }
            val rootApkFile = PathConfinement.resolveSafeChild(workOutDir, apkFileName)
                ?: return@withContext Result.failure(IllegalArgumentException("Nom d'APK invalide : $apkFileName"))

            val (apkCopied, apkErr) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(app.apkPath, rootApkFile, useRoot)
            if (!apkCopied || !rootApkFile.exists() || rootApkFile.length() == 0L) {
                return@withContext Result.failure(
                    IllegalStateException(
                        "Impossible d'extraire l'APK source (${app.apkPath}) : ${apkErr ?: "fichier vide ou accès refusé"}."
                    )
                )
            }
            val apkSizeBytes = rootApkFile.length()
            rawCount++

            val apkRel = app.apkPath.removePrefix(app.partitionPath).trimStart('/')
            PathConfinement.resolveSafeChild(rawDir, "partition/${app.partitionType.badgeCode}/$apkRel")?.let { rawApkDest ->
                rawApkDest.parentFile?.mkdirs()
                rootApkFile.copyTo(rawApkDest, overwrite = true)
                rawCount++
            }

            // Adjacent artifacts (.odex/.vdex/.art/.prof/.dm/.so)
            for (adj in app.adjacentArtifacts) {
                val adjRel = adj.removePrefix(app.partitionPath).trimStart('/')
                val adjDest = PathConfinement.resolveSafeChild(rawDir, "partition/${app.partitionType.badgeCode}/$adjRel")
                if (adjDest != null) {
                    val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(adj, adjDest, useRoot)
                    if (ok) rawCount++ else diagnostics.add("Artefact adjacent ignoré ($adj) : ${err ?: "échec"}")
                }
            }

            // 2. Copy all resolved partition / adjacent .so libraries
            onProgress("Copie des bibliothèques natives (.so)…")
            val copiedNativeFiles = mutableListOf<Pair<String, File>>()
            val seenPartitionSos = linkedSetOf<String>()
            for (lib in report.nativeLibs) {
                val p = lib.pathOnPartition ?: continue
                if ("!/" in p) continue
                val abiFolder = if ("lib64" in p || "64" in lib.abi) "lib64" else "lib"
                val dest = PathConfinement.resolveSafeChild(rawDir, "native_libs/$abiFolder/${lib.name}") ?: continue
                if (seenPartitionSos.add("$abiFolder/${lib.name}")) {
                    val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(p, dest, useRoot)
                    if (ok && dest.length() > 0L) {
                        rawCount++
                        copiedNativeFiles.add(abiFolder to dest)
                    } else {
                        diagnostics.add("Copie .so échouée ($p) : ${err ?: "introuvable"}")
                    }
                }
            }

            // 3. Copy resolved .jar dependencies
            onProgress("Copie des bibliothèques .jar…")
            val copiedJarFiles = mutableListOf<Pair<String, File>>()
            for (jar in report.jarDependencies) {
                val p = jar.pathOnPartition ?: continue
                val dest = PathConfinement.resolveSafeChild(rawDir, "framework_jars/${p.substringAfterLast('/')}") ?: continue
                val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(p, dest, useRoot)
                if (ok && dest.length() > 0L) {
                    rawCount++
                    copiedJarFiles.add(jar.name to dest)
                } else {
                    diagnostics.add("Copie JAR échouée ($p) : ${err ?: "introuvable"}")
                }
            }

            // 4. Copy related APKs (overlays RRO / sharedUserId peers / splits)
            val copiedRelatedApkFiles = mutableListOf<Pair<String, File>>()
            for (peer in report.relatedApks) {
                val peerRel = peer.apkPath.removePrefix(peer.partitionPath).trimStart('/')
                val peerDest = PathConfinement.resolveSafeChild(rawDir, "related_apks/$peerRel") ?: continue
                val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(peer.apkPath, peerDest, useRoot)
                if (ok && peerDest.length() > 0L) {
                    rawCount++
                    copiedRelatedApkFiles.add(peer.locationType.label to peerDest)
                } else {
                    diagnostics.add("Copie APK lié échouée (${peer.apkPath}) : ${err ?: "échec"}")
                }
            }

            // 5. Copy referenced ROM config / SELinux / init.rc / permissions files
            val configPaths = report.configLineMatches.map { it.filePath }.distinct()
            val configContextBuilder = StringBuilder()
            for (cfgPath in configPaths) {
                runCatching {
                    val cfgDest = PathConfinement.resolveSafeChild(rawDir, "configs/$cfgPath")
                    if (cfgDest != null) {
                        val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(cfgPath, cfgDest, useRoot)
                        if (ok) rawCount++ else diagnostics.add("Config non copiée ($cfgPath) : ${err ?: "échec"}")
                    }
                    val lines = SymlinkSafeFileGateway.readTextLines(cfgPath, useRoot, maxBytes = 2 * 1024 * 1024)
                    if (lines.isNotEmpty()) {
                        val matchedNums = report.configLineMatches
                            .filter { it.filePath == cfgPath }
                            .map { it.lineNumber }
                            .distinct()
                        configContextBuilder.appendLine("=== $cfgPath ===")
                        matchedNums.forEach { ln ->
                            val from = (ln - 4).coerceAtLeast(1)
                            val to = (ln + 4).coerceAtMost(lines.size)
                            configContextBuilder.appendLine("--- Lignes $from..$to (cible #$ln) ---")
                            for (i in from..to) {
                                val marker = if (i == ln) ">>" else "  "
                                configContextBuilder.appendLine("$marker ${i.toString().padStart(4)}: ${lines[i - 1]}")
                            }
                        }
                        configContextBuilder.appendLine()
                    }
                }.onFailure { err ->
                    diagnostics.add("Lecture config échouée ($cfgPath) : ${err.localizedMessage}")
                }
            }
            if (configContextBuilder.isNotEmpty()) {
                File(workOutDir, "matched_config_blocks.txt").writeText(configContextBuilder.toString(), Charsets.UTF_8)
            }

            // 6. Unpack complete raw APK structure into raw/apk_unpacked
            onProgress("Déballage brut complet de l'APK…")
            val apkUnpackDir = File(rawDir, "apk_unpacked").apply { mkdirs() }
            rawCount += SymlinkSafeFileGateway.unpackZipToDirectory(
                archivePath = rootApkFile.absolutePath,
                destDir = apkUnpackDir,
                useRootFallback = false,
                tempDir = tempDir,
                maxEntries = 35_000
            )

            // 7. Full APK decompilation + flattened source_tree/ + embedded .so disassembly
            onProgress("Décompilation source complète (ARSC, XML, 100% classes DEX)…")
            val flattened = SourceTreeFlattener.flattenAndDisassembleApk(
                apkFile = rootApkFile,
                app = app,
                sourceTreeDir = sourceTreeDir,
                nativeDisasmDir = nativeDisasmDir,
                onProgress = onProgress
            )
            diagnostics.addAll(flattened.diagnostics)

            // 8. Disassemble ALL external/partition .so libraries without exception
            onProgress("Désassemblage complet des bibliothèques .so externes…")
            val allNativeDisasm = mutableListOf<NativeLibDisasmReport>().apply {
                addAll(flattened.embeddedNativeReports)
            }
            val alreadyDisasmKeys = flattened.embeddedNativeReports.map { "${it.abi}/${it.name}" }.toMutableSet()
            for ((abiFolder, libFile) in copiedNativeFiles) {
                val disKey = "$abiFolder/${libFile.name}"
                if (!alreadyDisasmKeys.add(disKey)) continue
                runCatching {
                    val asmRel = "native_disasm/partition_$abiFolder/${libFile.name}.asm"
                    val pseudoRel = "native_disasm/partition_$abiFolder/${libFile.name}.pseudo.c"
                    val asmOut = PathConfinement.resolveSafeChild(nativeDisasmDir, "partition_$abiFolder/${libFile.name}.asm")
                    val pseudoOut = PathConfinement.resolveSafeChild(nativeDisasmDir, "partition_$abiFolder/${libFile.name}.pseudo.c")
                    if (asmOut != null && pseudoOut != null) {
                        val rep = ElfDisassembler.disassembleToFiles(
                            bytes = libFile.readBytes(),
                            libName = libFile.name,
                            abiHint = abiFolder,
                            sourcePath = libFile.absolutePath,
                            asmOutFile = asmOut,
                            pseudoCOutFile = pseudoOut,
                            asmRelPath = asmRel,
                            pseudoCRelPath = pseudoRel
                        )
                        allNativeDisasm.add(rep)
                    }
                }.onFailure { err ->
                    diagnostics.add("Désassemblage .so partition échoué (${libFile.name}) : ${err.localizedMessage}")
                }
            }

            // 9. Resolve Framework & OEM JAR dependencies across scanned partitions
            onProgress("Corrélation avec framework / JARs de la ROM…")
            val frameworkBundle = if (index != null) {
                runCatching {
                    FrameworkDependencyResolver.resolveAndCopy(
                        index = index,
                        report = report,
                        externalTypes = flattened.dexStats.referencedExternalTypes,
                        frameworkOutDir = frameworkDir,
                        tempDir = tempDir,
                        useRoot = useRoot
                    )
                }.getOrElse { err ->
                    diagnostics.add("Résolution Framework partielle : ${err.localizedMessage}")
                    FrameworkResolutionBundle(0, null, emptyList(), emptyList(), emptyList(), emptyList())
                }
            } else {
                FrameworkResolutionBundle(0, null, emptyList(), emptyList(), emptyList(), emptyList())
            }
            diagnostics.addAll(frameworkBundle.diagnostics)
            File(frameworkDir, "FRAMEWORK_CORRELATION.md")
                .writeText(frameworkBundle.buildSummaryMarkdown(), Charsets.UTF_8)

            // 10. Write unpacked_quasi_source files
            var quasiCount = 0
            for (q in report.quasiSourceFiles) {
                val qFile = PathConfinement.resolveSafeChild(quasiDir, q.relativePath) ?: continue
                qFile.parentFile?.mkdirs()
                qFile.writeText(q.fullContent, Charsets.UTF_8)
                quasiCount++
            }

            // 11. Build AOSP graft kit & Magisk/KernelSU module
            onProgress("Génération des kits aosp_source_graft et magisk_ksu_module…")
            RomPortingGuideBuilder.buildAospGraftDirectory(
                aospDir = aospDir,
                app = app,
                report = report,
                rootApkFile = rootApkFile,
                copiedLibs = copiedNativeFiles,
                copiedJars = (copiedJarFiles + frameworkBundle.copiedFrameworkFiles).distinctBy { it.second.name },
                copiedRelatedApks = copiedRelatedApkFiles
            )
            RomPortingGuideBuilder.buildMagiskModuleDirectory(
                magiskDir = magiskDir,
                app = app,
                rootApkFile = rootApkFile,
                copiedLibs = copiedNativeFiles,
                copiedJars = copiedJarFiles,
                aospDir = aospDir
            )

            // 12. Write JSON inventories, Grafting Guide, Ultra-Complete Factual Report & Diagnostics Log
            onProgress("Génération du rapport factuel complet…")
            File(workOutDir, "dependencies_inventory.json")
                .writeText(buildInventoryJson(app, report, apkFileName, apkSizeBytes, flattened, allNativeDisasm, frameworkBundle), Charsets.UTF_8)
            File(workOutDir, "graft_anchors.json")
                .writeText(buildAnchorsJson(app, report), Charsets.UTF_8)

            val fullGuideText = RomPortingGuideBuilder.buildImplementationAndPortingGuide(
                app = app,
                report = report,
                apkFileName = apkFileName,
                apkSizeBytes = apkSizeBytes
            )
            File(workOutDir, "IMPLEMENTATION_ET_PORTAGE_ROM.md").writeText(fullGuideText, Charsets.UTF_8)
            File(workOutDir, "ROM_GRAFTING_GUIDE.md").writeText(fullGuideText, Charsets.UTF_8)

            val factualReportText = FactualReportBuilder.build(
                app = app,
                report = report,
                apkFileName = apkFileName,
                apkSizeBytes = apkSizeBytes,
                dexStats = flattened.dexStats,
                decodedResXmlCount = flattened.decodedResXmlCount,
                arscEntriesCount = flattened.arscEntriesCount,
                nativeDisasmReports = allNativeDisasm,
                frameworkBundle = frameworkBundle,
                diagnostics = diagnostics,
                metaInfSummary = flattened.metaInfSummary
            )
            val factualReportFile = File(workOutDir, "RAPPORT_FACTUEL_COMPLET.md")
            factualReportFile.writeText(factualReportText, Charsets.UTF_8)

            File(workOutDir, "extraction_diagnostics.log").writeText(
                if (diagnostics.isEmpty()) "OK: 0 erreur détectée pendant l'extraction complète.\n"
                else diagnostics.joinToString("\n"),
                Charsets.UTF_8
            )

            Result.success(
                ExtractionResult(
                    app = app,
                    outputDir = displayedOutputDir,
                    rawFilesCount = rawCount,
                    quasiSourceCount = quasiCount,
                    anchorsCount = report.graftingAnchors.size,
                    summaryPath = factualReportFile.absolutePath,
                    apkFilePath = rootApkFile.absolutePath,
                    apkSizeBytes = apkSizeBytes,
                    decompiledClassesCount = flattened.dexStats.totalClassesDecompiled,
                    disassembledNativeLibsCount = allNativeDisasm.size,
                    frameworkCorrelationsCount = frameworkBundle.correlations.size,
                    diagnosticsCount = diagnostics.size,
                    diagnosticsPreview = diagnostics.take(5)
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun jsonStr(value: String?): String {
        if (value == null) return "null"
        val sb = StringBuilder(value.length + 4).append('"')
        for (ch in value) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) sb.append(String.format("\\u%04x", ch.code)) else sb.append(ch)
            }
        }
        return sb.append('"').toString()
    }

    private fun jsonStrArray(items: List<String>): String =
        items.joinToString(prefix = "[", postfix = "]", separator = ", ") { jsonStr(it) }

    private fun buildAnchorsJson(app: ScannedApp, report: AppAnalysisReport): String = buildString {
        appendLine("{")
        appendLine("  \"packageName\": ${jsonStr(app.packageName)},")
        appendLine("  \"appName\": ${jsonStr(app.appName)},")
        appendLine("  \"sourcePartition\": ${jsonStr(app.partitionType.badgeCode)},")
        appendLine("  \"locationType\": ${jsonStr(app.locationType.label)},")
        appendLine("  \"anchors\": [")
        report.graftingAnchors.forEachIndexed { idx, anchor ->
            val comma = if (idx < report.graftingAnchors.lastIndex) "," else ""
            appendLine("    {")
            appendLine("      \"title\": ${jsonStr(anchor.title)},")
            appendLine("      \"category\": ${jsonStr(anchor.category)},")
            appendLine("      \"targetPath\": ${jsonStr(anchor.targetPath)},")
            appendLine("      \"snippet\": ${jsonStr(anchor.snippet)},")
            appendLine("      \"notes\": ${jsonStr(anchor.notes)}")
            appendLine("    }$comma")
        }
        appendLine("  ]")
        append("}")
    }

    private fun buildInventoryJson(
        app: ScannedApp,
        report: AppAnalysisReport,
        apkFileName: String,
        apkSizeBytes: Long,
        flattened: FlattenedApkResult,
        disasmReports: List<NativeLibDisasmReport>,
        frameworkBundle: FrameworkResolutionBundle
    ): String = buildString {
        appendLine("{")
        appendLine("  \"packageName\": ${jsonStr(app.packageName)},")
        appendLine("  \"appName\": ${jsonStr(app.appName)},")
        appendLine("  \"apkFileName\": ${jsonStr(apkFileName)},")
        appendLine("  \"apkSizeBytes\": $apkSizeBytes,")
        appendLine("  \"versionName\": ${jsonStr(app.versionName)},")
        appendLine("  \"versionCode\": ${app.versionCode},")
        appendLine("  \"decompiledClassesCount\": ${flattened.dexStats.totalClassesDecompiled},")
        appendLine("  \"arscEntriesCount\": ${flattened.arscEntriesCount},")
        appendLine("  \"disassembledNativeLibsCount\": ${disasmReports.size},")
        appendLine("  \"frameworkCorrelationsCount\": ${frameworkBundle.correlations.size},")
        appendLine("  \"sharedUserId\": ${jsonStr(app.sharedUserId)},")
        appendLine("  \"sourcePartition\": ${jsonStr(app.partitionType.badgeCode)},")
        appendLine("  \"requestedPermissions\": ${jsonStrArray(report.requestedPermissions)},")
        appendLine("  \"oemFrameworkApis\": ${jsonStrArray((report.oemFrameworkApis + flattened.dexStats.oemApis).distinct())},")
        appendLine("  \"nativeLibsDisassembled\": ${jsonStrArray(disasmReports.map { "${it.name} (${it.abi}) -> ${it.asmOutputRelPath}" })},")
        appendLine("  \"frameworkMatchedJars\": ${jsonStrArray(frameworkBundle.correlations.map { "${it.className} @ ${it.jarPath}" }.distinct())}")
        append("}")
    }
}
