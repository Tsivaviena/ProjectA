package com.example.extractor

import android.content.Context
import android.os.Environment
import com.example.analyzer.AppAnalyserEngine
import com.example.analyzer.PartitionIndex
import com.example.model.AccessMode
import com.example.model.AppAnalysisReport
import com.example.model.ExtractionResult
import com.example.model.ScannedApp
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
                useRoot = useRoot,
                displayedOutputDir = displayedOutputDir,
                onProgress = onProgress
            ).getOrElse { err ->
                return@withContext Result.failure(err)
            }

            if (publishViaRoot) {
                onProgress("Publication vers /sdcard/APPPORT/ExtractAPP via Root…")
                val publishedRoot = RootBridge.publishDirectoryToExternalStorage(workOutDir, relativeSubdir)
                    ?: return@withContext Result.failure(
                        IllegalStateException(
                            "Échec de publication vers /sdcard/$relativeSubdir. Accordez l'accès stockage dans Paramètres."
                        )
                    )
                val apkName = File(result.apkFilePath).name
                val qApk1 = RootBridge.shellQuote("/data/media/0/$relativeSubdir/$apkName")
                val qApk2 = RootBridge.shellQuote("$publishedRoot/$apkName")
                val verifyApk = RootBridge.runSuCommand("test -s $qApk1 || test -s $qApk2")
                if (verifyApk.exitCode != 0) {
                    return@withContext Result.failure(
                        IllegalStateException("APK copié introuvable dans $publishedRoot/$apkName.")
                    )
                }
                return@withContext Result.success(
                    result.copy(
                        outputDir = publishedRoot,
                        summaryPath = "$publishedRoot/IMPLEMENTATION_ET_PORTAGE_ROM.md",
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
        displayedOutputDir: String = workOutDir.absolutePath,
        onProgress: (String) -> Unit = {}
    ): Result<ExtractionResult> = withContext(Dispatchers.IO) {
        try {
            workOutDir.mkdirs()
            val rawDir = File(workOutDir, "raw").apply { mkdirs() }
            val quasiDir = File(workOutDir, "unpacked_quasi_source").apply { mkdirs() }
            val aospDir = File(workOutDir, "aosp_source_graft").apply { mkdirs() }
            val magiskDir = File(workOutDir, "magisk_ksu_module").apply { mkdirs() }

            var rawCount = 0

            // 1. Extract verified base APK visibly at root of output dir + inside raw/partition/...
            onProgress("Extraction de l'APK principal (${app.appName})…")
            val moduleName = RomPortingGuideBuilder.computeModuleName(app)
            val apkFileName = app.apkPath.substringAfterLast('/').ifBlank { "$moduleName.apk" }
            val rootApkFile = PathConfinement.resolveSafeChild(workOutDir, apkFileName)
                ?: return@withContext Result.failure(IllegalArgumentException("Nom d'APK invalide : $apkFileName"))

            val apkCopied = SymlinkSafeFileGateway.copyFileTo(app.apkPath, rootApkFile, useRoot)
            if (!apkCopied || !rootApkFile.exists() || rootApkFile.length() == 0L) {
                return@withContext Result.failure(
                    IllegalStateException(
                        "Impossible d'extraire l'APK source (${app.apkPath}) — fichier vide ou accès refusé. Vérifiez les droits Root (su)."
                    )
                )
            }
            val apkSizeBytes = rootApkFile.length()
            rawCount++

            val apkRel = app.apkPath.removePrefix(app.partitionPath).trimStart('/')
            val rawApkDest = PathConfinement.resolveSafeChild(
                rawDir,
                "partition/${app.partitionType.badgeCode}/$apkRel"
            )
            if (rawApkDest != null) {
                rawApkDest.parentFile?.mkdirs()
                rootApkFile.copyTo(rawApkDest, overwrite = true)
                rawCount++
            }

            // Adjacent artifacts (.odex/.vdex/.art/.prof/.dm/.so)
            for (adj in app.adjacentArtifacts) {
                val adjRel = adj.removePrefix(app.partitionPath).trimStart('/')
                val adjDest = PathConfinement.resolveSafeChild(
                    rawDir,
                    "partition/${app.partitionType.badgeCode}/$adjRel"
                )
                if (adjDest != null && SymlinkSafeFileGateway.copyFileTo(adj, adjDest, useRoot)) {
                    rawCount++
                }
            }

            // 2. Copy all resolved partition .so libraries
            onProgress("Extraction des bibliothèques natives (.so)…")
            val copiedNativeFiles = mutableListOf<Pair<String, File>>()
            for (lib in report.nativeLibs) {
                val p = lib.pathOnPartition ?: continue
                if ("!/" in p) continue
                val abiFolder = if ("lib64" in p || "64" in lib.abi) "lib64" else "lib"
                val dest = PathConfinement.resolveSafeChild(rawDir, "native_libs/$abiFolder/${lib.name}") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(p, dest, useRoot) && dest.length() > 0L) {
                    rawCount++
                    copiedNativeFiles.add(abiFolder to dest)
                }
            }

            // 3. Copy all resolved .jar dependencies
            onProgress("Extraction des bibliothèques .jar…")
            val copiedJarFiles = mutableListOf<Pair<String, File>>()
            for (jar in report.jarDependencies) {
                val p = jar.pathOnPartition ?: continue
                val dest = PathConfinement.resolveSafeChild(
                    rawDir,
                    "framework_jars/${p.substringAfterLast('/')}"
                ) ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(p, dest, useRoot) && dest.length() > 0L) {
                    rawCount++
                    copiedJarFiles.add(jar.name to dest)
                }
            }

            // 4. Copy related APKs (overlays RRO / sharedUserId peers / same-dir splits)
            val copiedRelatedApkFiles = mutableListOf<Pair<String, File>>()
            for (peer in report.relatedApks) {
                val peerRel = peer.apkPath.removePrefix(peer.partitionPath).trimStart('/')
                val peerDest = PathConfinement.resolveSafeChild(rawDir, "related_apks/$peerRel") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(peer.apkPath, peerDest, useRoot) && peerDest.length() > 0L) {
                    rawCount++
                    copiedRelatedApkFiles.add(peer.locationType.label to peerDest)
                }
            }

            // 5. Copy referenced config / SELinux / init.rc / permissions / public.libraries files
            val configPaths = report.configLineMatches.map { it.filePath }.distinct()
            val configContextBuilder = StringBuilder()
            for (cfgPath in configPaths) {
                val cfgDest = PathConfinement.resolveSafeChild(rawDir, "configs/$cfgPath") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(cfgPath, cfgDest, useRoot)) rawCount++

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
            }
            if (configContextBuilder.isNotEmpty()) {
                File(workOutDir, "matched_config_blocks.txt")
                    .writeText(configContextBuilder.toString(), Charsets.UTF_8)
            }

            // 6. Unpack the verified local rootApkFile completely into raw/apk_unpacked
            onProgress("Déballage complet de l'APK (ressources, assets, DEX, .so, META-INF)…")
            val apkUnpackDir = File(rawDir, "apk_unpacked").apply { mkdirs() }
            rawCount += SymlinkSafeFileGateway.unpackZipToDirectory(
                archivePath = rootApkFile.absolutePath,
                destDir = apkUnpackDir,
                useRootFallback = false,
                tempDir = tempDir,
                maxEntries = 25_000
            )

            // 7. Write unpacked quasi-source files (ARCHITECTURE_LOGIQUE.md, oem_framework_apis.txt, manifest, res/xml/*, DEX, ELF, JAR)
            var quasiCount = 0
            for (q in report.quasiSourceFiles) {
                val qFile = PathConfinement.resolveSafeChild(quasiDir, q.relativePath) ?: continue
                qFile.parentFile?.mkdirs()
                qFile.writeText(q.fullContent, Charsets.UTF_8)
                quasiCount++
            }

            // 8. Build ready-to-paste AOSP graft kit & Magisk/KernelSU module overlay
            onProgress("Assemblage des kits aosp_source_graft et magisk_ksu_module…")
            RomPortingGuideBuilder.buildAospGraftDirectory(
                aospDir = aospDir,
                app = app,
                report = report,
                rootApkFile = rootApkFile,
                copiedLibs = copiedNativeFiles,
                copiedJars = copiedJarFiles,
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

            // 9. Export structured dependency inventory JSON + Implementation & Porting Guides
            onProgress("Génération du guide d'implémentation & portage ROM…")
            File(workOutDir, "dependencies_inventory.json")
                .writeText(buildInventoryJson(app, report, apkFileName, apkSizeBytes), Charsets.UTF_8)

            val fullGuideText = RomPortingGuideBuilder.buildImplementationAndPortingGuide(
                app = app,
                report = report,
                apkFileName = apkFileName,
                apkSizeBytes = apkSizeBytes
            )
            val primaryGuideFile = File(workOutDir, "IMPLEMENTATION_ET_PORTAGE_ROM.md")
            primaryGuideFile.writeText(fullGuideText, Charsets.UTF_8)
            File(workOutDir, "ROM_GRAFTING_GUIDE.md").writeText(fullGuideText, Charsets.UTF_8)

            File(workOutDir, "graft_anchors.json")
                .writeText(buildAnchorsJson(app, report), Charsets.UTF_8)

            Result.success(
                ExtractionResult(
                    app = app,
                    outputDir = displayedOutputDir,
                    rawFilesCount = rawCount,
                    quasiSourceCount = quasiCount,
                    anchorsCount = report.graftingAnchors.size,
                    summaryPath = primaryGuideFile.absolutePath,
                    apkFilePath = rootApkFile.absolutePath,
                    apkSizeBytes = apkSizeBytes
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
        apkSizeBytes: Long
    ): String = buildString {
        appendLine("{")
        appendLine("  \"packageName\": ${jsonStr(app.packageName)},")
        appendLine("  \"appName\": ${jsonStr(app.appName)},")
        appendLine("  \"apkFileName\": ${jsonStr(apkFileName)},")
        appendLine("  \"apkSizeBytes\": $apkSizeBytes,")
        appendLine("  \"versionName\": ${jsonStr(app.versionName)},")
        appendLine("  \"versionCode\": ${app.versionCode},")
        appendLine("  \"minSdkVersion\": ${jsonStr(report.minSdkVersion)},")
        appendLine("  \"targetSdkVersion\": ${jsonStr(report.targetSdkVersion)},")
        appendLine("  \"sharedUserId\": ${jsonStr(app.sharedUserId)},")
        appendLine("  \"sourcePartition\": ${jsonStr(app.partitionType.badgeCode)},")
        appendLine("  \"locationType\": ${jsonStr(app.locationType.label)},")
        appendLine("  \"apkPath\": ${jsonStr(app.apkPath)},")
        appendLine("  \"abiDirs\": ${jsonStrArray(app.abiDirs)},")
        appendLine("  \"adjacentArtifacts\": ${jsonStrArray(app.adjacentArtifacts)},")
        appendLine("  \"requestedPermissions\": ${jsonStrArray(report.requestedPermissions)},")
        appendLine("  \"declaredPermissions\": ${jsonStrArray(report.declaredPermissions)},")
        appendLine("  \"activities\": ${jsonStrArray(report.activities)},")
        appendLine("  \"services\": ${jsonStrArray(report.services)},")
        appendLine("  \"receivers\": ${jsonStrArray(report.receivers)},")
        appendLine("  \"providers\": ${jsonStrArray(report.providers)},")
        appendLine("  \"oemFrameworkApis\": ${jsonStrArray(report.oemFrameworkApis)},")
        appendLine("  \"dexServices\": ${jsonStrArray(report.dexServices)},")
        appendLine("  \"dexSystemProperties\": ${jsonStrArray(report.dexSystemProperties)},")
        appendLine("  \"settingsKeys\": ${jsonStrArray(report.settingsKeys)},")
        appendLine("  \"dexNativeMethods\": ${jsonStrArray(report.dexNativeMethods)},")
        appendLine("  \"portReadinessWarnings\": ${jsonStrArray(report.portReadinessWarnings)},")
        appendLine("  \"nativeLibs\": [")
        report.nativeLibs.forEachIndexed { idx, lib ->
            val comma = if (idx < report.nativeLibs.lastIndex) "," else ""
            appendLine("    {")
            appendLine("      \"name\": ${jsonStr(lib.name)},")
            appendLine("      \"abi\": ${jsonStr(lib.abi)},")
            appendLine("      \"sourceLocation\": ${jsonStr(lib.sourceLocation)},")
            appendLine("      \"pathOnPartition\": ${jsonStr(lib.pathOnPartition)},")
            appendLine("      \"isResolved\": ${lib.isResolved},")
            appendLine("      \"dtNeeded\": ${jsonStrArray(lib.dtNeeded)},")
            appendLine("      \"jniSymbols\": ${jsonStrArray(lib.jniSymbols)}")
            appendLine("    }$comma")
        }
        appendLine("  ],")
        appendLine("  \"jarDependencies\": [")
        report.jarDependencies.forEachIndexed { idx, jar ->
            val comma = if (idx < report.jarDependencies.lastIndex) "," else ""
            appendLine("    {")
            appendLine("      \"name\": ${jsonStr(jar.name)},")
            appendLine("      \"isRequired\": ${jar.isRequired},")
            appendLine("      \"isResolved\": ${jar.isResolved},")
            appendLine("      \"pathOnPartition\": ${jsonStr(jar.pathOnPartition)},")
            appendLine("      \"classCount\": ${jar.classCount}")
            appendLine("    }$comma")
        }
        appendLine("  ]")
        append("}")
    }
}
