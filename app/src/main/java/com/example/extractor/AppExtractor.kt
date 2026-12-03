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
import com.example.system.SymlinkSafeFileGateway
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object AppExtractor {

    private const val EXTRACT_SUBDIR = "APPPORT/ExtractAPP"

    fun resolveExtractRoot(context: Context): File {
        val sdcardTarget = File(Environment.getExternalStorageDirectory(), EXTRACT_SUBDIR)
        if (sdcardTarget.exists() || sdcardTarget.mkdirs()) {
            if (sdcardTarget.canWrite()) return sdcardTarget
        }
        return File(context.getExternalFilesDir(null), EXTRACT_SUBDIR).apply { mkdirs() }
    }

    suspend fun extractApp(
        context: Context,
        app: ScannedApp,
        index: PartitionIndex,
        existingReport: AppAnalysisReport?,
        rootGranted: Boolean,
        onProgress: (String) -> Unit = {}
    ): Result<ExtractionResult> = withContext(Dispatchers.IO) {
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
            val baseRoot = resolveExtractRoot(context)
            val appOutDir = PathConfinement.resolveSafeChild(baseRoot, safeName)
                ?: return@withContext Result.failure(IllegalArgumentException("Nom de dossier d'export invalide."))
            appOutDir.mkdirs()

            val rawDir = File(appOutDir, "raw").apply { mkdirs() }
            val quasiDir = File(appOutDir, "unpacked_quasi_source").apply { mkdirs() }

            var rawCount = 0

            // 1. Extract APK + adjacent files (.odex/.vdex/.art/.prof/.dm/.so) preserving partition relative paths
            onProgress("Copie des fichiers bruts vers sdcard/APPPORT/ExtractAPP…")
            val apkRel = app.apkPath.removePrefix(app.partitionPath).trimStart('/')
            val apkDest = PathConfinement.resolveSafeChild(rawDir, "partition/${app.partitionType.badgeCode}/$apkRel")
            if (apkDest != null && SymlinkSafeFileGateway.copyFileTo(app.apkPath, apkDest, useRoot)) {
                rawCount++
            }
            for (adj in app.adjacentArtifacts) {
                val adjRel = adj.removePrefix(app.partitionPath).trimStart('/')
                val adjDest = PathConfinement.resolveSafeChild(rawDir, "partition/${app.partitionType.badgeCode}/$adjRel")
                if (adjDest != null && SymlinkSafeFileGateway.copyFileTo(adj, adjDest, useRoot)) rawCount++
            }

            // 2. Copy all resolved partition .so libraries
            onProgress("Extraction des bibliothèques natives (.so)…")
            for (lib in report.nativeLibs) {
                val p = lib.pathOnPartition ?: continue
                if ("!/" in p) continue
                val abiFolder = if ("lib64" in p || "64" in lib.abi) "lib64" else "lib"
                val dest = PathConfinement.resolveSafeChild(rawDir, "native_libs/$abiFolder/${lib.name}") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(p, dest, useRoot)) rawCount++
            }

            // 3. Copy all resolved .jar dependencies
            onProgress("Extraction des bibliothèques .jar…")
            for (jar in report.jarDependencies) {
                val p = jar.pathOnPartition ?: continue
                val dest = PathConfinement.resolveSafeChild(rawDir, "framework_jars/${p.substringAfterLast('/')}") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(p, dest, useRoot)) rawCount++
            }

            // 4. Copy related APKs (overlays RRO / sharedUserId peers / same-dir splits)
            for (peer in report.relatedApks) {
                val peerRel = peer.apkPath.removePrefix(peer.partitionPath).trimStart('/')
                val peerDest = PathConfinement.resolveSafeChild(rawDir, "related_apks/$peerRel") ?: continue
                if (SymlinkSafeFileGateway.copyFileTo(peer.apkPath, peerDest, useRoot)) rawCount++
            }

            // 5. Copy ALL referenced config / SELinux / init.rc / permissions / public.libraries files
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
                File(appOutDir, "matched_config_blocks.txt")
                    .writeText(configContextBuilder.toString(), Charsets.UTF_8)
            }

            // 6. Complete APK unpacking directly to disk with ZipFile + strict PathConfinement (no 600-entry cap)
            onProgress("Déballage complet de l'APK (ressources, assets, DEX, .so, META-INF)…")
            val apkUnpackDir = File(rawDir, "apk_unpacked").apply { mkdirs() }
            rawCount += SymlinkSafeFileGateway.unpackZipToDirectory(
                archivePath = app.apkPath,
                destDir = apkUnpackDir,
                useRootFallback = useRoot,
                tempDir = context.cacheDir,
                maxEntries = 25_000
            )

            // 7. Write ALL unpacked quasi-source files (decoded manifest, res/xml/*, DEX quasi-Java, ELF headers)
            var quasiCount = 0
            for (q in report.quasiSourceFiles) {
                val qFile = PathConfinement.resolveSafeChild(quasiDir, q.relativePath) ?: continue
                qFile.parentFile?.mkdirs()
                qFile.writeText(q.fullContent, Charsets.UTF_8)
                quasiCount++
            }

            // 8. Export structured dependency inventory JSON + ROM Grafting Guide
            onProgress("Génération des points d'ancrage et du manifeste d'inventaire…")
            val inventoryJson = JSONObject().apply {
                put("packageName", app.packageName)
                put("appName", app.appName)
                put("versionName", app.versionName)
                put("versionCode", app.versionCode)
                put("sharedUserId", app.sharedUserId ?: JSONObject.NULL)
                put("sourcePartition", app.partitionType.badgeCode)
                put("locationType", app.locationType.label)
                put("apkPath", app.apkPath)
                put("abiDirs", JSONArray(app.abiDirs))
                put("adjacentArtifacts", JSONArray(app.adjacentArtifacts))
                put("requestedPermissions", JSONArray(report.requestedPermissions))
                put("declaredPermissions", JSONArray(report.declaredPermissions))
                put("activities", JSONArray(report.activities))
                put("services", JSONArray(report.services))
                put("receivers", JSONArray(report.receivers))
                put("providers", JSONArray(report.providers))
                put("nativeLibs", JSONArray().apply {
                    report.nativeLibs.forEach { lib ->
                        put(
                            JSONObject()
                                .put("name", lib.name)
                                .put("abi", lib.abi)
                                .put("sourceLocation", lib.sourceLocation)
                                .put("pathOnPartition", lib.pathOnPartition ?: JSONObject.NULL)
                                .put("isResolved", lib.isResolved)
                                .put("dtNeeded", JSONArray(lib.dtNeeded))
                                .put("jniSymbols", JSONArray(lib.jniSymbols))
                        )
                    }
                })
                put("jarDependencies", JSONArray().apply {
                    report.jarDependencies.forEach { jar ->
                        put(
                            JSONObject()
                                .put("name", jar.name)
                                .put("isRequired", jar.isRequired)
                                .put("isResolved", jar.isResolved)
                                .put("pathOnPartition", jar.pathOnPartition ?: JSONObject.NULL)
                                .put("classCount", jar.classCount)
                        )
                    }
                })
            }
            File(appOutDir, "dependencies_inventory.json").writeText(inventoryJson.toString(2), Charsets.UTF_8)

            val guideFile = File(appOutDir, "ROM_GRAFTING_GUIDE.md")
            guideFile.writeText(buildMarkdownGuide(app, report), Charsets.UTF_8)

            val anchorsJson = JSONObject().apply {
                put("packageName", app.packageName)
                put("appName", app.appName)
                put("sourcePartition", app.partitionType.badgeCode)
                put("locationType", app.locationType.label)
                put("anchors", JSONArray().apply {
                    report.graftingAnchors.forEach { anchor ->
                        put(
                            JSONObject()
                                .put("title", anchor.title)
                                .put("category", anchor.category)
                                .put("targetPath", anchor.targetPath)
                                .put("snippet", anchor.snippet)
                                .put("notes", anchor.notes)
                        )
                    }
                })
            }
            File(appOutDir, "graft_anchors.json").writeText(anchorsJson.toString(2), Charsets.UTF_8)

            Result.success(
                ExtractionResult(
                    app = app,
                    outputDir = appOutDir.absolutePath,
                    rawFilesCount = rawCount,
                    quasiSourceCount = quasiCount,
                    anchorsCount = report.graftingAnchors.size,
                    summaryPath = guideFile.absolutePath
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun buildMarkdownGuide(app: ScannedApp, report: AppAnalysisReport): String = buildString {
        appendLine("# Guide de Greffe Custom ROM — ${app.appName}")
        appendLine()
        appendLine("- **Package** : `${app.packageName}`")
        appendLine("- **Version** : `${app.versionName}` (${app.versionCode})")
        appendLine("- **Partition source** : `${app.partitionType.label}` (`${app.locationType.label}`)")
        appendLine("- **Chemin APK source** : `${app.apkPath}`")
        if (app.sharedUserId != null) {
            appendLine("- **SharedUserId** : `${app.sharedUserId}`")
        }
        appendLine()
        appendLine("## 1. Dépendances obligatoires détectées")
        appendLine("### Bibliothèques natives (.so)")
        if (report.nativeLibs.isEmpty()) {
            appendLine("_Aucune bibliothèque native requise._")
        } else {
            report.nativeLibs.forEach { lib ->
                appendLine("- `${lib.name}` (${lib.abi}) — ${lib.sourceLocation} -> `${lib.pathOnPartition ?: "Système"}`")
                if (lib.dtNeeded.isNotEmpty()) {
                    appendLine("  - `DT_NEEDED`: ${lib.dtNeeded.joinToString(", ")}")
                }
            }
        }
        appendLine()
        appendLine("### Bibliothèques JAR / Framework")
        if (report.jarDependencies.isEmpty()) {
            appendLine("_Aucune déclaration `uses-library`._")
        } else {
            report.jarDependencies.forEach { jar ->
                appendLine("- `${jar.name}` (obligatoire=${jar.isRequired}) -> `${jar.pathOnPartition ?: "Non trouvé localement"}`")
            }
        }
        appendLine()
        appendLine("## 2. Points d'ancrage pour greffe Custom ROM")
        report.graftingAnchors.forEach { anchor ->
            appendLine()
            appendLine("### ${anchor.title} (${anchor.category})")
            appendLine("**Cible recommandée** : `${anchor.targetPath}`")
            appendLine()
            appendLine(anchor.notes)
            appendLine()
            appendLine("```")
            appendLine(anchor.snippet.trimEnd())
            appendLine("```")
        }
        appendLine()
        appendLine("## 3. Lignes de configuration & contextes SELinux extraits")
        if (report.configLineMatches.isEmpty()) {
            appendLine("_Aucune ligne externe référencée dans les partitions sélectionnées._")
        } else {
            report.configLineMatches.forEach { m ->
                appendLine("- **[${m.category}]** `${m.filePath}:${m.lineNumber}` -> `${m.lineContent}`")
            }
        }
    }
}
