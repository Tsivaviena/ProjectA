package com.example.debloat

import android.content.Context
import android.os.Environment
import com.example.model.DebloatImpactReport
import com.example.model.DebloatSafetyLevel
import com.example.model.MovedFileRecord
import com.example.model.PatchedFileRecord
import com.example.model.QuarantineEntry
import com.example.system.PathConfinement
import com.example.system.RootBridge
import com.example.system.SymlinkSafeFileGateway
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object QuarantineManager {

    private const val QUARANTINE_ROOT_NAME = "APPPORT/Quarantine"

    fun resolveQuarantineBaseDir(context: Context): File {
        val sdcardDir = File(Environment.getExternalStorageDirectory(), QUARANTINE_ROOT_NAME)
        if (sdcardDir.exists() || sdcardDir.mkdirs()) {
            if (sdcardDir.canWrite()) return sdcardDir
        }
        return File(context.getExternalFilesDir(null), QUARANTINE_ROOT_NAME).apply { mkdirs() }
    }

    suspend fun quarantineApp(
        context: Context,
        impact: DebloatImpactReport,
        forceAllowCaution: Boolean,
        useRoot: Boolean
    ): Result<QuarantineEntry> = withContext(Dispatchers.IO) {
        if (impact.safetyLevel == DebloatSafetyLevel.BLOCKED_CRITICAL) {
            return@withContext Result.failure(
                IllegalStateException("Debloat bloqué : ${impact.reasons.firstOrNull() ?: "paquet critique AOSP"}")
            )
        }
        if (impact.safetyLevel == DebloatSafetyLevel.CAUTION && !forceAllowCaution) {
            return@withContext Result.failure(
                IllegalStateException("Confirmation requise pour ce paquet système (${impact.reasons.joinToString("; ")})")
            )
        }

        val timestamp = System.currentTimeMillis()
        val safePkg = impact.app.packageName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val entryId = "${timestamp}_$safePkg"
        val baseDir = resolveQuarantineBaseDir(context)
        val entryDir = File(baseDir, entryId).apply { mkdirs() }
        val filesDir = File(entryDir, "files").apply { mkdirs() }
        val backupsDir = File(entryDir, "backups").apply { mkdirs() }

        val movedRecords = mutableListOf<MovedFileRecord>()
        val patchedRecords = mutableListOf<PatchedFileRecord>()
        var totalBytes = 0L

        // 1. Move dedicated files with strict PathConfinement into quarantine files/
        for (srcPath in impact.filesToQuarantine) {
            if (!PathConfinement.isValidAbsolutePath(srcPath)) continue
            val srcFile = File(srcPath)
            if (SymlinkSafeFileGateway.isSymlinkDirect(srcFile)) continue
            val destFile = PathConfinement.resolveSafeChild(filesDir, srcPath) ?: continue
            val fileSize = if (srcFile.exists()) srcFile.length() else 0L
            val moved = SymlinkSafeFileGateway.moveFile(srcPath, destFile, useRoot)
            if (moved) {
                totalBytes += fileSize
                movedRecords.add(MovedFileRecord(originalPath = srcPath, backupPath = destFile.absolutePath))
            }
        }

        // 2. Patch shared config files intelligently (XML block-aware + XmlPull/DOM validation; RC/prop line-safe)
        val folderName = impact.app.appDirPath.substringAfterLast('/')
        val targetTokens = linkedSetOf(impact.app.packageName).apply {
            if (folderName.length >= 5 && folderName !in setOf("app", "priv-app", "overlay", "framework")) {
                add(folderName)
            }
            impact.app.sharedUserId?.let { add(it) }
        }

        val linesByFile = impact.configLinesToPatch.groupBy { it.filePath }
        for ((cfgPath, matches) in linesByFile) {
            if (!PathConfinement.isValidAbsolutePath(cfgPath)) continue
            val origLines = SymlinkSafeFileGateway.readTextLines(cfgPath, useRoot, maxBytes = 1024 * 1024)
            if (origLines.isEmpty()) continue

            val backupFile = PathConfinement.resolveSafeChild(backupsDir, cfgPath) ?: continue
            val copied = SymlinkSafeFileGateway.copyFileTo(cfgPath, backupFile, useRoot)
            if (!copied) continue

            val isXml = cfgPath.endsWith(".xml", ignoreCase = true)
            if (isXml) {
                val origText = origLines.joinToString("\n")
                when (val xmlResult = XmlSmartPatcher.removeMatchingBlocks(origText, targetTokens)) {
                    is XmlPatchResult.Patched -> {
                        val wrote = SymlinkSafeFileGateway.writeText(
                            destPath = cfgPath,
                            content = xmlResult.content,
                            useRootFallback = useRoot
                        )
                        if (wrote) {
                            patchedRecords.add(
                                PatchedFileRecord(
                                    originalPath = cfgPath,
                                    backupPath = backupFile.absolutePath,
                                    removedLinesCount = xmlResult.removedBlocksCount
                                )
                            )
                        }
                    }
                    is XmlPatchResult.Aborted -> {
                        // Do not corrupt XML; remove unused backup copy
                        backupFile.delete()
                    }
                }
            } else {
                val lineNumbers = matches.map { it.lineNumber }.toSet()
                val patchedLines = origLines.mapIndexed { idx, line ->
                    if ((idx + 1) in lineNumbers) {
                        "# APPi Debloat (${impact.app.packageName}): $line"
                    } else {
                        line
                    }
                }
                val wrote = SymlinkSafeFileGateway.writeText(
                    destPath = cfgPath,
                    content = patchedLines.joinToString("\n"),
                    useRootFallback = useRoot
                )
                if (wrote) {
                    patchedRecords.add(
                        PatchedFileRecord(
                            originalPath = cfgPath,
                            backupPath = backupFile.absolutePath,
                            removedLinesCount = lineNumbers.size
                        )
                    )
                }
            }
        }

        // 3. Clean empty app directory if applicable (never follow symlinks)
        val appDir = File(impact.app.appDirPath)
        val dirName = appDir.name
        if (dirName !in setOf("app", "priv-app", "overlay", "framework", "local")) {
            if (appDir.exists() && appDir.isDirectory && !SymlinkSafeFileGateway.isSymlinkDirect(appDir) &&
                (appDir.listFiles()?.isEmpty() == true)
            ) {
                appDir.delete()
            } else if (useRoot) {
                val qDir = RootBridge.shellQuote(impact.app.appDirPath)
                RootBridge.runSuCommand("test ! -L $qDir && rmdir $qDir 2>/dev/null || true")
            }
        }

        val entry = QuarantineEntry(
            id = entryId,
            packageName = impact.app.packageName,
            appName = impact.app.appName,
            timestamp = timestamp,
            quarantineDir = entryDir.absolutePath,
            movedFiles = movedRecords,
            patchedFiles = patchedRecords,
            totalBytes = totalBytes
        )

        writeManifest(entryDir, entry)
        Result.success(entry)
    }

    suspend fun listQuarantined(context: Context): List<QuarantineEntry> = withContext(Dispatchers.IO) {
        val baseDir = resolveQuarantineBaseDir(context)
        val dirs = baseDir.listFiles()?.filter { it.isDirectory } ?: return@withContext emptyList()
        dirs.mapNotNull { dir ->
            val manifestFile = File(dir, "quarantine_manifest.json")
            if (!manifestFile.exists()) return@mapNotNull null
            readManifest(manifestFile)
        }.sortedByDescending { it.timestamp }
    }

    suspend fun restoreEntry(
        entry: QuarantineEntry,
        useRoot: Boolean
    ): Result<Int> = withContext(Dispatchers.IO) {
        var restoredCount = 0
        val failedMoved = mutableListOf<MovedFileRecord>()
        val failedPatched = mutableListOf<PatchedFileRecord>()

        for (rec in entry.movedFiles) {
            if (!PathConfinement.isValidAbsolutePath(rec.originalPath)) {
                failedMoved.add(rec)
                continue
            }
            val ok = SymlinkSafeFileGateway.moveFile(
                sourcePath = rec.backupPath,
                destFile = File(rec.originalPath),
                useRootFallback = useRoot
            )
            if (ok) restoredCount++ else failedMoved.add(rec)
        }

        for (patch in entry.patchedFiles) {
            if (!PathConfinement.isValidAbsolutePath(patch.originalPath)) {
                failedPatched.add(patch)
                continue
            }
            val ok = SymlinkSafeFileGateway.copyFileTo(
                sourcePath = patch.backupPath,
                destFile = File(patch.originalPath),
                useRootFallback = useRoot
            )
            if (ok) restoredCount++ else failedPatched.add(patch)
        }

        if (failedMoved.isEmpty() && failedPatched.isEmpty()) {
            File(entry.quarantineDir).deleteRecursively()
            Result.success(restoredCount)
        } else {
            // Preserve backups & update manifest with remaining items so nothing is ever lost!
            val remainingEntry = entry.copy(
                movedFiles = failedMoved,
                patchedFiles = failedPatched
            )
            writeManifest(File(entry.quarantineDir), remainingEntry)
            Result.failure(
                IllegalStateException(
                    "Restauration partielle ($restoredCount réussis, ${failedMoved.size + failedPatched.size} en échec — sauvegardes conservées). Vérifiez l'accès Root."
                )
            )
        }
    }

    private fun writeManifest(entryDir: File, entry: QuarantineEntry) {
        val root = JSONObject().apply {
            put("id", entry.id)
            put("packageName", entry.packageName)
            put("appName", entry.appName)
            put("timestamp", entry.timestamp)
            put("quarantineDir", entry.quarantineDir)
            put("totalBytes", entry.totalBytes)
            put("movedFiles", JSONArray().apply {
                entry.movedFiles.forEach {
                    put(JSONObject().put("originalPath", it.originalPath).put("backupPath", it.backupPath))
                }
            })
            put("patchedFiles", JSONArray().apply {
                entry.patchedFiles.forEach {
                    put(
                        JSONObject()
                            .put("originalPath", it.originalPath)
                            .put("backupPath", it.backupPath)
                            .put("removedLinesCount", it.removedLinesCount)
                    )
                }
            })
        }
        File(entryDir, "quarantine_manifest.json").writeText(root.toString(2), Charsets.UTF_8)
    }

    private fun readManifest(file: File): QuarantineEntry? {
        return try {
            val obj = JSONObject(file.readText(Charsets.UTF_8))
            val movedArr = obj.optJSONArray("movedFiles") ?: JSONArray()
            val moved = (0 until movedArr.length()).map { idx ->
                val item = movedArr.getJSONObject(idx)
                MovedFileRecord(item.getString("originalPath"), item.getString("backupPath"))
            }
            val patchedArr = obj.optJSONArray("patchedFiles") ?: JSONArray()
            val patched = (0 until patchedArr.length()).map { idx ->
                val item = patchedArr.getJSONObject(idx)
                PatchedFileRecord(
                    item.getString("originalPath"),
                    item.getString("backupPath"),
                    item.optInt("removedLinesCount", 0)
                )
            }
            QuarantineEntry(
                id = obj.getString("id"),
                packageName = obj.getString("packageName"),
                appName = obj.getString("appName"),
                timestamp = obj.getLong("timestamp"),
                quarantineDir = obj.getString("quarantineDir"),
                movedFiles = moved,
                patchedFiles = patched,
                totalBytes = obj.optLong("totalBytes", 0L)
            )
        } catch (_: Exception) {
            null
        }
    }
}
