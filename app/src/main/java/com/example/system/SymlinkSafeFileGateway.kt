package com.example.system

import android.os.Build
import com.example.model.AccessMode
import com.example.model.FileEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class WalkNode(
    val absolutePath: String,
    val relativePath: String,
    val name: String,
    val sizeBytes: Long
)

data class WalkResult(
    val files: List<WalkNode>,
    val skippedSymlinks: Int
)

object SymlinkSafeFileGateway {

    private const val DEFAULT_MAX_ZIP_ENTRY_BYTES = 64L * 1024L * 1024L

    /**
     * Checks whether [file] itself is a symbolic link without being confused by
     * symlinked ancestor directories such as /sdcard -> /storage/emulated/0.
     */
    fun isSymlinkDirect(file: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                if (Files.isSymbolicLink(file.toPath())) return true
            } catch (_: Exception) {
            }
        }
        return try {
            val parentCanonical = file.parentFile?.canonicalFile ?: return false
            val resolvedFromCanonicalParent = File(parentCanonical, file.name)
            resolvedFromCanonicalParent.canonicalPath != resolvedFromCanonicalParent.absolutePath
        } catch (_: Exception) {
            false
        }
    }

    suspend fun directoryExists(path: String, useRootFallback: Boolean): Boolean =
        withContext(Dispatchers.IO) {
            if (!PathConfinement.isValidAbsolutePath(path)) return@withContext false
            val dir = File(path)
            if (dir.exists() && dir.isDirectory && !isSymlinkDirect(dir)) {
                return@withContext true
            }
            if (!useRootFallback) return@withContext false
            val q = RootBridge.shellQuote(path)
            val res = RootBridge.runSuCommand("test ! -L $q && test -d $q", timeoutSec = 8)
            res.exitCode == 0
        }

    suspend fun createDirectory(
        parentPath: String,
        folderName: String,
        useRootFallback: Boolean
    ): Result<String> = withContext(Dispatchers.IO) {
        if (!PathConfinement.isValidAbsolutePath(parentPath) || !PathConfinement.isValidFolderName(folderName)) {
            return@withContext Result.failure(IllegalArgumentException("Nom de dossier invalide."))
        }
        val normalizedParent = if (parentPath == "/") "" else parentPath.trimEnd('/')
        val targetPath = "$normalizedParent/${folderName.trim()}"
        val targetFile = File(targetPath)
        if (targetFile.exists()) {
            return@withContext Result.failure(IllegalStateException("Ce dossier existe déjà."))
        }
        try {
            if (targetFile.mkdir()) {
                return@withContext Result.success(targetPath)
            }
        } catch (_: Exception) {
        }
        if (!useRootFallback) {
            return@withContext Result.failure(IllegalStateException("Permission refusée pour créer le dossier."))
        }
        val qParent = RootBridge.shellQuote(parentPath)
        val qTarget = RootBridge.shellQuote(targetPath)
        val res = RootBridge.runSuCommand("test ! -L $qParent && mkdir -p $qTarget")
        if (res.exitCode == 0) {
            Result.success(targetPath)
        } else {
            Result.failure(IllegalStateException(res.stderr.ifBlank { "Échec de création du dossier" }))
        }
    }

    suspend fun canAccessDirectly(path: String): Boolean = withContext(Dispatchers.IO) {
        val dir = File(path)
        dir.exists() && dir.isDirectory && dir.canRead() && (dir.listFiles() != null)
    }

    suspend fun determineAccessMode(path: String, rootGranted: Boolean): AccessMode =
        withContext(Dispatchers.IO) {
            if (canAccessDirectly(path)) {
                AccessMode.DIRECT
            } else if (rootGranted) {
                AccessMode.ROOT_SU
            } else {
                AccessMode.DIRECT
            }
        }

    suspend fun listDirectory(path: String, useRootFallback: Boolean): List<FileEntry> =
        withContext(Dispatchers.IO) {
            if (!PathConfinement.isValidAbsolutePath(path)) return@withContext emptyList()
            val target = File(path)
            val directChildren = if (target.exists() && target.isDirectory && !isSymlinkDirect(target)) {
                target.listFiles()
            } else null

            if (directChildren != null) {
                return@withContext directChildren
                    .map { child ->
                        val symlink = isSymlinkDirect(child)
                        FileEntry(
                            name = child.name,
                            absolutePath = child.absolutePath,
                            isDirectory = !symlink && child.isDirectory,
                            isSymlink = symlink,
                            sizeBytes = if (!symlink && child.isFile) child.length() else 0L
                        )
                    }
                    .sortedWith(compareBy<FileEntry>({ !it.isDirectory }, { it.name.lowercase() }))
            }

            if (!useRootFallback) return@withContext emptyList()

            val normalized = if (path == "/") "/" else path.trimEnd('/')
            val prefix = if (normalized == "/") "/" else "$normalized/"
            val qNorm = RootBridge.shellQuote(normalized)
            val qPrefix = RootBridge.shellQuote(prefix)

            // Use ls -1a to preserve filenames with spaces cleanly on mksh/toybox without glob breakage
            val cmd = "test ! -L $qNorm && test -d $qNorm && ls -1a $qNorm 2>/dev/null | while IFS= read -r b; do " +
                "[ \"\$b\" = \".\" ] || [ \"\$b\" = \"..\" ] && continue; " +
                "f=$qPrefix\"\$b\"; " +
                "if [ -L \"\$f\" ]; then printf 'L|0|%s|%s\\n' \"\$b\" \"\$f\"; " +
                "elif [ -d \"\$f\" ]; then printf 'D|0|%s|%s\\n' \"\$b\" \"\$f\"; " +
                "elif [ -f \"\$f\" ]; then sz=\$(stat -c '%s' \"\$f\" 2>/dev/null || wc -c < \"\$f\" 2>/dev/null || echo 0); " +
                "printf 'F|%s|%s|%s\\n' \"\$sz\" \"\$b\" \"\$f\"; fi; " +
                "done"

            val res = RootBridge.runSuCommand(cmd, timeoutSec = 15)
            if (res.exitCode != 0 || res.stdout.isBlank()) return@withContext emptyList()

            res.stdout.lineSequence()
                .mapNotNull { line ->
                    val parts = line.split('|', limit = 4)
                    if (parts.size < 4) return@mapNotNull null
                    val kind = parts[0]
                    val size = parts[1].trim().toLongOrNull() ?: 0L
                    val name = parts[2]
                    val full = parts[3]
                    FileEntry(
                        name = name,
                        absolutePath = full,
                        isDirectory = kind == "D",
                        isSymlink = kind == "L",
                        sizeBytes = size
                    )
                }
                .sortedWith(compareBy<FileEntry>({ !it.isDirectory }, { it.name.lowercase() }))
                .toList()
        }

    suspend fun walkFilesNoSymlinks(
        rootPath: String,
        useRootFallback: Boolean,
        maxDepth: Int = 16
    ): WalkResult = withContext(Dispatchers.IO) {
        if (!PathConfinement.isValidAbsolutePath(rootPath)) return@withContext WalkResult(emptyList(), 0)
        val rootFile = File(rootPath)
        val normalizedRoot = if (rootPath == "/") "/" else rootPath.trimEnd('/')
        if (rootFile.exists() && rootFile.isDirectory && rootFile.listFiles() != null) {
            val collected = mutableListOf<WalkNode>()
            var skippedSymlinks = 0
            var unreadableSubdirs = 0

            fun recurse(dir: File, depth: Int) {
                if (depth > maxDepth) return
                val children = dir.listFiles()
                if (children == null) {
                    unreadableSubdirs++
                    return
                }
                for (child in children) {
                    if (isSymlinkDirect(child)) {
                        skippedSymlinks++
                        continue
                    }
                    if (child.isDirectory) {
                        recurse(child, depth + 1)
                    } else if (child.isFile) {
                        val abs = child.absolutePath
                        val rel = abs.removePrefix(normalizedRoot).trimStart('/')
                        collected.add(
                            WalkNode(
                                absolutePath = abs,
                                relativePath = rel,
                                name = child.name,
                                sizeBytes = child.length()
                            )
                        )
                    }
                }
            }

            if (!isSymlinkDirect(rootFile)) {
                recurse(rootFile, 0)
            } else {
                skippedSymlinks++
            }
            if (unreadableSubdirs == 0 || !useRootFallback) {
                return@withContext WalkResult(collected, skippedSymlinks)
            }
        }

        if (!useRootFallback) return@withContext WalkResult(emptyList(), 0)

        // Portable Toybox/BusyBox root traversal (POSIX find never follows symlinks unless -L/-H is passed)
        val q = RootBridge.shellQuote(normalizedRoot)
        val cmd = "FIND_BIN='find -P'; \$FIND_BIN $q -maxdepth 0 >/dev/null 2>&1 || FIND_BIN='find'; " +
            "\$FIND_BIN $q -maxdepth $maxDepth -type l 2>/dev/null | sed 's/^/L|/'; " +
            "if stat -c '%s' /dev/null >/dev/null 2>&1 && \$FIND_BIN $q -maxdepth 0 -exec true {} + >/dev/null 2>&1; then " +
            "\$FIND_BIN $q -maxdepth $maxDepth -type f -exec stat -c 'F|%s|%n' {} + 2>/dev/null; " +
            "else " +
            "\$FIND_BIN $q -maxdepth $maxDepth -type f 2>/dev/null | while IFS= read -r p; do " +
            "sz=\$(wc -c < \"\$p\" 2>/dev/null || echo 0); printf 'F|%s|%s\\n' \"\$sz\" \"\$p\"; done; " +
            "fi"
        val res = RootBridge.runSuCommand(cmd, timeoutSec = 90)

        val collected = mutableListOf<WalkNode>()
        var skipped = 0
        res.stdout.lineSequence().forEach { line ->
            when {
                line.startsWith("L|") -> skipped++
                line.startsWith("F|") -> {
                    val parts = line.split('|', limit = 3)
                    if (parts.size == 3) {
                        val size = parts[1].trim().toLongOrNull() ?: 0L
                        val abs = parts[2]
                        val rel = abs.removePrefix(normalizedRoot).trimStart('/')
                        val name = abs.substringAfterLast('/')
                        collected.add(WalkNode(abs, rel, name, size))
                    }
                }
            }
        }
        WalkResult(collected, skipped)
    }

    /**
     * Streams ZIP entries (APK/JAR) directly from disk via ZipFile when readable,
     * avoiding loading huge 200MB+ APKs into heap memory. When root-only, uses ZipInputStream
     * for lightweight scans or copies safely to a temporary file for exact Central Directory ZipFile reads.
     */
    suspend fun streamZipEntries(
        archivePath: String,
        useRootFallback: Boolean,
        maxEntryBytes: Long = DEFAULT_MAX_ZIP_ENTRY_BYTES,
        tempDir: File? = null,
        requireCentralDirectory: Boolean = false,
        shouldReadContent: (entryName: String) -> Boolean,
        onEntry: (entryName: String, bytes: ByteArray?) -> Unit
    ): Boolean = withContext(Dispatchers.IO) {
        val file = File(archivePath)
        if (file.exists() && file.canRead() && !isSymlinkDirect(file)) {
            return@withContext readWithZipFile(file, maxEntryBytes, shouldReadContent, onEntry)
        }

        if (!useRootFallback) return@withContext false

        if (!requireCentralDirectory) {
            val q = RootBridge.shellQuote(archivePath)
            var process: Process? = null
            var seenEntries = 0
            val streamOk = try {
                process = ProcessBuilder("su", "-c", "test ! -L $q && cat $q").start()
                ZipInputStream(process.inputStream).use { zis ->
                    var entry = zis.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory) {
                            seenEntries++
                            if (shouldReadContent(entry.name)) {
                                val bytes = readBounded(zis, maxEntryBytes)
                                onEntry(entry.name, bytes)
                            } else {
                                onEntry(entry.name, null)
                            }
                        }
                        zis.closeEntry()
                        entry = zis.nextEntry
                    }
                }
                process.waitFor(25, TimeUnit.SECONDS) && seenEntries > 0
            } catch (_: Exception) {
                process?.destroyForcibly()
                false
            }
            if (streamOk) return@withContext true
        }

        val scratchDir = tempDir ?: System.getProperty("java.io.tmpdir")?.let { File(it) } ?: return@withContext false
        val tempZip = File.createTempFile("appi_zip_", ".apk", scratchDir)
        return@withContext try {
            if (!RootBridge.copySuFileTo(archivePath, tempZip)) {
                false
            } else {
                readWithZipFile(tempZip, maxEntryBytes, shouldReadContent, onEntry)
            }
        } finally {
            tempZip.delete()
        }
    }

    private fun readWithZipFile(
        zipFileOnDisk: File,
        maxEntryBytes: Long,
        shouldReadContent: (entryName: String) -> Boolean,
        onEntry: (entryName: String, bytes: ByteArray?) -> Unit
    ): Boolean {
        return try {
            ZipFile(zipFileOnDisk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (shouldReadContent(entry.name)) {
                        val bytes = zip.getInputStream(entry).use { readBounded(it, maxEntryBytes) }
                        onEntry(entry.name, bytes)
                    } else {
                        onEntry(entry.name, null)
                    }
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Unpacks all non-directory archive entries directly to disk under strict canonical
     * PathConfinement without buffering entire files in memory.
     */
    suspend fun unpackZipToDirectory(
        archivePath: String,
        destDir: File,
        useRootFallback: Boolean,
        tempDir: File?,
        maxEntries: Int = 25_000
    ): Int = withContext(Dispatchers.IO) {
        val file = File(archivePath)
        var tempZip: File? = null
        val readableZip = when {
            file.exists() && file.canRead() && !isSymlinkDirect(file) -> file
            useRootFallback -> {
                val scratch = tempDir ?: System.getProperty("java.io.tmpdir")?.let { File(it) } ?: return@withContext 0
                val tmp = File.createTempFile("appi_unpack_", ".apk", scratch)
                if (!RootBridge.copySuFileTo(archivePath, tmp, timeoutSec = 90)) {
                    tmp.delete()
                    return@withContext 0
                }
                tempZip = tmp
                tmp
            }
            else -> return@withContext 0
        }

        var count = 0
        try {
            ZipFile(readableZip).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements() && count < maxEntries) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val safeOut = PathConfinement.resolveSafeChild(destDir, entry.name) ?: continue
                    safeOut.parentFile?.mkdirs()
                    zip.getInputStream(entry).use { input ->
                        safeOut.outputStream().use { output ->
                            input.copyTo(output, bufferSize = 16 * 1024)
                        }
                    }
                    count++
                }
            }
        } catch (_: Exception) {
        } finally {
            tempZip?.delete()
        }
        count
    }

    private fun readBounded(input: InputStream, maxBytes: Long): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    suspend fun readBytes(path: String, useRootFallback: Boolean): ByteArray? =
        withContext(Dispatchers.IO) {
            val file = File(path)
            if (file.exists() && file.canRead() && !isSymlinkDirect(file)) {
                return@withContext try {
                    file.readBytes()
                } catch (_: Exception) {
                    null
                }
            }
            if (!useRootFallback) return@withContext null
            val q = RootBridge.shellQuote(path)
            RootBridge.runSuBytes("test ! -L $q && cat $q")
        }

    suspend fun readTextLines(
        path: String,
        useRootFallback: Boolean,
        maxBytes: Int = 512 * 1024
    ): List<String> = withContext(Dispatchers.IO) {
        val file = File(path)
        if (file.exists() && file.canRead() && !isSymlinkDirect(file)) {
            if (file.length() > maxBytes) return@withContext emptyList()
            return@withContext try {
                file.readLines(Charsets.UTF_8)
            } catch (_: Exception) {
                emptyList()
            }
        }
        if (!useRootFallback) return@withContext emptyList()
        val q = RootBridge.shellQuote(path)
        val res = RootBridge.runSuCommand("test ! -L $q && head -c $maxBytes $q", timeoutSec = 10)
        if (res.exitCode == 0) res.stdout.lines() else emptyList()
    }

    suspend fun copyFileTo(
        sourcePath: String,
        destFile: File,
        useRootFallback: Boolean
    ): Boolean = copyFileToWithDiagnostic(sourcePath, destFile, useRootFallback).first

    suspend fun copyFileToWithDiagnostic(
        sourcePath: String,
        destFile: File,
        useRootFallback: Boolean
    ): Pair<Boolean, String?> = withContext(Dispatchers.IO) {
        val parent = destFile.parentFile
        parent?.mkdirs()
        val src = File(sourcePath)
        if (src.exists() && isSymlinkDirect(src)) {
            return@withContext false to "Lien symbolique ignoré : $sourcePath"
        }
        var directErr: String? = null
        if (src.exists() && src.canRead()) {
            val ok = try {
                if (destFile.exists()) destFile.delete()
                src.inputStream().use { input ->
                    destFile.outputStream().use { output -> input.copyTo(output, bufferSize = 32 * 1024) }
                }
                destFile.exists() && destFile.length() > 0L
            } catch (e: Exception) {
                directErr = e.localizedMessage ?: "Erreur lecture/écriture directe"
                false
            }
            if (ok) return@withContext true to null
        } else {
            directErr = when {
                !src.exists() -> "Fichier introuvable ou inaccessible directement"
                else -> "Permission de lecture directe refusée"
            }
        }
        if (!useRootFallback) return@withContext false to "$directErr (Root su désactivé)"

        if (parent != null && parent.exists() && parent.canWrite()) {
            val (suOk, suErr) = RootBridge.copySuFileDetailed(sourcePath, destFile)
            if (suOk) return@withContext true to null
            directErr = suErr ?: directErr
        }

        val qSrc = RootBridge.shellQuote(sourcePath)
        val qDst = RootBridge.shellQuote(destFile.absolutePath)
        val qDir = RootBridge.shellQuote(parent?.absolutePath ?: "/sdcard")
        val cpRes = RootBridge.runSuCommand("test ! -L $qSrc && mkdir -p $qDir && cp $qSrc $qDst")
        val ok = cpRes.exitCode == 0 && destFile.exists() && destFile.length() > 0L
        if (ok) {
            true to null
        } else {
            val cpDetail = cpRes.stderr.ifBlank { cpRes.stdout }.ifBlank { "cp exit=${cpRes.exitCode}" }
            false to listOfNotNull(directErr, cpDetail).distinct().joinToString(" | ")
        }
    }

    suspend fun moveFile(
        sourcePath: String,
        destFile: File,
        useRootFallback: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        destFile.parentFile?.mkdirs()
        val src = File(sourcePath)
        if (src.exists() && !isSymlinkDirect(src)) {
            if (src.renameTo(destFile)) return@withContext true
            val copied = copyFileTo(sourcePath, destFile, useRootFallback = false)
            if (copied && src.delete()) return@withContext true
        }
        if (!useRootFallback) return@withContext false
        val qSrc = RootBridge.shellQuote(sourcePath)
        val qDst = RootBridge.shellQuote(destFile.absolutePath)
        val qDir = RootBridge.shellQuote(destFile.parentFile?.absolutePath ?: "/sdcard")
        val cmd = "test ! -L $qSrc && mkdir -p $qDir && cp -p $qSrc $qDst && rm -f $qSrc"
        RootBridge.runSuCommand(cmd).exitCode == 0
    }

    suspend fun writeText(
        destPath: String,
        content: String,
        useRootFallback: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        val target = File(destPath)
        target.parentFile?.mkdirs()
        try {
            target.writeText(content, Charsets.UTF_8)
            return@withContext true
        } catch (_: Exception) {
            if (!useRootFallback) return@withContext false
        }
        val b64 = android.util.Base64.encodeToString(
            content.toByteArray(Charsets.UTF_8),
            android.util.Base64.NO_WRAP
        )
        val qDst = RootBridge.shellQuote(destPath)
        val qDir = RootBridge.shellQuote(target.parentFile?.absolutePath ?: "/sdcard")
        val cmd = "mkdir -p $qDir && echo ${RootBridge.shellQuote(b64)} | base64 -d > $qDst"
        RootBridge.runSuCommand(cmd).exitCode == 0
    }
}
