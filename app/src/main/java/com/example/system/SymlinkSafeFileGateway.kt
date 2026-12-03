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
        maxDepth: Int = 9
    ): WalkResult = withContext(Dispatchers.IO) {
        if (!PathConfinement.isValidAbsolutePath(rootPath)) return@withContext WalkResult(emptyList(), 0)
        val rootFile = File(rootPath)
        val normalizedRoot = if (rootPath == "/") "/" else rootPath.trimEnd('/')
        if (rootFile.exists() && rootFile.isDirectory && rootFile.listFiles() != null) {
            val collected = mutableListOf<WalkNode>()
            var skippedSymlinks = 0

            fun recurse(dir: File, depth: Int) {
                if (depth > maxDepth) return
                val children = dir.listFiles() ?: return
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
            return@withContext WalkResult(collected, skippedSymlinks)
        }

        if (!useRootFallback) return@withContext WalkResult(emptyList(), 0)

        // Root shell traversal using find -P (never follow symlinks)
        val q = RootBridge.shellQuote(normalizedRoot)
        val cmd = "find -P $q -maxdepth $maxDepth \\( -type l -printf 'L|%p\\n' -o -type f -printf 'F|%s|%p\\n' \\) 2>/dev/null"
        var res = RootBridge.runSuCommand(cmd, timeoutSec = 30)
        if (res.exitCode != 0 && res.stdout.isBlank()) {
            // Toybox / busybox fallback without -printf
            val fallbackCmd = "find -P $q -maxdepth $maxDepth -type l 2>/dev/null | while IFS= read -r l; do printf 'L|%s\\n' \"\$l\"; done; " +
                "find -P $q -maxdepth $maxDepth -type f 2>/dev/null | while IFS= read -r p; do " +
                "sz=\$(stat -c '%s' \"\$p\" 2>/dev/null || wc -c < \"\$p\" 2>/dev/null || echo 0); printf 'F|%s|%s\\n' \"\$sz\" \"\$p\"; done"
            res = RootBridge.runSuCommand(fallbackCmd, timeoutSec = 45)
        }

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
     * avoiding loading huge 200MB+ APKs into heap memory. Falls back to streaming su stdout.
     */
    suspend fun streamZipEntries(
        archivePath: String,
        useRootFallback: Boolean,
        maxEntryBytes: Long = DEFAULT_MAX_ZIP_ENTRY_BYTES,
        shouldReadContent: (entryName: String) -> Boolean,
        onEntry: (entryName: String, bytes: ByteArray?) -> Unit
    ): Boolean = withContext(Dispatchers.IO) {
        val file = File(archivePath)
        if (file.exists() && file.canRead() && !isSymlinkDirect(file)) {
            return@withContext try {
                ZipFile(file).use { zip ->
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

        if (!useRootFallback) return@withContext false
        val q = RootBridge.shellQuote(archivePath)
        var process: Process? = null
        return@withContext try {
            process = ProcessBuilder("su", "-c", "test ! -L $q && cat $q").start()
            ZipInputStream(process.inputStream).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory) {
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
            process.waitFor(20, TimeUnit.SECONDS)
            true
        } catch (_: Exception) {
            process?.destroyForcibly()
            false
        }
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
    ): Boolean = withContext(Dispatchers.IO) {
        destFile.parentFile?.mkdirs()
        val src = File(sourcePath)
        if (src.exists() && src.canRead() && !isSymlinkDirect(src)) {
            return@withContext try {
                src.inputStream().use { input ->
                    destFile.outputStream().use { output -> input.copyTo(output) }
                }
                true
            } catch (_: Exception) {
                false
            }
        }
        if (!useRootFallback) return@withContext false
        val qSrc = RootBridge.shellQuote(sourcePath)
        val qDst = RootBridge.shellQuote(destFile.absolutePath)
        val qDir = RootBridge.shellQuote(destFile.parentFile?.absolutePath ?: "/sdcard")
        if (RootBridge.runSuCommand("test ! -L $qSrc && mkdir -p $qDir && cp -p $qSrc $qDst").exitCode == 0) {
            return@withContext true
        }
        val bytes = readBytes(sourcePath, true) ?: return@withContext false
        try {
            destFile.writeBytes(bytes)
            true
        } catch (_: Exception) {
            false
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
