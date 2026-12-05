package com.example.system

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.example.model.RootManagerInfo
import com.example.model.RootStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
)

object RootBridge {

    private val KNOWN_ROOT_MANAGERS = listOf(
        RootManagerInfo("Magisk", "com.topjohnwu.magisk"),
        RootManagerInfo("Magisk Alpha", "io.github.vvb2060.magisk"),
        RootManagerInfo("Kitsune Mask (Magisk)", "io.github.huskydg.magisk"),
        RootManagerInfo("KernelSU", "me.weishu.kernelsu"),
        RootManagerInfo("KernelSU Next", "com.rifsxd.ksunext"),
        RootManagerInfo("SukiSU Ultra", "com.sukisu.ultra"),
        RootManagerInfo("APatch", "me.bmax.apatch")
    )

    fun shellQuote(value: String): String {
        return "'" + value.replace("'", "'\"'\"'") + "'"
    }

    suspend fun runSuCommand(command: String, timeoutSec: Long = 15): ShellResult =
        withContext(Dispatchers.IO) {
            try {
                val process = ProcessBuilder("su", "-c", command).start()
                val outBuffer = ByteArrayOutputStream()
                val errBuffer = ByteArrayOutputStream()

                val outThread = Thread {
                    process.inputStream.use { it.copyTo(outBuffer) }
                }
                val errThread = Thread {
                    process.errorStream.use { it.copyTo(errBuffer) }
                }
                outThread.start()
                errThread.start()

                val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
                if (!finished) {
                    process.destroyForcibly()
                    return@withContext ShellResult(-1, "", "Timeout su après ${timeoutSec}s")
                }
                outThread.join(1000)
                errThread.join(1000)
                ShellResult(
                    exitCode = process.exitValue(),
                    stdout = outBuffer.toString(Charsets.UTF_8.name()).trim(),
                    stderr = errBuffer.toString(Charsets.UTF_8.name()).trim()
                )
            } catch (e: Exception) {
                ShellResult(-1, "", e.localizedMessage ?: "Binaire su introuvable")
            }
        }

    suspend fun runSuBytes(command: String, timeoutSec: Long = 20): ByteArray? =
        withContext(Dispatchers.IO) {
            try {
                val process = ProcessBuilder("su", "-c", command).start()
                val outBuffer = ByteArrayOutputStream()
                val outThread = Thread {
                    process.inputStream.use { it.copyTo(outBuffer) }
                }
                outThread.start()
                val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
                if (!finished) {
                    process.destroyForcibly()
                    return@withContext null
                }
                outThread.join(1500)
                if (process.exitValue() == 0) outBuffer.toByteArray() else null
            } catch (_: Exception) {
                null
            }
        }

    suspend fun copySuFileTo(
        sourcePath: String,
        destFile: java.io.File,
        timeoutSec: Long = 120
    ): Boolean = copySuFileDetailed(sourcePath, destFile, timeoutSec).first

    suspend fun copySuFileDetailed(
        sourcePath: String,
        destFile: java.io.File,
        timeoutSec: Long = 120
    ): Pair<Boolean, String?> = withContext(Dispatchers.IO) {
        val q = shellQuote(sourcePath)
        val attempts = listOf(
            arrayOf("su", "-c", "test ! -L $q && test -f $q && cat $q"),
            arrayOf("su", "--mount-master", "-c", "test ! -L $q && test -f $q && cat $q")
        )
        var lastErr: String? = null
        for (cmdArgs in attempts) {
            var process: Process? = null
            try {
                destFile.parentFile?.mkdirs()
                if (destFile.exists()) destFile.delete()
                process = ProcessBuilder(*cmdArgs).start()
                val errBuffer = ByteArrayOutputStream()
                val errThread = Thread {
                    try {
                        process.errorStream.use { it.copyTo(errBuffer) }
                    } catch (_: Exception) {
                    }
                }.apply { isDaemon = true; start() }

                process.inputStream.use { input ->
                    destFile.outputStream().use { output ->
                        input.copyTo(output, bufferSize = 32 * 1024)
                    }
                }
                val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
                errThread.join(1000)
                if (!finished) {
                    process.destroyForcibly()
                    destFile.delete()
                    lastErr = "Timeout su (${timeoutSec}s) lors de la lecture de $sourcePath"
                    continue
                }
                val code = process.exitValue()
                val errText = errBuffer.toString(Charsets.UTF_8.name()).trim()
                if (code == 0 && destFile.exists() && destFile.length() > 0L) {
                    return@withContext true to null
                }
                val len = if (destFile.exists()) destFile.length() else -1L
                destFile.delete()
                lastErr = "su(${cmdArgs[1]}) exit=$code size=$len${if (errText.isNotBlank()) " : $errText" else ""}"
            } catch (e: Exception) {
                process?.destroyForcibly()
                destFile.delete()
                lastErr = e.localizedMessage ?: "Erreur d'exécution su"
            }
        }
        false to (lastErr ?: "Échec su inconnu pour $sourcePath")
    }

    suspend fun publishDirectoryToExternalStorage(
        stagingDir: java.io.File,
        relativeSubdir: String
    ): String? = publishDirectoryDetailed(stagingDir, relativeSubdir).getOrNull()

    suspend fun publishDirectoryDetailed(
        stagingDir: java.io.File,
        relativeSubdir: String
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanRel = relativeSubdir.trim('/')
        val qSrc = shellQuote(stagingDir.absolutePath)
        val qRel = shellQuote(cleanRel)
        val cmd = """
            DST=""
            OWN=""
            for CANDIDATE in "/data/media/0" "/storage/emulated/0" "/sdcard"; do
                if [ -d "${'$'}CANDIDATE" ]; then
                    TRY_DST="${'$'}CANDIDATE/$cleanRel"
                    if mkdir -p "${'$'}TRY_DST" 2>/dev/null; then
                        DST="${'$'}TRY_DST"
                        if [ "${'$'}CANDIDATE" = "/data/media/0" ]; then
                            OWN=${'$'}(stat -c '%u:%g' /data/media/0 2>/dev/null || echo "1023:1023")
                        fi
                        break
                    fi
                fi
            done
            if [ -z "${'$'}DST" ]; then
                echo "AUCUN_POINT_MONTAGE_EXTERNE_ACCESSIBLE" >&2
                exit 2
            fi
            rm -rf "${'$'}DST" 2>/dev/null || true
            mkdir -p "${'$'}DST" || { echo "MKDIR_ECHEC:${'$'}DST" >&2; exit 3; }
            cp -rf $qSrc/. "${'$'}DST/" 2>/dev/null || cp -r $qSrc/. "${'$'}DST/" || { echo "CP_ECHEC:${'$'}DST" >&2; exit 4; }
            chmod -R u+rwX,go+rX "${'$'}DST" 2>/dev/null || true
            { [ -z "${'$'}OWN" ] || chown -R "${'$'}OWN" "${'$'}DST" 2>/dev/null || true; }
            echo "/storage/emulated/0/"$qRel
        """.trimIndent()
        val res = runSuCommand(cmd, timeoutSec = 240)
        if (res.exitCode == 0) {
            val outPath = res.stdout.lineSequence().lastOrNull()?.trim()?.takeIf { it.isNotBlank() }
                ?: "/storage/emulated/0/$cleanRel"
            Result.success(outPath)
        } else {
            val detail = res.stderr.ifBlank { res.stdout }.ifBlank { "exit=${res.exitCode}" }
            Result.failure(IllegalStateException("Publication Root vers /sdcard/$cleanRel impossible ($detail)"))
        }
    }

    suspend fun testRootAccess(context: Context): RootStatus {
        val manager = detectInstalledRootManager(context)
        val result = runSuCommand("id")
        return if (result.exitCode == 0 && result.stdout.contains("uid=0")) {
            RootStatus.Granted(uidInfo = result.stdout, manager = manager)
        } else {
            val msg = result.stderr.ifBlank {
                result.stdout.ifBlank { "Autorisation root refusée ou binaire su absent." }
            }
            RootStatus.Denied(reason = msg, manager = manager)
        }
    }

    fun detectInstalledRootManager(context: Context): RootManagerInfo? {
        val pm = context.packageManager
        for (candidate in KNOWN_ROOT_MANAGERS) {
            val isInstalled = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(candidate.packageName, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(candidate.packageName, 0)
                }
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
            if (isInstalled) return candidate
        }
        return null
    }

    fun openRootManager(context: Context): RootManagerInfo? {
        val manager = detectInstalledRootManager(context) ?: return null
        val launchIntent = context.packageManager.getLaunchIntentForPackage(manager.packageName)
        if (launchIntent != null) {
            launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(launchIntent)
            return manager
        }
        return null
    }

    fun hasAllFilesAccess(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            val read = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.READ_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
            val write = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.WRITE_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
            read && write
        }
    }

    fun buildStorageAccessIntent(context: Context): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:${context.packageName}")
            )
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${context.packageName}")
            )
        }
    }
}
