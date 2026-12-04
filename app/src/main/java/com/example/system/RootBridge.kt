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
    ): Boolean = withContext(Dispatchers.IO) {
        val q = shellQuote(sourcePath)
        var process: Process? = null
        try {
            destFile.parentFile?.mkdirs()
            if (destFile.exists()) destFile.delete()
            process = ProcessBuilder("su", "-c", "test ! -L $q && cat $q").start()
            val errThread = Thread {
                try {
                    process.errorStream.use { it.readBytes() }
                } catch (_: Exception) {
                }
            }.apply { isDaemon = true; start() }

            process.inputStream.use { input ->
                destFile.outputStream().use { output ->
                    input.copyTo(output, bufferSize = 32 * 1024)
                }
            }
            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            errThread.join(500)
            if (!finished) {
                process.destroyForcibly()
                destFile.delete()
                return@withContext false
            }
            val ok = process.exitValue() == 0 && destFile.exists() && destFile.length() > 0L
            if (!ok) destFile.delete()
            ok
        } catch (_: Exception) {
            process?.destroyForcibly()
            destFile.delete()
            false
        }
    }

    suspend fun publishDirectoryToExternalStorage(
        stagingDir: java.io.File,
        relativeSubdir: String
    ): String? = withContext(Dispatchers.IO) {
        val cleanRel = relativeSubdir.trim('/')
        val qSrc = shellQuote(stagingDir.absolutePath)
        val cmd = """
            if [ -d /data/media/0 ]; then
                BASE="/data/media/0"
                OWN=${'$'}(stat -c '%u:%g' /data/media/0 2>/dev/null || echo "1023:1023")
            else
                BASE="/storage/emulated/0"
                OWN=""
            fi
            DST="${'$'}BASE/$cleanRel"
            rm -rf "${'$'}DST" 2>/dev/null
            mkdir -p "${'$'}DST" && cp -r $qSrc/. "${'$'}DST/" && chmod -R 0775 "${'$'}DST" && { [ -z "${'$'}OWN" ] || chown -R "${'$'}OWN" "${'$'}DST" 2>/dev/null || true; }
            echo "/storage/emulated/0/$cleanRel"
        """.trimIndent()
        val res = runSuCommand(cmd, timeoutSec = 120)
        if (res.exitCode == 0) res.stdout.lineSequence().lastOrNull()?.trim()?.takeIf { it.isNotBlank() } else null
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
