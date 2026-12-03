package com.example.analyzer

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.example.model.AccessMode
import com.example.model.AppLocationType
import com.example.model.PartitionSource
import com.example.model.PartitionType
import com.example.model.ScannedApp
import com.example.parser.AxmlDecoder
import com.example.system.SymlinkSafeFileGateway
import com.example.system.WalkNode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

data class PartitionIndex(
    val sources: List<PartitionSource>,
    val apps: List<ScannedApp>,
    val allFilesBySource: Map<String, List<WalkNode>>,
    val totalSkippedSymlinks: Int
)

object PartitionScanner {

    private val CRITICAL_AOSP_PACKAGES = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.providers.settings",
        "com.android.providers.telephony",
        "com.android.providers.media",
        "com.android.providers.media.module",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.shell",
        "com.android.keychain",
        "com.android.server.telecom",
        "com.android.networkstack",
        "com.android.se",
        "com.android.inputdevices",
        "com.android.externalstorage"
    )

    suspend fun scanAllSources(
        context: Context,
        sources: List<PartitionSource>,
        rootGranted: Boolean,
        onProgress: (String) -> Unit = {}
    ): PartitionIndex = withContext(Dispatchers.IO) {
        val updatedSources = mutableListOf<PartitionSource>()
        val allApps = mutableListOf<ScannedApp>()
        val allFilesMap = mutableMapOf<String, List<WalkNode>>()
        var totalSymlinks = 0

        for (source in sources) {
            onProgress("Parcours sans symlinks : ${source.path}")
            val useRoot = source.accessMode == AccessMode.ROOT_SU || rootGranted
            val walk = SymlinkSafeFileGateway.walkFilesNoSymlinks(
                rootPath = source.path,
                useRootFallback = useRoot,
                maxDepth = 16
            )
            totalSymlinks += walk.skippedSymlinks
            allFilesMap[source.id] = walk.files

            val apkNodes = walk.files.filter { it.name.endsWith(".apk", ignoreCase = true) }
            var foundCount = 0

            for ((idx, apkNode) in apkNodes.withIndex()) {
                if (idx % 10 == 0) {
                    onProgress("Analyse APK (${idx + 1}/${apkNodes.size}) dans ${source.partitionType.badgeCode}…")
                }
                val scanned = inspectApkNode(
                    context = context,
                    source = source,
                    apkNode = apkNode,
                    siblingFiles = walk.files,
                    useRoot = useRoot
                )
                allApps.add(scanned)
                foundCount++
            }

            updatedSources.add(
                source.copy(
                    appCount = foundCount,
                    symlinkSkippedCount = walk.skippedSymlinks
                )
            )
        }

        val sortedApps = allApps.sortedWith(
            compareBy<ScannedApp>({ it.appName.lowercase() }, { it.packageName.lowercase() })
        )

        PartitionIndex(
            sources = updatedSources,
            apps = sortedApps,
            allFilesBySource = allFilesMap,
            totalSkippedSymlinks = totalSymlinks
        )
    }

    private suspend fun inspectApkNode(
        context: Context,
        source: PartitionSource,
        apkNode: WalkNode,
        siblingFiles: List<WalkNode>,
        useRoot: Boolean
    ): ScannedApp {
        var manifestBytes: ByteArray? = null
        var hasDex = false
        val embeddedAbis = linkedSetOf<String>()

        SymlinkSafeFileGateway.streamZipEntries(
            archivePath = apkNode.absolutePath,
            useRootFallback = useRoot,
            tempDir = context.cacheDir,
            shouldReadContent = { name -> name == "AndroidManifest.xml" },
            onEntry = { name, bytes ->
                when {
                    name == "AndroidManifest.xml" && bytes != null -> manifestBytes = bytes
                    name.startsWith("classes") && name.endsWith(".dex") -> hasDex = true
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        val abi = name.removePrefix("lib/").substringBefore('/')
                        if (abi.isNotBlank()) embeddedAbis.add(abi)
                    }
                }
            }
        )

        val decoded = manifestBytes?.let { AxmlDecoder.parseManifest(it) }

        // Enrich human-readable label via PackageManager if APK is readable directly
        var pmLabel: String? = null
        val apkFile = File(apkNode.absolutePath)
        if (apkFile.exists() && apkFile.canRead()) {
            try {
                val pm = context.packageManager
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageArchiveInfo(apkFile.absolutePath, 0)
                }
                val appInfo = pkgInfo?.applicationInfo
                if (appInfo != null) {
                    appInfo.sourceDir = apkFile.absolutePath
                    appInfo.publicSourceDir = apkFile.absolutePath
                    pmLabel = pm.getApplicationLabel(appInfo)?.toString()?.takeIf { it.isNotBlank() }
                }
            } catch (_: Exception) {
            }
        }

        val apkParentDir = apkNode.absolutePath.substringBeforeLast('/')
        val appDirName = apkParentDir.substringAfterLast('/')
        val fallbackName = apkNode.name.removeSuffix(".apk")
        val resolvedPkg = decoded?.packageName?.takeIf { it.isNotBlank() } ?: fallbackName
        val resolvedLabel = pmLabel
            ?: decoded?.appLabel?.takeIf { it.isNotBlank() && !it.startsWith("@") }
            ?: appDirName.takeIf { it.isNotBlank() && it != "app" && it != "priv-app" && it != "overlay" }
            ?: fallbackName

        val locType = classifyLocation(apkNode.relativePath, source.partitionType, decoded?.isOverlay == true)

        // Find adjacent artifacts in the same app folder (oat/, .odex, .vdex, .art, lib/)
        val adjacent = siblingFiles
            .filter { node ->
                node.absolutePath != apkNode.absolutePath &&
                    node.absolutePath.startsWith("$apkParentDir/") &&
                    (node.name.endsWith(".odex") ||
                        node.name.endsWith(".vdex") ||
                        node.name.endsWith(".art") ||
                        node.name.endsWith(".so") ||
                        node.name.endsWith(".apk") ||
                        node.name.endsWith(".prof") ||
                        node.name.endsWith(".dm"))
            }
            .map { it.absolutePath }

        val folderAbis = siblingFiles
            .filter { it.absolutePath.startsWith("$apkParentDir/lib/") }
            .map { it.absolutePath.removePrefix("$apkParentDir/lib/").substringBefore('/') }
        embeddedAbis.addAll(folderAbis)

        val isCritical = resolvedPkg in CRITICAL_AOSP_PACKAGES ||
            locType == AppLocationType.FRAMEWORK ||
            resolvedPkg == "android"

        return ScannedApp(
            id = "${source.id}::${apkNode.absolutePath}",
            sourceId = source.id,
            partitionPath = source.path,
            partitionType = source.partitionType,
            locationType = locType,
            appName = resolvedLabel,
            packageName = resolvedPkg,
            versionName = decoded?.versionName?.ifBlank { "1.0" } ?: "?",
            versionCode = decoded?.versionCode ?: 0L,
            apkPath = apkNode.absolutePath,
            appDirPath = apkParentDir,
            sharedUserId = decoded?.sharedUserId,
            sizeBytes = apkNode.sizeBytes,
            usesLibraries = decoded?.usesLibraries ?: emptyList(),
            usesOptionalLibraries = decoded?.usesOptionalLibraries ?: emptyList(),
            usesPermissions = decoded?.usesPermissions ?: emptyList(),
            isSystemProtected = isCritical,
            hasDex = hasDex,
            abiDirs = embeddedAbis.toList(),
            adjacentArtifacts = adjacent,
            isOverlay = decoded?.isOverlay == true,
            overlayTargetPackage = decoded?.overlayTargetPackage
        )
    }

    private fun classifyLocation(
        relativePath: String,
        partitionType: PartitionType,
        isOverlayManifest: Boolean
    ): AppLocationType {
        val lower = relativePath.lowercase()
        return when {
            isOverlayManifest || "/overlay/" in lower || lower.startsWith("overlay/") -> AppLocationType.OVERLAY
            "/priv-app/" in lower || lower.startsWith("priv-app/") -> AppLocationType.PRIV_APP
            "/framework/" in lower || lower.startsWith("framework/") -> AppLocationType.FRAMEWORK
            partitionType == PartitionType.VENDOR || lower.startsWith("vendor/") -> AppLocationType.VENDOR_APP
            partitionType == PartitionType.PRODUCT || lower.startsWith("product/") -> AppLocationType.PRODUCT_APP
            partitionType == PartitionType.SYSTEM_EXT || lower.startsWith("system_ext/") -> AppLocationType.SYSTEM_EXT_APP
            partitionType == PartitionType.DATA_LOCAL -> AppLocationType.DATA_LOCAL
            "/app/" in lower || lower.startsWith("app/") -> AppLocationType.SYSTEM_APP
            else -> AppLocationType.OTHER
        }
    }
}
