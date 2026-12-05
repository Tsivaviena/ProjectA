package com.example.model

enum class PartitionType(val label: String, val badgeCode: String) {
    SYSTEM("Partition System (AOSP/SAR)", "SYSTEM"),
    VENDOR("Partition Vendor", "VENDOR"),
    PRODUCT("Partition Product", "PRODUCT"),
    SYSTEM_EXT("Partition System_Ext", "SYS_EXT"),
    ODM("Partition ODM", "ODM"),
    APEX("Module APEX", "APEX"),
    DATA_LOCAL("Espace /data/local", "DATA/LOCAL"),
    GSI_ROOT("Image GSI / ROM Complète", "GSI"),
    CUSTOM("Répertoire personnalisé", "CUSTOM")
}

enum class AccessMode(val label: String) {
    DIRECT("Accès direct"),
    ROOT_SU("Accès Root (su)")
}

data class PartitionSource(
    val id: String,
    val path: String,
    val partitionType: PartitionType,
    val detectionReason: String,
    val accessMode: AccessMode,
    val appCount: Int = 0,
    val symlinkSkippedCount: Int = 0
)

enum class AppLocationType(val label: String) {
    PRIV_APP("priv-app"),
    SYSTEM_APP("app"),
    OVERLAY("overlay (RRO)"),
    FRAMEWORK("framework"),
    VENDOR_APP("vendor/app"),
    PRODUCT_APP("product/app"),
    SYSTEM_EXT_APP("system_ext/app"),
    DATA_LOCAL("data/local"),
    OTHER("autre")
}

data class ScannedApp(
    val id: String,
    val sourceId: String,
    val partitionPath: String,
    val partitionType: PartitionType,
    val locationType: AppLocationType,
    val appName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val apkPath: String,
    val appDirPath: String,
    val sharedUserId: String?,
    val sizeBytes: Long,
    val usesLibraries: List<String>,
    val usesOptionalLibraries: List<String>,
    val usesPermissions: List<String>,
    val isSystemProtected: Boolean,
    val hasDex: Boolean,
    val abiDirs: List<String>,
    val adjacentArtifacts: List<String>,
    val isOverlay: Boolean = false,
    val overlayTargetPackage: String? = null
)

data class ConfigLineMatch(
    val filePath: String,
    val lineNumber: Int,
    val lineContent: String,
    val category: String,
    val contextSummary: String
)

data class NativeLibDependency(
    val name: String,
    val pathOnPartition: String?,
    val sourceLocation: String,
    val abi: String,
    val dtNeeded: List<String>,
    val jniSymbols: List<String>,
    val exportedSymbolsCount: Int,
    val isResolved: Boolean
)

data class JarDependency(
    val name: String,
    val pathOnPartition: String?,
    val isRequired: Boolean,
    val classCount: Int,
    val sampleClasses: List<String>,
    val isResolved: Boolean
)

data class GraftingAnchor(
    val title: String,
    val category: String,
    val targetPath: String,
    val snippet: String,
    val notes: String
)

data class QuasiSourceFile(
    val relativePath: String,
    val kind: String,
    val previewContent: String,
    val fullContent: String
)

enum class DebloatSafetyLevel(val label: String) {
    SAFE("Sans risque détecté"),
    CAUTION("Prudence requise"),
    BLOCKED_CRITICAL("Critique — Risque de bootloop")
}

data class DebloatImpactReport(
    val app: ScannedApp,
    val safetyLevel: DebloatSafetyLevel,
    val reasons: List<String>,
    val reverseDependentPackages: List<String>,
    val filesToQuarantine: List<String>,
    val configLinesToPatch: List<ConfigLineMatch>
)

data class AppAnalysisReport(
    val app: ScannedApp,
    val decodedManifestXml: String,
    val declaredPermissions: List<String>,
    val requestedPermissions: List<String>,
    val activities: List<String>,
    val services: List<String>,
    val receivers: List<String>,
    val providers: List<String>,
    val nativeLibs: List<NativeLibDependency>,
    val jarDependencies: List<JarDependency>,
    val relatedApks: List<ScannedApp>,
    val selinuxContexts: List<ConfigLineMatch>,
    val configLineMatches: List<ConfigLineMatch>,
    val quasiSourceFiles: List<QuasiSourceFile>,
    val graftingAnchors: List<GraftingAnchor>,
    val impactReport: DebloatImpactReport,
    val oemFrameworkApis: List<String> = emptyList(),
    val settingsKeys: List<String> = emptyList(),
    val dexServices: List<String> = emptyList(),
    val dexSystemProperties: List<String> = emptyList(),
    val dexNativeMethods: List<String> = emptyList(),
    val dexAuthorities: List<String> = emptyList(),
    val dexIntentActions: List<String> = emptyList(),
    val portReadinessWarnings: List<String> = emptyList(),
    val usesFeatures: List<String> = emptyList(),
    val metaData: Map<String, String> = emptyMap(),
    val minSdkVersion: String? = null,
    val targetSdkVersion: String? = null
)

data class QuarantineEntry(
    val id: String,
    val packageName: String,
    val appName: String,
    val timestamp: Long,
    val quarantineDir: String,
    val movedFiles: List<MovedFileRecord>,
    val patchedFiles: List<PatchedFileRecord>,
    val totalBytes: Long
)

data class MovedFileRecord(
    val originalPath: String,
    val backupPath: String
)

data class PatchedFileRecord(
    val originalPath: String,
    val backupPath: String,
    val removedLinesCount: Int
)

data class ExtractionResult(
    val app: ScannedApp,
    val outputDir: String,
    val rawFilesCount: Int,
    val quasiSourceCount: Int,
    val anchorsCount: Int,
    val summaryPath: String,
    val apkFilePath: String = "",
    val apkSizeBytes: Long = 0L,
    val decompiledClassesCount: Int = 0,
    val disassembledNativeLibsCount: Int = 0,
    val frameworkCorrelationsCount: Int = 0,
    val diagnosticsCount: Int = 0,
    val diagnosticsPreview: List<String> = emptyList()
)

data class FileEntry(
    val name: String,
    val absolutePath: String,
    val isDirectory: Boolean,
    val isSymlink: Boolean,
    val sizeBytes: Long
)

data class RootManagerInfo(
    val name: String,
    val packageName: String
)

sealed interface RootStatus {
    data object Unknown : RootStatus
    data object Checking : RootStatus
    data class Granted(val uidInfo: String, val manager: RootManagerInfo?) : RootStatus
    data class Denied(val reason: String, val manager: RootManagerInfo?) : RootStatus
}
