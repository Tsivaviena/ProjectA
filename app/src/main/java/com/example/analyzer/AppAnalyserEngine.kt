package com.example.analyzer

import com.example.model.AccessMode
import com.example.model.AppAnalysisReport
import com.example.model.AppLocationType
import com.example.model.ConfigLineMatch
import com.example.model.DebloatImpactReport
import com.example.model.DebloatSafetyLevel
import com.example.model.GraftingAnchor
import com.example.model.JarDependency
import com.example.model.NativeLibDependency
import com.example.model.QuasiSourceFile
import com.example.model.ScannedApp
import com.example.parser.AxmlDecoder
import com.example.parser.DecodedManifest
import com.example.parser.DexDisassembler
import com.example.parser.ElfInspector
import com.example.system.SymlinkSafeFileGateway
import com.example.system.WalkNode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

object AppAnalyserEngine {

    private val TEXT_CONFIG_EXTENSIONS = setOf(
        ".xml", ".rc", ".prop", ".cil", ".te", ".conf", ".cfg", ".sh", ".txt", ".json"
    )
    private val TEXT_CONFIG_EXACT_NAMES = setOf(
        "file_contexts",
        "plat_file_contexts",
        "vendor_file_contexts",
        "product_file_contexts",
        "system_ext_file_contexts",
        "seapp_contexts",
        "plat_seapp_contexts",
        "property_contexts",
        "service_contexts",
        "mac_permissions.xml",
        "public.libraries.txt"
    )

    suspend fun analyze(
        app: ScannedApp,
        index: PartitionIndex,
        rootGranted: Boolean,
        tempDir: File? = null,
        onProgress: (String) -> Unit = {}
    ): AppAnalysisReport = withContext(Dispatchers.IO) {
        val source = index.sources.firstOrNull { it.id == app.sourceId }
        val useRoot = (source?.accessMode == AccessMode.ROOT_SU) || rootGranted
        val allWalkFiles = index.allFilesBySource.values.flatten()

        onProgress("Décodage AXML, res/xml & inspection DEX de ${app.appName}…")
        var decodedManifest: DecodedManifest? = null
        val embeddedSos = linkedMapOf<String, Pair<String, ByteArray>>() // key = name@abi
        val dexResults = mutableListOf<com.example.parser.DexInspectionResult>()
        val decodedResXmls = linkedMapOf<String, String>() // relative path -> decoded XML

        SymlinkSafeFileGateway.streamZipEntries(
            archivePath = app.apkPath,
            useRootFallback = useRoot,
            tempDir = tempDir,
            requireCentralDirectory = true,
            shouldReadContent = { name ->
                name == "AndroidManifest.xml" ||
                    (name.startsWith("classes") && name.endsWith(".dex")) ||
                    (name.startsWith("lib/") && name.endsWith(".so")) ||
                    (name.startsWith("res/xml") && name.endsWith(".xml", ignoreCase = true))
            },
            onEntry = { name, bytes ->
                if (bytes == null) return@streamZipEntries
                when {
                    name == "AndroidManifest.xml" -> {
                        decodedManifest = AxmlDecoder.parseManifest(bytes)
                    }
                    name.startsWith("classes") && name.endsWith(".dex") -> {
                        dexResults.add(
                            DexDisassembler.inspect(
                                bytes = bytes,
                                dexLabel = name,
                                maxClassesToDecompile = 160,
                                priorityPackagePrefix = app.packageName
                            )
                        )
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        val parts = name.split('/')
                        val abi = parts.getOrNull(1) ?: "unknown"
                        val libFileName = parts.last()
                        embeddedSos["$libFileName@$abi"] = abi to bytes
                    }
                    name.startsWith("res/xml") && name.endsWith(".xml", ignoreCase = true) -> {
                        val parsed = AxmlDecoder.parseManifest(bytes)
                        if (parsed.xmlText.isNotBlank()) {
                            decodedResXmls[name] = parsed.xmlText
                        }
                    }
                }
            }
        )

        val manifest = decodedManifest ?: AxmlDecoder.parseManifest(ByteArray(0))

        // 2. Inspect native libraries (.so) with ABI-aware DT_NEEDED resolution
        onProgress("Analyse ELF des bibliothèques natives (.so)…")
        val nativeDeps = mutableListOf<NativeLibDependency>()
        val seenLibKeys = linkedSetOf<String>() // format: "$libName|64" or "$libName|32"
        val dtNeededQueue = ArrayDeque<Pair<String, Boolean>>() // (libName, prefer64Bit)

        // 2a. Embedded .so inside APK
        embeddedSos.forEach { (key, pair) ->
            val (abi, bytes) = pair
            val libName = key.substringBefore('@')
            val elf = ElfInspector.inspect(bytes, libName)
            val is64 = if (elf.isValidElf) elf.is64Bit else ("64" in abi)
            seenLibKeys.add("$libName|$is64")
            elf.dtNeeded.forEach { dtNeededQueue.addLast(it to is64) }
            nativeDeps.add(
                NativeLibDependency(
                    name = libName,
                    pathOnPartition = "${app.apkPath}!/lib/$abi/$libName",
                    sourceLocation = "APK interne (lib/$abi)",
                    abi = elf.arch,
                    dtNeeded = elf.dtNeeded,
                    jniSymbols = elf.jniSymbols,
                    exportedSymbolsCount = elf.exportedSymbols.size,
                    isResolved = true
                )
            )
        }

        // 2b. Adjacent .so inside appDir/lib/
        val folderSoPaths = app.adjacentArtifacts.filter { it.endsWith(".so") }
        for (soPath in folderSoPaths) {
            val libName = soPath.substringAfterLast('/')
            val bytes = SymlinkSafeFileGateway.readBytes(soPath, useRoot)
            val elf = bytes?.let { ElfInspector.inspect(it, libName) }
            val is64 = elf?.is64Bit ?: ("64" in soPath)
            seenLibKeys.add("$libName|$is64")
            elf?.dtNeeded?.forEach { dtNeededQueue.addLast(it to is64) }
            nativeDeps.add(
                NativeLibDependency(
                    name = libName,
                    pathOnPartition = soPath,
                    sourceLocation = "Dossier application",
                    abi = elf?.arch ?: "inconnu",
                    dtNeeded = elf?.dtNeeded ?: emptyList(),
                    jniSymbols = elf?.jniSymbols ?: emptyList(),
                    exportedSymbolsCount = elf?.exportedSymbols?.size ?: 0,
                    isResolved = bytes != null
                )
            )
        }

        val appPrefer64 = nativeDeps.any { "64" in it.abi } ||
            app.abiDirs.any { "64" in it } ||
            app.abiDirs.isEmpty()

        // 2c. Libraries requested via DEX System.loadLibrary(...) & manifest <uses-native-library>
        dexResults.flatMap { it.detectedNativeLibs }.forEach { libName ->
            if ("$libName|$appPrefer64" !in seenLibKeys) {
                dtNeededQueue.addLast(libName to appPrefer64)
            }
        }
        (manifest.usesNativeLibraries + manifest.usesOptionalNativeLibraries).forEach { libName ->
            val normalized = if (libName.endsWith(".so")) libName else "lib$libName.so"
            if ("$normalized|$appPrefer64" !in seenLibKeys) {
                dtNeededQueue.addLast(normalized to appPrefer64)
            }
            if ("$libName|$appPrefer64" !in seenLibKeys && libName != normalized) {
                dtNeededQueue.addLast(libName to appPrefer64)
            }
        }

        // 2d. Resolve partition .so dependencies recursively matching ABI (lib64 vs lib)
        val partitionSoNodes = allWalkFiles.filter { it.name.endsWith(".so") }
        var safetyLoop = 0
        while (dtNeededQueue.isNotEmpty() && safetyLoop < 80) {
            safetyLoop++
            val (neededName, prefer64) = dtNeededQueue.removeFirst()
            val seenKey = "$neededName|$prefer64"
            if (seenKey in seenLibKeys) continue
            seenLibKeys.add(seenKey)

            val candidates = partitionSoNodes.filter { it.name == neededName }
            val matchNode = if (prefer64) {
                candidates.firstOrNull { "/lib64/" in it.absolutePath || "/arm64" in it.absolutePath }
                    ?: candidates.firstOrNull()
            } else {
                candidates.firstOrNull { "/lib/" in it.absolutePath && "/lib64/" !in it.absolutePath }
                    ?: candidates.firstOrNull()
            }

            if (matchNode != null) {
                val bytes = SymlinkSafeFileGateway.readBytes(matchNode.absolutePath, useRoot)
                val elf = bytes?.let { ElfInspector.inspect(it, neededName) }
                val actual64 = if (elf != null && elf.isValidElf) elf.is64Bit else prefer64
                elf?.dtNeeded?.forEach { nextNeeded ->
                    if ("$nextNeeded|$actual64" !in seenLibKeys) {
                        dtNeededQueue.addLast(nextNeeded to actual64)
                    }
                }
                val abiHint = when {
                    "/lib64/" in matchNode.absolutePath -> "arm64 (lib64)"
                    "/lib/" in matchNode.absolutePath -> "arm32 (lib)"
                    else -> elf?.arch ?: "partition"
                }
                nativeDeps.add(
                    NativeLibDependency(
                        name = neededName,
                        pathOnPartition = matchNode.absolutePath,
                        sourceLocation = "Partition (${matchNode.relativePath.substringBeforeLast('/')})",
                        abi = elf?.arch ?: abiHint,
                        dtNeeded = elf?.dtNeeded ?: emptyList(),
                        jniSymbols = elf?.jniSymbols ?: emptyList(),
                        exportedSymbolsCount = elf?.exportedSymbols?.size ?: 0,
                        isResolved = true
                    )
                )
            } else {
                nativeDeps.add(
                    NativeLibDependency(
                        name = neededName,
                        pathOnPartition = null,
                        sourceLocation = "Système / NDK standard ou introuvable",
                        abi = if (prefer64) "64-bit cible" else "32-bit cible",
                        dtNeeded = emptyList(),
                        jniSymbols = emptyList(),
                        exportedSymbolsCount = 0,
                        isResolved = false
                    )
                )
            }
        }

        // 3. Inspect .jar dependencies via streaming ZIP
        onProgress("Résolution des bibliothèques .jar & framework…")
        val jarNodes = allWalkFiles.filter { it.name.endsWith(".jar", ignoreCase = true) }
        val jarDeps = mutableListOf<JarDependency>()
        val requestedJars = (manifest.usesLibraries.map { it to true } +
            manifest.usesOptionalLibraries.map { it to false }).distinctBy { it.first }

        for ((libName, required) in requestedJars) {
            val expectedJarName = if (libName.endsWith(".jar")) libName else "$libName.jar"
            val matchedJar = jarNodes.firstOrNull {
                it.name.equals(expectedJarName, ignoreCase = true) ||
                    it.name.equals("${libName.substringAfterLast('.')}.jar", ignoreCase = true)
            }
            var classCount = 0
            val sampleClasses = mutableListOf<String>()
            if (matchedJar != null) {
                SymlinkSafeFileGateway.streamZipEntries(
                    archivePath = matchedJar.absolutePath,
                    useRootFallback = useRoot,
                    tempDir = tempDir,
                    requireCentralDirectory = true,
                    shouldReadContent = { name -> name.startsWith("classes") && name.endsWith(".dex") },
                    onEntry = { name, bytes ->
                        if (name.startsWith("classes") && name.endsWith(".dex") && bytes != null) {
                            val dexInfo = DexDisassembler.inspect(bytes, name, maxClassesToDecompile = 12)
                            classCount += dexInfo.classCount
                            dexInfo.classQuasiSources.take(10).forEach { sampleClasses.add(it.className) }
                        } else if (name.endsWith(".class")) {
                            classCount++
                            if (sampleClasses.size < 10) {
                                sampleClasses.add(name.removeSuffix(".class").replace('/', '.'))
                            }
                        }
                    }
                )
            }
            jarDeps.add(
                JarDependency(
                    name = libName,
                    pathOnPartition = matchedJar?.absolutePath,
                    isRequired = required,
                    classCount = classCount,
                    sampleClasses = sampleClasses,
                    isResolved = matchedJar != null
                )
            )
        }

        // 4. Related APKs (RRO overlays targeting this package, sharedUserId peers, same-dir splits)
        val relatedApks = index.apps.filter { other ->
            other.id != app.id && (
                other.overlayTargetPackage == app.packageName ||
                    (app.sharedUserId != null && other.sharedUserId == app.sharedUserId) ||
                    other.appDirPath == app.appDirPath
                )
        }

        // 5. Line-by-line scan of XML / RC / SELinux / Prop / Metadata files across partitions
        onProgress("Recherche ligne par ligne (SELinux, init.rc, permissions, prop)…")
        val lineMatches = scanConfigLinesForApp(
            app = app,
            manifest = manifest,
            nativeLibs = nativeDeps,
            allFiles = allWalkFiles,
            useRoot = useRoot
        )
        val selinuxMatches = lineMatches.filter { it.category == "SELinux" }

        val oemApis = dexResults.flatMap { it.detectedOemApis }.distinct().sorted()
        val settingsKeys = dexResults.flatMap { it.detectedSettingsKeys }.distinct().sorted()
        val dexServices = dexResults.flatMap { it.detectedServices }.distinct().sorted()
        val dexSysProps = dexResults.flatMap { it.detectedSystemProperties }.distinct().sorted()
        val dexNativeMethods = dexResults.flatMap { it.detectedNativeMethods }.distinct()
        val dexAuthorities = dexResults.flatMap { it.detectedAuthorities }.distinct().sorted()
        val dexIntentActions = dexResults.flatMap { it.detectedIntentActions }.distinct().sorted()

        val portWarnings = buildList {
            if (manifest.sharedUserId == "android.uid.system") {
                add("CRITIQUE : sharedUserId=\"android.uid.system\" exige la signature platform de la ROM cible (ou certificate: \"platform\" dans Android.bp).")
            } else if (!manifest.sharedUserId.isNullOrBlank()) {
                add("ATTENTION : sharedUserId=\"${manifest.sharedUserId}\" exige la même clé de signature que les paquets partageant cet UID.")
            }
            val oemPrefixes = oemApis.map { it.split('.').take(2).joinToString(".") }.distinct()
            if (oemPrefixes.isNotEmpty()) {
                add("APIs OEM / @hide détectées (${oemPrefixes.joinToString(", ")}) : vérifiez que la ROM cible contient ces classes framework ou créez un shim/jar.")
            }
            val unresolvedSos = nativeDeps.filter { !it.isResolved }
            if (unresolvedSos.isNotEmpty()) {
                add("${unresolvedSos.size} bibliothèque(s) native(s) DT_NEEDED non trouvée(s) dans la partition actuelle (${unresolvedSos.take(5).joinToString { it.name }}).")
            }
            val unresolvedJars = jarDeps.filter { it.isRequired && !it.isResolved }
            if (unresolvedJars.isNotEmpty()) {
                add("${unresolvedJars.size} bibliothèque(s) JAR obligatoire(s) introuvable(s) localement (${unresolvedJars.joinToString { it.name }}).")
            }
            if (!app.hasDex) {
                add("Aucun classes.dex interne : APK possiblement odexé (.odex/.vdex requis avec l'APK, sinon déodexage nécessaire pour une autre version d'Android).")
            }
        }

        // 6. Build Quasi-Source preview list (Architecture guide, Manifest, res/xml/*, DEX, ELF, JAR, Configs)
        val quasiFiles = buildQuasiSourceFiles(
            app = app,
            manifest = manifest,
            decodedResXmls = decodedResXmls,
            dexResults = dexResults,
            nativeDeps = nativeDeps,
            jarDeps = jarDeps,
            lineMatches = lineMatches,
            oemApis = oemApis,
            settingsKeys = settingsKeys,
            portWarnings = portWarnings
        )

        // 7. Build Grafting Anchors for porting to another Custom ROM
        val graftingAnchors = buildGraftingAnchors(app, manifest, dexResults, nativeDeps, jarDeps, lineMatches, oemApis)

        // 8. Build Anti-Bootloop Debloat Impact Report
        val impactReport = computeDebloatImpact(app, index, relatedApks, lineMatches)

        AppAnalysisReport(
            app = app,
            decodedManifestXml = manifest.xmlText,
            declaredPermissions = manifest.declaredPermissions,
            requestedPermissions = manifest.usesPermissions,
            activities = manifest.activities,
            services = manifest.services,
            receivers = manifest.receivers,
            providers = manifest.providers,
            nativeLibs = nativeDeps,
            jarDependencies = jarDeps,
            relatedApks = relatedApks,
            selinuxContexts = selinuxMatches,
            configLineMatches = lineMatches,
            quasiSourceFiles = quasiFiles,
            graftingAnchors = graftingAnchors,
            impactReport = impactReport,
            oemFrameworkApis = oemApis,
            settingsKeys = settingsKeys,
            dexServices = dexServices,
            dexSystemProperties = dexSysProps,
            dexNativeMethods = dexNativeMethods,
            dexAuthorities = dexAuthorities,
            dexIntentActions = dexIntentActions,
            portReadinessWarnings = portWarnings,
            usesFeatures = manifest.usesFeatures,
            metaData = manifest.metaData,
            minSdkVersion = manifest.minSdkVersion,
            targetSdkVersion = manifest.targetSdkVersion
        )
    }

    private suspend fun scanConfigLinesForApp(
        app: ScannedApp,
        manifest: DecodedManifest,
        nativeLibs: List<NativeLibDependency>,
        allFiles: List<WalkNode>,
        useRoot: Boolean
    ): List<ConfigLineMatch> {
        val matches = mutableListOf<ConfigLineMatch>()
        val folderName = app.appDirPath.substringAfterLast('/')
        val tokens = linkedSetOf<String>().apply {
            add(app.packageName)
            if (folderName.length >= 4 && folderName !in setOf("app", "priv-app", "overlay", "framework")) {
                add(folderName)
            }
            manifest.sharedUserId?.let { add(it) }
            manifest.declaredPermissions.forEach { add(it) }
            manifest.providerAuthorities.forEach { add(it) }
            manifest.usesNativeLibraries.forEach { add(it) }
            nativeLibs.filter { it.sourceLocation.contains("APK") || it.sourceLocation.contains("Dossier") }
                .forEach { add(it.name) }
        }.filter { it.isNotBlank() }

        val candidateFiles = allFiles.filter { node ->
            val lowerName = node.name.lowercase()
            val lowerRel = node.relativePath.lowercase()
            val isTextExt = TEXT_CONFIG_EXTENSIONS.any { lowerName.endsWith(it) }
            val isExact = lowerName in TEXT_CONFIG_EXACT_NAMES
            val isRelevantDir = "/etc/" in lowerRel ||
                lowerRel.startsWith("etc/") ||
                "selinux" in lowerRel ||
                "permissions" in lowerRel ||
                "sysconfig" in lowerRel ||
                "vintf" in lowerRel ||
                "public.libraries" in lowerName ||
                "hiddenapi" in lowerName ||
                "init" in lowerRel ||
                lowerName.endsWith(".prop") ||
                lowerName.endsWith(".rc")
            (isTextExt || isExact) && (isRelevantDir || lowerName.endsWith(".rc") || lowerName.endsWith(".prop")) &&
                node.sizeBytes <= 2 * 1024 * 1024
        }.sortedBy { node ->
            val rel = node.relativePath.lowercase()
            when {
                "privapp-permissions" in rel -> 0
                "permissions" in rel || "sysconfig" in rel || "public.libraries" in rel -> 1
                "selinux" in rel || "contexts" in rel -> 2
                "vintf" in rel -> 3
                rel.endsWith(".rc") || rel.endsWith(".prop") -> 4
                else -> 5
            }
        }

        for (node in candidateFiles) {
            val lines = SymlinkSafeFileGateway.readTextLines(node.absolutePath, useRoot, maxBytes = 2 * 1024 * 1024)
            if (lines.isEmpty()) continue
            val category = categorizeConfigFile(node.relativePath)

            lines.forEachIndexed { idx, rawLine ->
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) return@forEachIndexed
                val matchedToken = tokens.firstOrNull { token -> trimmed.contains(token) }
                if (matchedToken != null) {
                    matches.add(
                        ConfigLineMatch(
                            filePath = node.absolutePath,
                            lineNumber = idx + 1,
                            lineContent = trimmed.take(260),
                            category = category,
                            contextSummary = "Référence à « $matchedToken »"
                        )
                    )
                }
            }
            if (matches.size >= 1500) break
        }

        return matches
    }

    private fun categorizeConfigFile(relativePath: String): String {
        val lower = relativePath.lowercase()
        return when {
            "selinux" in lower || "contexts" in lower || lower.endsWith(".cil") || lower.endsWith(".te") -> "SELinux"
            lower.endsWith(".rc") -> "Init RC"
            "privapp-permissions" in lower -> "Priv-App Permissions"
            "sysconfig" in lower -> "Sysconfig"
            "default-permissions" in lower -> "Default Permissions"
            "permissions" in lower -> "Permissions / Lib XML"
            lower.endsWith(".prop") -> "Propriétés (build.prop)"
            else -> "Métadonnées ROM"
        }
    }

    private fun buildQuasiSourceFiles(
        app: ScannedApp,
        manifest: DecodedManifest,
        decodedResXmls: Map<String, String>,
        dexResults: List<com.example.parser.DexInspectionResult>,
        nativeDeps: List<NativeLibDependency>,
        jarDeps: List<JarDependency>,
        lineMatches: List<ConfigLineMatch>,
        oemApis: List<String>,
        settingsKeys: List<String>,
        portWarnings: List<String>
    ): List<QuasiSourceFile> {
        val files = mutableListOf<QuasiSourceFile>()

        val archDoc = buildString {
            appendLine("# Architecture & Logique d'implémentation — ${app.appName}")
            appendLine("Package : ${app.packageName} | Partition : ${app.partitionType.label} (${app.locationType.label})")
            appendLine()
            if (portWarnings.isNotEmpty()) {
                appendLine("## Points de vigilance pour portage Custom ROM")
                portWarnings.forEach { appendLine("- $it") }
                appendLine()
            }
            appendLine("## Points d'entrée & Composants Android")
            appendLine("- Activities (${manifest.activities.size}) : ${manifest.activities.take(15).joinToString(", ").ifEmpty { "aucune" }}")
            appendLine("- Services (${manifest.services.size})   : ${manifest.services.take(15).joinToString(", ").ifEmpty { "aucun" }}")
            appendLine("- Receivers (${manifest.receivers.size})  : ${manifest.receivers.take(15).joinToString(", ").ifEmpty { "aucun" }}")
            appendLine("- Providers (${manifest.providers.size})  : ${manifest.providers.take(15).joinToString(", ").ifEmpty { "aucun" }}")
            if (manifest.intentActions.isNotEmpty()) {
                appendLine("- Déclencheurs Intent : ${manifest.intentActions.take(20).joinToString(", ")}")
            }
            if (manifest.providerAuthorities.isNotEmpty()) {
                appendLine("- ContentAuthorities  : ${manifest.providerAuthorities.joinToString(", ")}")
            }
            appendLine()
            if (oemApis.isNotEmpty()) {
                appendLine("## APIs OEM / Cachées / HAL requises dans le code DEX (${oemApis.size})")
                oemApis.take(80).forEach { appendLine("- $it") }
                appendLine()
            }
            val allServices = dexResults.flatMap { it.detectedServices }.distinct()
            if (allServices.isNotEmpty()) {
                appendLine("## Services Système & Binder / ServiceManager appelés")
                allServices.forEach { appendLine("- $it") }
                appendLine()
            }
            val allProps = dexResults.flatMap { it.detectedSystemProperties }.distinct()
            if (allProps.isNotEmpty()) {
                appendLine("## Propriétés Système (SystemProperties / build.prop) lues")
                allProps.forEach { appendLine("- $it") }
                appendLine()
            }
            if (settingsKeys.isNotEmpty()) {
                appendLine("## Clés Android Settings (System/Secure/Global)")
                settingsKeys.forEach { appendLine("- $it") }
                appendLine()
            }
            val nativeMethods = dexResults.flatMap { it.detectedNativeMethods }.distinct()
            if (nativeMethods.isNotEmpty()) {
                appendLine("## Fonctions Java 'native' (pont vers JNI .so)")
                nativeMethods.forEach { appendLine("- $it") }
            }
        }
        files.add(
            QuasiSourceFile(
                relativePath = "ARCHITECTURE_LOGIQUE.md",
                kind = "Architecture & Logique ROM",
                previewContent = archDoc.lines().take(24).joinToString("\n"),
                fullContent = archDoc
            )
        )

        if (oemApis.isNotEmpty()) {
            val oemText = buildString {
                appendLine("# APIs OEM / Vendor / @hide détectées dans le bytecode DEX de ${app.packageName}")
                oemApis.forEach { appendLine(it) }
            }
            files.add(
                QuasiSourceFile(
                    relativePath = "oem_framework_apis.txt",
                    kind = "APIs Framework / OEM",
                    previewContent = oemText.lines().take(24).joinToString("\n"),
                    fullContent = oemText
                )
            )
        }

        files.add(
            QuasiSourceFile(
                relativePath = "AndroidManifest.decoded.xml",
                kind = "Manifest AXML décodé",
                previewContent = manifest.xmlText.lines().take(24).joinToString("\n"),
                fullContent = manifest.xmlText
            )
        )

        val metaSummary = buildString {
            appendLine("# Métadonnées complètes extraites de ${app.packageName}")
            appendLine("Package         : ${app.packageName}")
            appendLine("Version         : ${manifest.versionName} (${manifest.versionCode})")
            appendLine("SDK (min/target): ${manifest.minSdkVersion ?: "?"} / ${manifest.targetSdkVersion ?: "?"}")
            appendLine("SharedUserId    : ${manifest.sharedUserId ?: "aucun"}")
            appendLine("Process         : ${manifest.processName ?: app.packageName}")
            if (manifest.usesFeatures.isNotEmpty()) {
                appendLine("\n[uses-feature]")
                manifest.usesFeatures.forEach { appendLine("  • $it") }
            }
            if (manifest.usesNativeLibraries.isNotEmpty() || manifest.usesOptionalNativeLibraries.isNotEmpty()) {
                appendLine("\n[uses-native-library]")
                manifest.usesNativeLibraries.forEach { appendLine("  • $it (obligatoire)") }
                manifest.usesOptionalNativeLibraries.forEach { appendLine("  • $it (optionnelle)") }
            }
            if (manifest.providerAuthorities.isNotEmpty()) {
                appendLine("\n[Provider Authorities]")
                manifest.providerAuthorities.forEach { appendLine("  • $it") }
            }
            if (manifest.intentActions.isNotEmpty()) {
                appendLine("\n[Intent Actions]")
                manifest.intentActions.forEach { appendLine("  • $it") }
            }
            if (manifest.metaData.isNotEmpty()) {
                appendLine("\n[Manifest <meta-data>]")
                manifest.metaData.forEach { (k, v) -> appendLine("  • $k = $v") }
            }
        }
        files.add(
            QuasiSourceFile(
                relativePath = "manifest_metadata_summary.txt",
                kind = "Métadonnées Manifest",
                previewContent = metaSummary.lines().take(22).joinToString("\n"),
                fullContent = metaSummary
            )
        )

        decodedResXmls.forEach { (resPath, xml) ->
            files.add(
                QuasiSourceFile(
                    relativePath = "decoded_xml/${resPath.removePrefix("res/xml/")}",
                    kind = "XML Ressource APK ($resPath)",
                    previewContent = xml.lines().take(18).joinToString("\n"),
                    fullContent = xml
                )
            )
        }

        dexResults.forEachIndexed { index, dex ->
            val dexName = if (index == 0) "classes.dex" else "classes${index + 1}.dex"
            files.add(
                QuasiSourceFile(
                    relativePath = "${dexName}_overview.pseudo",
                    kind = "Vue DEX ($dexName)",
                    previewContent = dex.fullQuasiSummary.lines().take(28).joinToString("\n"),
                    fullContent = dex.fullQuasiSummary
                )
            )
            dex.classQuasiSources.forEach { cls ->
                val shortFile = cls.className.replace('.', '/') + ".pseudo.java"
                files.add(
                    QuasiSourceFile(
                        relativePath = shortFile,
                        kind = "Quasi-Code DEX",
                        previewContent = cls.quasiSource.lines().take(20).joinToString("\n"),
                        fullContent = cls.quasiSource
                    )
                )
            }
        }

        nativeDeps.filter { it.isResolved }.forEach { lib ->
            val bytesPlaceholder = buildString {
                appendLine("// Bibliothèque native : ${lib.name}")
                appendLine("// Chemin source      : ${lib.pathOnPartition}")
                appendLine("// Architecture       : ${lib.abi}")
                appendLine("// DT_NEEDED          : ${lib.dtNeeded.joinToString(", ").ifEmpty { "aucune" }}")
                if (lib.jniSymbols.isNotEmpty()) {
                    appendLine("// Symboles JNI       :")
                    lib.jniSymbols.forEach { appendLine("JNIEXPORT void JNICALL $it(...);") }
                }
            }
            files.add(
                QuasiSourceFile(
                    relativePath = "native/${lib.name}.h.pseudo",
                    kind = "Quasi-Header ELF (.so)",
                    previewContent = bytesPlaceholder.lines().take(18).joinToString("\n"),
                    fullContent = bytesPlaceholder
                )
            )
        }

        if (jarDeps.isNotEmpty()) {
            val jarText = buildString {
                appendLine("// Dépendances JAR / Framework de ${app.packageName}")
                jarDeps.forEach { jar ->
                    appendLine("\n[${jar.name}] (obligatoire=${jar.isRequired}, résolue=${jar.isResolved})")
                    appendLine("Chemin : ${jar.pathOnPartition ?: "Système bootclasspath"}")
                    appendLine("Classes détectées : ${jar.classCount}")
                    jar.sampleClasses.forEach { appendLine("  - $it") }
                }
            }
            files.add(
                QuasiSourceFile(
                    relativePath = "framework_jars_index.txt",
                    kind = "Index JAR",
                    previewContent = jarText.lines().take(20).joinToString("\n"),
                    fullContent = jarText
                )
            )
        }

        if (lineMatches.isNotEmpty()) {
            val linesText = buildString {
                appendLine("# Lignes exactes détectées dans la ROM pour ${app.packageName}")
                lineMatches.forEach { m ->
                    appendLine("[${m.category}] ${m.filePath}:${m.lineNumber}")
                    appendLine("  ${m.lineContent}")
                }
            }
            files.add(
                QuasiSourceFile(
                    relativePath = "matched_config_lines.txt",
                    kind = "Lignes & Contextes ROM",
                    previewContent = linesText.lines().take(20).joinToString("\n"),
                    fullContent = linesText
                )
            )
        }

        return files
    }

    private fun buildGraftingAnchors(
        app: ScannedApp,
        manifest: DecodedManifest,
        dexResults: List<com.example.parser.DexInspectionResult>,
        nativeDeps: List<NativeLibDependency>,
        jarDeps: List<JarDependency>,
        lineMatches: List<ConfigLineMatch>,
        oemApis: List<String>
    ): List<GraftingAnchor> {
        val anchors = mutableListOf<GraftingAnchor>()
        val moduleName = app.appDirPath.substringAfterLast('/')
            .replace(Regex("[^A-Za-z0-9_]"), "_")
            .ifBlank { app.packageName.substringAfterLast('.') }
        val isPriv = app.locationType == AppLocationType.PRIV_APP
        val partitionSub = when (app.partitionType) {
            com.example.model.PartitionType.VENDOR -> "vendor"
            com.example.model.PartitionType.PRODUCT -> "product"
            com.example.model.PartitionType.SYSTEM_EXT -> "system_ext"
            com.example.model.PartitionType.ODM -> "odm"
            else -> "system"
        }

        // 1. Android.bp prebuilt module
        val bpSnippet = buildString {
            appendLine("android_app_import {")
            appendLine("    name: \"$moduleName\",")
            appendLine("    apk: \"${app.apkPath.substringAfterLast('/')}\",")
            if (manifest.sharedUserId == "android.uid.system") {
                appendLine("    certificate: \"platform\",")
            } else {
                appendLine("    presigned: true,")
            }
            if (isPriv) appendLine("    privileged: true,")
            if (partitionSub == "vendor") appendLine("    soc_specific: true,")
            if (partitionSub == "product") appendLine("    product_specific: true,")
            if (partitionSub == "system_ext") appendLine("    system_ext_specific: true,")
            if (jarDeps.any { it.isRequired }) {
                val libs = jarDeps.filter { it.isRequired }.joinToString(", ") { "\"${it.name}\"" }
                appendLine("    uses_libs: [$libs],")
            }
            if (jarDeps.any { !it.isRequired }) {
                val optLibs = jarDeps.filter { !it.isRequired }.joinToString(", ") { "\"${it.name}\"" }
                appendLine("    optional_uses_libs: [$optLibs],")
            }
            appendLine("    dex_preopt: {")
            appendLine("        enabled: false,")
            appendLine("    },")
            appendLine("}")
        }
        anchors.add(
            GraftingAnchor(
                title = "Module Soong (Android.bp)",
                category = "Build AOSP",
                targetPath = "packages/apps/$moduleName/Android.bp",
                snippet = bpSnippet,
                notes = "Placez ce bloc dans votre arbre source AOSP/Lineage/Custom ROM et ajoutez « $moduleName » dans PRODUCT_PACKAGES."
            )
        )

        // 2. Device Makefile PRODUCT_PACKAGES & PRODUCT_COPY_FILES
        val mkSnippet = buildString {
            appendLine("# Greffe dans device/<oem>/<device>/device.mk")
            appendLine("PRODUCT_PACKAGES += \\")
            appendLine("    $moduleName")
            val externalSos = nativeDeps.filter { it.isResolved && it.sourceLocation.startsWith("Partition") }
            if (externalSos.isNotEmpty()) {
                appendLine()
                appendLine("PRODUCT_COPY_FILES += \\")
                externalSos.forEachIndexed { idx, so ->
                    val suffix = if (idx < externalSos.lastIndex) " \\" else ""
                    val libTarget = if (so.pathOnPartition?.contains("lib64") == true) "lib64" else "lib"
                    appendLine("    \$(LOCAL_PATH)/prebuilt/$libTarget/${so.name}:\$(TARGET_COPY_OUT_${partitionSub.uppercase()})/$libTarget/${so.name}$suffix")
                }
            }
        }
        anchors.add(
            GraftingAnchor(
                title = "PRODUCT_PACKAGES & libs natives (.mk)",
                category = "Device Tree",
                targetPath = "device/<oem>/<codename>/device.mk",
                snippet = mkSnippet,
                notes = "Copie automatique des bibliothèques .so manquantes dans la ROM cible."
            )
        )

        // 3. Priv-app permissions XML anchor
        if (isPriv || manifest.usesPermissions.isNotEmpty()) {
            val privSnippet = buildString {
                appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
                appendLine("<permissions>")
                appendLine("    <privapp-permissions package=\"${app.packageName}\">")
                val privCandidates = manifest.usesPermissions.filter {
                    "PRIVILEGED" in it ||
                        "WRITE_SECURE_SETTINGS" in it ||
                        "MODIFY_PHONE_STATE" in it ||
                        "INTERACT_ACROSS_USERS" in it ||
                        "READ_PRIVILEGED_PHONE_STATE" in it ||
                        "MANAGE_USERS" in it ||
                        "STATUS_BAR" in it ||
                        "INSTALL_PACKAGES" in it ||
                        "DELETE_PACKAGES" in it ||
                        "SYSTEM" in it
                }.ifEmpty { manifest.usesPermissions.take(12) }
                privCandidates.forEach { perm ->
                    appendLine("        <permission name=\"$perm\"/>")
                }
                appendLine("    </privapp-permissions>")
                appendLine("</permissions>")
            }
            anchors.add(
                GraftingAnchor(
                    title = "Whitelist Priv-App Permissions",
                    category = "Permissions ROM",
                    targetPath = "$partitionSub/etc/permissions/privapp-permissions-$moduleName.xml",
                    snippet = privSnippet,
                    notes = "Obligatoire sous Android 9+ pour éviter le crash « Privileged permission not whitelisted » au démarrage."
                )
            )
        }

        // 4. SELinux & init.rc & SystemProperties anchors from actual scan
        val selinuxLines = lineMatches.filter { it.category == "SELinux" }
        val selinuxSnippet = if (selinuxLines.isNotEmpty()) {
            selinuxLines.joinToString("\n") { "${it.lineContent}   # (${it.filePath.substringAfterLast('/')}:${it.lineNumber})" }
        } else {
            val relLoc = if (isPriv) "priv-app" else "app"
            "/$partitionSub/$relLoc/$moduleName(/.*)?    u:object_r:system_file:s0"
        }
        anchors.add(
            GraftingAnchor(
                title = "Contextes SELinux (file_contexts / seapp)",
                category = "SELinux",
                targetPath = "$partitionSub/etc/selinux/${partitionSub}_file_contexts",
                snippet = selinuxSnippet,
                notes = if (selinuxLines.isNotEmpty()) "Lignes exactes extraites de la ROM source." else "Label SELinux standard recommandé pour l'emplacement cible."
            )
        )

        val rcOrProps = lineMatches.filter { it.category == "Init RC" || it.category.contains("Propriétés") }
        val dexProps = dexResults.flatMap { it.detectedSystemProperties }.distinct()
        if (rcOrProps.isNotEmpty() || dexProps.isNotEmpty()) {
            val rcPropSnippet = buildString {
                if (rcOrProps.isNotEmpty()) {
                    appendLine("# Lignes init.rc / build.prop détectées dans la ROM :")
                    rcOrProps.forEach { appendLine("${it.lineContent}  # ${it.filePath.substringAfterLast('/')}:${it.lineNumber}") }
                }
                if (dexProps.isNotEmpty()) {
                    appendLine("\n# Clés SystemProperties lues par le code DEX de l'application :")
                    dexProps.take(20).forEach { prop -> appendLine("# $prop=<valeur_oem>") }
                }
            }
            anchors.add(
                GraftingAnchor(
                    title = "Hooks init.rc & SystemProperties",
                    category = "Init / Props",
                    targetPath = "$partitionSub/etc/init/ & $partitionSub/build.prop",
                    snippet = rcPropSnippet,
                    notes = "Services init et propriétés système utilisés par l'application lors de son exécution."
                )
            )
        }

        if (manifest.usesNativeLibraries.isNotEmpty() || manifest.usesOptionalNativeLibraries.isNotEmpty()) {
            val pubLibsSnippet = (manifest.usesNativeLibraries + manifest.usesOptionalNativeLibraries)
                .distinct()
                .joinToString("\n") { if (it.endsWith(".so")) it else "lib$it.so" }
            anchors.add(
                GraftingAnchor(
                    title = "Déclaration Native Public Libraries",
                    category = "Linker Namespace",
                    targetPath = "$partitionSub/etc/public.libraries-$moduleName.txt",
                    snippet = pubLibsSnippet,
                    notes = "Requis sous Android 12+ lorsque l'app déclare <uses-native-library> pour autoriser le linker à charger des .so système/vendor."
                )
            )
        }

        if (oemApis.isNotEmpty()) {
            val oemPrefixes = oemApis.groupBy { it.split('.').take(2).joinToString(".") }
            val oemSnippet = oemPrefixes.entries.joinToString("\n") { (prefix, list) ->
                "$prefix.*  (${list.size} références — ex: ${list.first()})"
            }
            anchors.add(
                GraftingAnchor(
                    title = "Compatibilité APIs OEM / Framework cible",
                    category = "Portage OEM",
                    targetPath = "framework/ (bootclasspath ou libs)",
                    snippet = oemSnippet,
                    notes = "Si la Custom ROM cible ne possède pas ces classes OEM, incluez le JAR OEM associé dans uses_libs ou créez un shim Java."
                )
            )
        }

        return anchors
    }

    private fun computeDebloatImpact(
        app: ScannedApp,
        index: PartitionIndex,
        relatedApks: List<ScannedApp>,
        lineMatches: List<ConfigLineMatch>
    ): DebloatImpactReport {
        val reasons = mutableListOf<String>()
        val reverseDependents = mutableListOf<String>()

        // 1. Check critical AOSP packages / framework
        if (app.isSystemProtected) {
            reasons.add("Paquet système critique AOSP (${app.packageName}) — suppression susceptible de provoquer un bootloop.")
        }

        // 2. Check reverse dependencies from other apps in scanned partitions
        val shortLibName = app.appDirPath.substringAfterLast('/')
        for (other in index.apps) {
            if (other.id == app.id) continue
            if (app.sharedUserId != null && other.sharedUserId == app.sharedUserId) {
                reverseDependents.add("${other.packageName} (sharedUserId=${app.sharedUserId})")
            }
            if (other.usesLibraries.any { it.equals(app.packageName, true) || it.equals(shortLibName, true) }) {
                reverseDependents.add("${other.packageName} (uses-library)")
            }
        }

        if (reverseDependents.isNotEmpty()) {
            reasons.add("${reverseDependents.size} autre(s) application(s) partagent un UID ou dépendent de cette cible.")
        }

        val overlays = relatedApks.filter { it.isOverlay }
        if (overlays.isNotEmpty()) {
            reasons.add("${overlays.size} overlay(s) RRO ciblent ce package et seront également mis en quarantaine.")
        }

        val safetyLevel = when {
            app.isSystemProtected -> DebloatSafetyLevel.BLOCKED_CRITICAL
            reverseDependents.isNotEmpty() || app.locationType == AppLocationType.PRIV_APP -> DebloatSafetyLevel.CAUTION
            else -> DebloatSafetyLevel.SAFE
        }

        if (reasons.isEmpty()) {
            reasons.add("Aucune dépendance inverse détectée sur les partitions scannées. Mise en quarantaine sûre.")
        }

        val files = linkedSetOf<String>()
        files.add(app.apkPath)
        files.addAll(app.adjacentArtifacts)
        overlays.forEach { files.add(it.apkPath) }
        // Standalone config files dedicated specifically to this app
        lineMatches.map { it.filePath }
            .distinct()
            .filter { path ->
                val fn = path.substringAfterLast('/').lowercase()
                fn.contains(app.packageName.lowercase()) ||
                    (shortLibName.length >= 4 && fn.contains(shortLibName.lowercase()))
            }
            .forEach { files.add(it) }

        val sharedLinesToPatch = lineMatches.filter { it.filePath !in files }

        return DebloatImpactReport(
            app = app,
            safetyLevel = safetyLevel,
            reasons = reasons,
            reverseDependentPackages = reverseDependents,
            filesToQuarantine = files.toList(),
            configLinesToPatch = sharedLinesToPatch
        )
    }
}
