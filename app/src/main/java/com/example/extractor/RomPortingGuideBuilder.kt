package com.example.extractor

import com.example.model.AppAnalysisReport
import com.example.model.AppLocationType
import com.example.model.PartitionType
import com.example.model.ScannedApp
import com.example.system.PathConfinement
import java.io.File

object RomPortingGuideBuilder {

    fun computeModuleName(app: ScannedApp): String {
        return app.appDirPath.substringAfterLast('/')
            .replace(Regex("[^A-Za-z0-9_]"), "_")
            .ifBlank { app.packageName.substringAfterLast('.') }
            .ifBlank { "PortedApp" }
    }

    fun resolvePartitionSub(partitionType: PartitionType): String = when (partitionType) {
        PartitionType.VENDOR -> "vendor"
        PartitionType.PRODUCT -> "product"
        PartitionType.SYSTEM_EXT -> "system_ext"
        PartitionType.ODM -> "odm"
        else -> "system"
    }

    fun resolvePrivOrAppDir(app: ScannedApp): String = when (app.locationType) {
        AppLocationType.PRIV_APP -> "priv-app"
        AppLocationType.OVERLAY -> "overlay"
        else -> "app"
    }

    fun buildAospGraftDirectory(
        aospDir: File,
        app: ScannedApp,
        report: AppAnalysisReport,
        rootApkFile: File,
        copiedLibs: List<Pair<String, File>>,
        copiedJars: List<Pair<String, File>>,
        copiedRelatedApks: List<Pair<String, File>>
    ) {
        aospDir.mkdirs()
        val moduleName = computeModuleName(app)
        val partitionSub = resolvePartitionSub(app.partitionType)
        val isPriv = app.locationType == AppLocationType.PRIV_APP
        val apkFileName = rootApkFile.name

        val moduleDir = PathConfinement.resolveSafeChild(aospDir, moduleName) ?: return
        moduleDir.mkdirs()
        rootApkFile.copyTo(File(moduleDir, apkFileName), overwrite = true)

        // 1. Android.bp
        val bpAnchor = report.graftingAnchors.firstOrNull { it.category == "Build AOSP" }
        val bpContent = buildString {
            appendLine("// Placer ce dossier dans packages/apps/$moduleName/ de votre arbre AOSP / LineageOS")
            if (bpAnchor != null) {
                appendLine(bpAnchor.snippet.trimEnd())
            } else {
                appendLine("android_app_import {")
                appendLine("    name: \"$moduleName\",")
                appendLine("    apk: \"$apkFileName\",")
                appendLine(if (app.sharedUserId == "android.uid.system") "    certificate: \"platform\"," else "    presigned: true,")
                if (isPriv) appendLine("    privileged: true,")
                appendLine("    dex_preopt: { enabled: false },")
                appendLine("}")
            }
        }
        File(moduleDir, "Android.bp").writeText(bpContent, Charsets.UTF_8)

        // 2. Prebuilt .so libraries
        val prebuiltDir = File(aospDir, "prebuilt").apply { mkdirs() }
        val mkCopyLines = mutableListOf<String>()
        val targetOutVar = "\$(TARGET_COPY_OUT_${partitionSub.uppercase()})"

        copiedLibs.distinctBy { "${it.first}/${it.second.name}" }.forEach { (abiFolder, libFile) ->
            val dest = PathConfinement.resolveSafeChild(prebuiltDir, "$abiFolder/${libFile.name}") ?: return@forEach
            dest.parentFile?.mkdirs()
            libFile.copyTo(dest, overwrite = true)
            mkCopyLines.add("    \$(LOCAL_PATH)/prebuilt/$abiFolder/${libFile.name}:$targetOutVar/$abiFolder/${libFile.name}")
        }

        // 3. Prebuilt .jar framework libraries
        copiedJars.distinctBy { it.second.name }.forEach { (_, jarFile) ->
            val dest = PathConfinement.resolveSafeChild(prebuiltDir, "framework/${jarFile.name}") ?: return@forEach
            dest.parentFile?.mkdirs()
            jarFile.copyTo(dest, overwrite = true)
            mkCopyLines.add("    \$(LOCAL_PATH)/prebuilt/framework/${jarFile.name}:$targetOutVar/framework/${jarFile.name}")
        }

        // 4. Related APKs (RRO overlays, peers)
        copiedRelatedApks.distinctBy { it.second.name }.forEach { (relKind, apkFile) ->
            val dest = PathConfinement.resolveSafeChild(prebuiltDir, "related_apks/${apkFile.name}") ?: return@forEach
            dest.parentFile?.mkdirs()
            apkFile.copyTo(dest, overwrite = true)
            val subFolder = if (relKind.contains("overlay", ignoreCase = true)) "overlay" else "app"
            mkCopyLines.add("    \$(LOCAL_PATH)/prebuilt/related_apks/${apkFile.name}:$targetOutVar/$subFolder/${apkFile.name}")
        }

        // 5. privapp-permissions XML
        val privAnchor = report.graftingAnchors.firstOrNull { it.category == "Permissions ROM" }
        if (privAnchor != null) {
            val permFile = PathConfinement.resolveSafeChild(
                aospDir,
                "etc/permissions/privapp-permissions-$moduleName.xml"
            )
            if (permFile != null) {
                permFile.parentFile?.mkdirs()
                permFile.writeText(privAnchor.snippet, Charsets.UTF_8)
                mkCopyLines.add("    \$(LOCAL_PATH)/etc/permissions/privapp-permissions-$moduleName.xml:$targetOutVar/etc/permissions/privapp-permissions-$moduleName.xml")
            }
        }

        // 6. public.libraries XML/txt
        val pubAnchor = report.graftingAnchors.firstOrNull { it.category == "Linker Namespace" }
        if (pubAnchor != null) {
            val pubFile = PathConfinement.resolveSafeChild(
                aospDir,
                "etc/public.libraries-$moduleName.txt"
            )
            if (pubFile != null) {
                pubFile.parentFile?.mkdirs()
                pubFile.writeText(pubAnchor.snippet, Charsets.UTF_8)
                mkCopyLines.add("    \$(LOCAL_PATH)/etc/public.libraries-$moduleName.txt:$targetOutVar/etc/public.libraries-$moduleName.txt")
            }
        }

        // 7. SELinux contexts / te starter
        val seDir = File(aospDir, "sepolicy").apply { mkdirs() }
        val seAnchor = report.graftingAnchors.firstOrNull { it.category == "SELinux" }
        File(seDir, "${moduleName}_file_contexts").writeText(
            buildString {
                appendLine("# Ajouter dans device/<oem>/<codename>/sepolicy/vendor/file_contexts (ou plat_private)")
                appendLine(seAnchor?.snippet ?: "/$partitionSub/${resolvePrivOrAppDir(app)}/$moduleName(/.*)?    u:object_r:system_file:s0")
            },
            Charsets.UTF_8
        )
        File(seDir, "${moduleName}.te").writeText(
            buildString {
                appendLine("# Politique SELinux de base pour ${app.packageName}")
                appendLine("# En cas de refus 'avc: denied' dans logcat/dmesg, traduire avec audit2allow.")
                if (report.dexServices.isNotEmpty()) {
                    appendLine("# Services Binder détectés : ${report.dexServices.joinToString(", ")}")
                }
                if (report.selinuxContexts.isNotEmpty()) {
                    appendLine("# Règles extraites de la ROM d'origine :")
                    report.selinuxContexts.take(30).forEach { ctx ->
                        appendLine("# ${ctx.filePath}:${ctx.lineNumber} -> ${ctx.lineContent}")
                    }
                }
            },
            Charsets.UTF_8
        )

        // 8. device_mk_snippet.mk
        val mkContent = buildString {
            appendLine("# À inclure dans device/<oem>/<codename>/device.mk")
            appendLine("PRODUCT_PACKAGES += \\")
            appendLine("    $moduleName")
            if (mkCopyLines.isNotEmpty()) {
                appendLine()
                appendLine("PRODUCT_COPY_FILES += \\")
                mkCopyLines.forEachIndexed { idx, line ->
                    val tail = if (idx < mkCopyLines.lastIndex) " \\" else ""
                    appendLine("$line$tail")
                }
            }
        }
        File(aospDir, "device_mk_snippet.mk").writeText(mkContent, Charsets.UTF_8)
    }

    fun buildMagiskModuleDirectory(
        magiskDir: File,
        app: ScannedApp,
        rootApkFile: File,
        copiedLibs: List<Pair<String, File>>,
        copiedJars: List<Pair<String, File>>,
        aospDir: File
    ) {
        magiskDir.mkdirs()
        val moduleName = computeModuleName(app)
        val cleanId = "appi_port_${moduleName.lowercase().replace(Regex("[^a-z0-9_]"), "_")}"
            .take(40)
        val partitionSub = resolvePartitionSub(app.partitionType)
        val privOrApp = resolvePrivOrAppDir(app)

        File(magiskDir, "module.prop").writeText(
            buildString {
                appendLine("id=$cleanId")
                appendLine("name=APPi Port - ${app.appName}")
                appendLine("version=${app.versionName.ifBlank { "1.0" }}")
                appendLine("versionCode=${app.versionCode.coerceAtLeast(1L)}")
                appendLine("author=APPi ROM Kit")
                appendLine("description=Greffe systemless de ${app.packageName} (${app.partitionType.badgeCode}/$privOrApp) générée par APPi")
            },
            Charsets.UTF_8
        )

        // Under Magisk/KernelSU, vendor/product/system_ext overlays mount under /system/<part>/...
        val systemOverlayRoot = if (partitionSub == "system") {
            File(magiskDir, "system")
        } else {
            File(magiskDir, "system/$partitionSub")
        }

        val apkTargetDir = PathConfinement.resolveSafeChild(systemOverlayRoot, "$privOrApp/$moduleName")
        if (apkTargetDir != null) {
            apkTargetDir.mkdirs()
            rootApkFile.copyTo(File(apkTargetDir, rootApkFile.name), overwrite = true)
        }

        copiedLibs.distinctBy { "${it.first}/${it.second.name}" }.forEach { (abiFolder, libFile) ->
            val dest = PathConfinement.resolveSafeChild(systemOverlayRoot, "$abiFolder/${libFile.name}") ?: return@forEach
            dest.parentFile?.mkdirs()
            libFile.copyTo(dest, overwrite = true)
        }

        copiedJars.distinctBy { it.second.name }.forEach { (_, jarFile) ->
            val dest = PathConfinement.resolveSafeChild(systemOverlayRoot, "framework/${jarFile.name}") ?: return@forEach
            dest.parentFile?.mkdirs()
            jarFile.copyTo(dest, overwrite = true)
        }

        val aospEtcDir = File(aospDir, "etc")
        if (aospEtcDir.exists()) {
            aospEtcDir.walkTopDown().filter { it.isFile }.forEach { cfg ->
                val rel = cfg.relativeTo(aospEtcDir).path
                val dest = PathConfinement.resolveSafeChild(systemOverlayRoot, "etc/$rel") ?: return@forEach
                dest.parentFile?.mkdirs()
                cfg.copyTo(dest, overwrite = true)
            }
        }
    }

    fun buildImplementationAndPortingGuide(
        app: ScannedApp,
        report: AppAnalysisReport,
        apkFileName: String,
        apkSizeBytes: Long
    ): String = buildString {
        val moduleName = computeModuleName(app)
        val partitionSub = resolvePartitionSub(app.partitionType)
        val privOrApp = resolvePrivOrAppDir(app)

        appendLine("# Guide Complet d'Implémentation & Portage Custom ROM — ${app.appName}")
        appendLine()
        appendLine("## 1. Identité & Prérequis Critiques")
        appendLine("- **Nom d'application** : ${app.appName}")
        appendLine("- **Package** : `${app.packageName}`")
        appendLine("- **APK extrait** : `$apkFileName` (${formatBytes(apkSizeBytes)})")
        appendLine("- **Version** : `${app.versionName}` (code `${app.versionCode}`)")
        appendLine("- **SDK (min / target)** : `${report.minSdkVersion ?: "?"}` / `${report.targetSdkVersion ?: "?"}`")
        appendLine("- **Emplacement d'origine** : `${app.partitionType.label}` (`/$partitionSub/$privOrApp/$moduleName/`)")
        appendLine("- **SharedUserId** : `${app.sharedUserId ?: "Aucun (signature libre)" }`")
        appendLine("- **Bytecode DEX interne** : ${if (app.hasDex) "Oui (`classes*.dex` inclus)" else "Non — APK odexé (.odex/.vdex requis)"}")
        appendLine()

        if (report.portReadinessWarnings.isNotEmpty()) {
            appendLine("### Points de vigilance bloquants / compatibilité")
            report.portReadinessWarnings.forEach { appendLine("- $it") }
            appendLine()
        }

        appendLine("## 2. Logique Interne & Fonctionnement de l'Application")
        appendLine("Cette section résume comment l'application démarre, reçoit ses événements système et communique avec l'OS :")
        appendLine()
        appendLine("### Points d'entrée Android (Manifest)")
        appendLine("- **Activities (${report.activities.size})** : ${report.activities.take(15).joinToString(", ") { "`$it`" }.ifEmpty { "_aucune_" }}")
        appendLine("- **Services (${report.services.size})** : ${report.services.take(15).joinToString(", ") { "`$it`" }.ifEmpty { "_aucun_" }}")
        appendLine("- **Receivers (${report.receivers.size})** : ${report.receivers.take(15).joinToString(", ") { "`$it`" }.ifEmpty { "_aucun_" }}")
        appendLine("- **Providers (${report.providers.size})** : ${report.providers.take(15).joinToString(", ") { "`$it`" }.ifEmpty { "_aucun_" }}")
        if (report.dexAuthorities.isNotEmpty()) {
            appendLine("- **Content Authorities** : ${report.dexAuthorities.joinToString(", ") { "`$it`" }}")
        }
        val allActions = (report.dexIntentActions).distinct()
        if (allActions.isNotEmpty()) {
            appendLine("- **Déclencheurs Intent / Broadcast** : ${allActions.take(25).joinToString(", ") { "`$it`" }}")
        }
        if (report.usesFeatures.isNotEmpty()) {
            appendLine("- **Capacités matérielles (`uses-feature`)** : ${report.usesFeatures.joinToString(", ") { "`$it`" }}")
        }
        if (report.metaData.isNotEmpty()) {
            appendLine("- **Métadonnées Manifest (`<meta-data>`)** :")
            report.metaData.entries.take(20).forEach { (k, v) -> appendLine("  - `$k` = `$v`") }
        }
        appendLine()

        appendLine("### Interactions Bas Niveau (DEX / JNI / Système)")
        if (report.oemFrameworkApis.isNotEmpty()) {
            appendLine("- **APIs OEM / `@hide` / HAL appelées (${report.oemFrameworkApis.size})** :")
            report.oemFrameworkApis.take(40).forEach { appendLine("  - `$it`") }
        } else {
            appendLine("- **APIs OEM / `@hide`** : _Aucune dépendance propriétaire détectée (fortement portable)._")
        }
        if (report.dexServices.isNotEmpty()) {
            appendLine("- **Services Binder (`ServiceManager`)** : ${report.dexServices.joinToString(", ") { "`$it`" }}")
        }
        if (report.dexSystemProperties.isNotEmpty()) {
            appendLine("- **Propriétés Système (`SystemProperties`)** : ${report.dexSystemProperties.joinToString(", ") { "`$it`" }}")
        }
        if (report.settingsKeys.isNotEmpty()) {
            appendLine("- **Clés Android Settings** : ${report.settingsKeys.joinToString(", ") { "`$it`" }}")
        }
        if (report.dexNativeMethods.isNotEmpty()) {
            appendLine("- **Ponts JNI (`native` Java -> C/C++)** :")
            report.dexNativeMethods.take(25).forEach { appendLine("  - `$it`") }
        }
        appendLine()

        appendLine("## 3. Dépendances Obligatoires Extraites")
        appendLine("### Bibliothèques natives (`.so`)")
        if (report.nativeLibs.isEmpty()) {
            appendLine("_Aucune bibliothèque native détectée._")
        } else {
            report.nativeLibs.forEach { lib ->
                val status = if (lib.isResolved) "extraite" else "système/NDK ou manquante"
                appendLine("- `${lib.name}` (${lib.abi}) [$status] — ${lib.sourceLocation}")
                if (lib.dtNeeded.isNotEmpty()) {
                    appendLine("  - Dépendances ELF (`DT_NEEDED`) : ${lib.dtNeeded.joinToString(", ") { "`$it`" }}")
                }
                if (lib.jniSymbols.isNotEmpty()) {
                    appendLine("  - Symboles JNI : ${lib.jniSymbols.take(8).joinToString(", ") { "`$it`" }}")
                }
            }
        }
        appendLine()

        appendLine("### Bibliothèques Framework (`.jar`)")
        if (report.jarDependencies.isEmpty()) {
            appendLine("_Aucune dépendance `uses-library` déclarée._")
        } else {
            report.jarDependencies.forEach { jar ->
                val reqLabel = if (jar.isRequired) "obligatoire" else "optionnelle"
                appendLine("- `${jar.name}` ($reqLabel) -> `${jar.pathOnPartition ?: "Introuvable dans la partition source"}`")
            }
        }
        appendLine()

        appendLine("### Lignes de configuration, Permissions & SELinux")
        if (report.configLineMatches.isEmpty()) {
            appendLine("_Aucune ligne externe détectée dans etc/permissions, selinux ou init.rc._")
        } else {
            report.configLineMatches.take(80).forEach { m ->
                appendLine("- **[${m.category}]** `${m.filePath}:${m.lineNumber}` -> `${m.lineContent}`")
            }
        }
        appendLine()

        appendLine("## 4. Comment Implémenter sur une Autre Custom ROM")
        appendLine()
        appendLine("### Option A — Intégration Source AOSP / LineageOS (`aosp_source_graft/`)")
        appendLine("1. Copiez le dossier `aosp_source_graft/$moduleName/` dans `packages/apps/$moduleName/` de votre ROM.")
        appendLine("2. Si `aosp_source_graft/prebuilt/` contient des `.so` ou `.jar`, copiez `prebuilt/` et `etc/` à côté de votre device tree.")
        appendLine("3. Collez le contenu de `aosp_source_graft/device_mk_snippet.mk` dans `device/<oem>/<codename>/device.mk`.")
        if (app.sharedUserId == "android.uid.system") {
            appendLine("4. **IMPORTANT** : `Android.bp` utilise `certificate: \"platform\"` car l'application requiert `android.uid.system`. Compilez avec votre ROM pour qu'elle soit signée avec la clé `platform` cible.")
        } else {
            appendLine("4. Vérifiez si les permissions dans `etc/permissions/privapp-permissions-$moduleName.xml` sont bien autorisées.")
        }
        appendLine("5. Ajoutez les contextes dans `aosp_source_graft/sepolicy/` si nécessaire et lancez `m $moduleName`.")
        appendLine()

        appendLine("### Option B — Test Rapide sans Recompiler (Module Magisk / KernelSU : `magisk_ksu_module/`)")
        appendLine("1. Compressez le contenu du dossier `magisk_ksu_module/` en fichier `.zip` (avec `module.prop` à la racine du ZIP).")
        appendLine("2. Flashez ce ZIP dans Magisk, KernelSU ou APatch, puis redémarrez.")
        appendLine("3. Si l'application utilise `sharedUserId=\"android.uid.system\"` et refuse de s'installer (signature OEM différente), vous devez soit désactiver la vérification de signature (Core Patch / LSPosed), soit utiliser l'Option A.")
        appendLine()

        appendLine("## 5. Dépannage Rapide (`adb logcat`)")
        appendLine("- **`Privileged permission not whitelisted`** : Ajoutez les permissions manquantes dans `privapp-permissions-$moduleName.xml`.")
        appendLine("- **`UnsatisfiedLinkError`** : Une `.so` listée dans `DT_NEEDED` manque dans `/$partitionSub/lib64/` ou `/$partitionSub/lib/`.")
        appendLine("- **`ClassNotFoundException` / `NoSuchMethodError`** : API OEM manquante sur la ROM cible (voir section APIs OEM ci-dessus ; portez le `.jar` OEM ou créez un shim).")
        appendLine("- **`INSTALL_FAILED_SHARED_USER_INCOMPATIBLE`** : Conflit de clé `sharedUserId` ; re-compilez avec `certificate: \"platform\"`.")
        appendLine("- **`avc: denied` (SELinux)** : Vérifiez `dmesg | grep avc` et appliquez les labels dans `sepolicy/${moduleName}.te`.")
    }

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes o"
        val kb = bytes / 1024.0
        if (kb < 1024) return String.format("%.1f Ko", kb)
        val mb = kb / 1024.0
        return String.format("%.2f Mo", mb)
    }
}
