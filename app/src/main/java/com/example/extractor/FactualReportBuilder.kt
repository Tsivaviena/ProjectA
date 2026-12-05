package com.example.extractor

import com.example.model.AppAnalysisReport
import com.example.model.ScannedApp
import com.example.parser.DexFullDumpStats
import com.example.parser.NativeLibDisasmReport

object FactualReportBuilder {

    fun build(
        app: ScannedApp,
        report: AppAnalysisReport,
        apkFileName: String,
        apkSizeBytes: Long,
        dexStats: DexFullDumpStats,
        decodedResXmlCount: Int,
        arscEntriesCount: Int,
        nativeDisasmReports: List<NativeLibDisasmReport>,
        frameworkBundle: FrameworkResolutionBundle,
        diagnostics: List<String>,
        metaInfSummary: List<String>
    ): String = buildString {
        val moduleName = RomPortingGuideBuilder.computeModuleName(app)
        val partitionSub = RomPortingGuideBuilder.resolvePartitionSub(app.partitionType)
        val privOrApp = RomPortingGuideBuilder.resolvePrivOrAppDir(app)

        appendLine("# RAPPORT FACTUEL COMPLET — PORTAGE, REVERSE ENGINEERING & RECONSTRUCTION")
        appendLine("# Cible : ${app.appName} (${app.packageName})")
        appendLine()
        appendLine("## 1. IDENTITÉ BINAIRE & SIGNATURES")
        appendLine("- Package ID          : ${app.packageName}")
        appendLine("- Libellé / Nom       : ${app.appName}")
        appendLine("- Fichier APK extrait : $apkFileName ($apkSizeBytes octets)")
        appendLine("- Version             : ${app.versionName} (versionCode=${app.versionCode})")
        appendLine("- SDK (min / target)  : ${report.minSdkVersion ?: "?"} / ${report.targetSdkVersion ?: "?"}")
        appendLine("- Partition source    : ${app.partitionType.label} (${app.locationType.label})")
        appendLine("- Emplacement source  : ${app.apkPath}")
        appendLine("- SharedUserId        : ${app.sharedUserId ?: "AUCUN"}")
        appendLine("- Bytecode DEX inclus : ${app.hasDex} (fichiers adjacent: ${app.adjacentArtifacts.size})")
        if (app.adjacentArtifacts.isNotEmpty()) {
            app.adjacentArtifacts.forEach { appendLine("  * Artefact adjacent : $it") }
        }
        if (metaInfSummary.isNotEmpty()) {
            appendLine("- Entrées META-INF / Certificats :")
            metaInfSummary.forEach { appendLine("  * $it") }
        }
        appendLine()

        appendLine("## 2. BRIQUES DU MANIFEST & CAPACITÉS SYSTÈME")
        appendLine("- Activities (${report.activities.size}) :")
        report.activities.forEach { appendLine("  * $it") }
        appendLine("- Services (${report.services.size}) :")
        report.services.forEach { appendLine("  * $it") }
        appendLine("- BroadcastReceivers (${report.receivers.size}) :")
        report.receivers.forEach { appendLine("  * $it") }
        appendLine("- ContentProviders (${report.providers.size}) :")
        report.providers.forEach { appendLine("  * $it") }
        if (report.dexAuthorities.isNotEmpty()) {
            appendLine("- Authorities / URIs déclarées ou appelées :")
            report.dexAuthorities.forEach { appendLine("  * $it") }
        }
        appendLine("- Permissions demandées (${report.requestedPermissions.size}) :")
        report.requestedPermissions.forEach { appendLine("  * $it") }
        if (report.declaredPermissions.isNotEmpty()) {
            appendLine("- Permissions custom déclarées (${report.declaredPermissions.size}) :")
            report.declaredPermissions.forEach { appendLine("  * $it") }
        }
        if (report.usesFeatures.isNotEmpty()) {
            appendLine("- Features matérielles (uses-feature) :")
            report.usesFeatures.forEach { appendLine("  * $it") }
        }
        if (report.metaData.isNotEmpty()) {
            appendLine("- Métadonnées Manifest (<meta-data>) :")
            report.metaData.forEach { (k, v) -> appendLine("  * $k = $v") }
        }
        if (report.dexIntentActions.isNotEmpty()) {
            appendLine("- Actions Intent / Broadcast (${report.dexIntentActions.size}) :")
            report.dexIntentActions.forEach { appendLine("  * $it") }
        }
        appendLine()

        appendLine("## 3. ARBORESCENCE SOURCE DÉCOMPILÉE (source_tree/)")
        appendLine("- Fichiers XML ressources décodés (AXML -> XML lisible) : $decodedResXmlCount")
        appendLine("- Entrées décodées dans resources.arsc                 : $arscEntriesCount (source_tree/res/values/)")
        appendLine("- Fichiers DEX décompilés sans filtre                   : ${dexStats.dexFilesProcessed}")
        appendLine("- Classes totales mises à plat (.java + .smali)         : ${dexStats.totalClassesDecompiled}")
        appendLine("- Méthodes totales extraites                            : ${dexStats.totalMethodsCount}")
        appendLine("- Champs totaux extraits                                : ${dexStats.totalFieldsCount}")
        if (dexStats.packageClassCounts.isNotEmpty()) {
            appendLine("- Répartition des classes par package :")
            dexStats.packageClassCounts.entries.sortedByDescending { it.value }.forEach { (pkg, cnt) ->
                appendLine("  * $pkg : $cnt classe(s)")
            }
        }
        if (dexStats.aidlAndBinderClasses.isNotEmpty()) {
            appendLine("- Interfaces AIDL / Binder (${dexStats.aidlAndBinderClasses.size}) :")
            dexStats.aidlAndBinderClasses.forEach { appendLine("  * $it") }
        }
        if (dexStats.reflectionHints.isNotEmpty()) {
            appendLine("- Appels par réflexion (Class.forName / getMethod) :")
            dexStats.reflectionHints.forEach { appendLine("  * $it") }
        }
        if (dexStats.urlsAndEndpoints.isNotEmpty()) {
            appendLine("- Endpoints / URIs détectés dans le bytecode :")
            dexStats.urlsAndEndpoints.forEach { appendLine("  * $it") }
        }
        appendLine()

        appendLine("## 4. INTERACTIONS OS, PROPRIÉTÉS, SETTINGS & JNI")
        val allSysProps = (report.dexSystemProperties + dexStats.systemProperties).distinct()
        appendLine("- SystemProperties lues/écrites (${allSysProps.size}) :")
        allSysProps.forEach { appendLine("  * $it") }
        val allServices = (report.dexServices + dexStats.serviceBindings).distinct()
        appendLine("- Services Binder / ServiceManager (${allServices.size}) :")
        allServices.forEach { appendLine("  * $it") }
        val allSettings = (report.settingsKeys + dexStats.settingsKeys).distinct()
        appendLine("- Clés Android Settings (${allSettings.size}) :")
        allSettings.forEach { appendLine("  * $it") }
        val allNativeMethods = (report.dexNativeMethods + dexStats.nativeMethods).distinct()
        appendLine("- Méthodes Java 'native' -> ponts JNI (${allNativeMethods.size}) :")
        allNativeMethods.forEach { appendLine("  * $it") }
        appendLine()

        appendLine("## 5. DÉPENDANCES FRAMEWORK, OEM APIs & JARS (framework_deps/)")
        appendLine("- JARs framework inspectés sur les partitions : ${frameworkBundle.scannedJarsCount}")
        appendLine("- framework-res.apk localisé                 : ${frameworkBundle.frameworkResApkPath ?: "Non trouvé"}")
        appendLine("- Classes externes corrélées dans JARs OEM/AOSP : ${frameworkBundle.correlations.size}")
        frameworkBundle.correlations.groupBy { it.jarPath }.forEach { (jar, hits) ->
            appendLine("  * [$jar] (${hits.size} classes) -> ex: ${hits.take(10).joinToString(", ") { it.className }}")
        }
        val allOemApis = (report.oemFrameworkApis + dexStats.oemApis).distinct()
        appendLine("- APIs OEM / @hide / HAL totales référencées (${allOemApis.size}) :")
        allOemApis.forEach { appendLine("  * $it") }
        if (frameworkBundle.unresolvedOemApis.isNotEmpty()) {
            appendLine("- APIs OEM non trouvées localement (${frameworkBundle.unresolvedOemApis.size}) :")
            frameworkBundle.unresolvedOemApis.forEach { appendLine("  * $it") }
        }
        appendLine()

        appendLine("## 6. DÉSASSEMBLAGE COMPLET DES BIBLIOTHÈQUES NATIVES .so (native_disasm/)")
        appendLine("- Total de bibliothèques .so désassemblées sans exception : ${nativeDisasmReports.size}")
        nativeDisasmReports.forEach { lib ->
            appendLine()
            appendLine("### ${lib.name} (${lib.abi})")
            appendLine("- Source              : ${lib.sourcePath}")
            appendLine("- DT_SONAME           : ${lib.soname ?: "aucun"}")
            appendLine("- DT_NEEDED           : ${lib.dtNeeded.joinToString(", ").ifEmpty { "aucune" }}")
            appendLine("- Exports / Imports   : ${lib.exportedSymbolsCount} export(s) / ${lib.importedSymbolsCount} import(s)")
            appendLine("- Chaînes .rodata     : ${lib.rodataStringsCount}")
            appendLine("- Instructions ASM    : ${lib.instructionsDecodedCount}")
            appendLine("- Fichiers générés    : ${lib.asmOutputRelPath} | ${lib.pseudoCOutputRelPath}")
            if (lib.jniSymbols.isNotEmpty()) {
                appendLine("- Symboles JNI exacts : ${lib.jniSymbols.joinToString(", ")}")
            }
            if (lib.keyStringsSample.isNotEmpty()) {
                appendLine("- Chaînes clés .rodata:")
                lib.keyStringsSample.forEach { appendLine("  * \"$it\"") }
            }
            if (lib.errorNote != null) {
                appendLine("- Note désassemblage  : ${lib.errorNote}")
            }
        }
        appendLine()

        appendLine("## 7. CONFIGURATIONS ROM, SELINUX, INIT.RC & PROPRIÉTÉS (${report.configLineMatches.size} lignes)")
        if (report.configLineMatches.isEmpty()) {
            appendLine("- Aucune référence trouvée dans les fichiers texte scannés.")
        } else {
            report.configLineMatches.forEach { m ->
                appendLine("- [${m.category}] ${m.filePath}:${m.lineNumber} -> ${m.lineContent}")
            }
        }
        appendLine()

        appendLine("## 8. INSTRUCTIONS FACTUELLES POUR PORTAGE, REVERSE & RECONSTRUCTION")
        appendLine("- Cible ROM recommandée       : /$partitionSub/$privOrApp/$moduleName/")
        appendLine("- Kit AOSP prêt à compiler    : aosp_source_graft/$moduleName/Android.bp + aosp_source_graft/device_mk_snippet.mk")
        appendLine("- Module Magisk / KernelSU    : magisk_ksu_module/ (compresser le contenu en .zip avec module.prop à la racine)")
        appendLine("- Arborescence mise à plat    : source_tree/src/ (Pseudo-Java) + source_tree/smali/ (Dalvik) + source_tree/res/ (XML + values)")
        if (report.portReadinessWarnings.isNotEmpty()) {
            appendLine("- Points bloquants / prérequis vérifiés :")
            report.portReadinessWarnings.forEach { appendLine("  * $it") }
        }
        appendLine()
        appendLine("## 9. JOURNAL DES DIAGNOSTICS D'EXTRACTION (${diagnostics.size})")
        if (diagnostics.isEmpty()) {
            appendLine("- 0 erreur rencontrée : toutes les briques ont été extraites et désassemblées avec succès.")
        } else {
            diagnostics.forEach { appendLine("- [DIAGNOSTIC] $it") }
        }
    }
}
