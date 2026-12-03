package com.example.system

import com.example.model.PartitionType

data class PartitionDetectionResult(
    val type: PartitionType,
    val reason: String
)

object PartitionDetector {

    suspend fun detect(path: String, useRootFallback: Boolean): PartitionDetectionResult {
        val entries = SymlinkSafeFileGateway.listDirectory(path, useRootFallback)
        val childNames = entries.filter { !it.isSymlink }.map { it.name.lowercase() }.toSet()
        val normalized = path.trimEnd('/').lowercase()
        val leafName = normalized.substringAfterLast('/')

        // 1. Check /data/local explicitly
        if (normalized == "/data/local" || normalized.startsWith("/data/local/")) {
            val hasPartitionLayout = ("app" in childNames || "priv-app" in childNames) &&
                ("build.prop" in childNames || "framework" in childNames)
            if (!hasPartitionLayout && !("system" in childNames && "vendor" in childNames)) {
                return PartitionDetectionResult(
                    type = PartitionType.DATA_LOCAL,
                    reason = "Répertoire interne /data/local détecté"
                )
            }
        }

        // 2. Check APEX module structure
        if ("apex_manifest.pb" in childNames || "apex_manifest.json" in childNames || leafName.contains("apex")) {
            return PartitionDetectionResult(
                type = PartitionType.APEX,
                reason = "Manifeste APEX (apex_manifest) ou dossier APEX détecté"
            )
        }

        // 3. Check unpacked full GSI / multi-partition root
        val partitionSubdirs = listOf("system", "vendor", "product", "system_ext", "odm")
            .count { it in childNames }
        if (partitionSubdirs >= 2 || ("system" in childNames && "init.rc" in childNames)) {
            return PartitionDetectionResult(
                type = PartitionType.GSI_ROOT,
                reason = "Racine GSI / ROM déballée multi-partitions ($partitionSubdirs partitions)"
            )
        }

        // 4. Inspect build.prop markers across standard locations (without following symlinks)
        val propCandidates = listOf(
            "$path/build.prop",
            "$path/etc/build.prop",
            "$path/system/build.prop"
        )
        for (propPath in propCandidates) {
            val lines = SymlinkSafeFileGateway.readTextLines(propPath, useRootFallback, maxBytes = 128 * 1024)
            if (lines.isNotEmpty()) {
                val joined = lines.joinToString("\n").lowercase()
                when {
                    "ro.vendor.build" in joined || "ro.product.vendor" in joined ->
                        return PartitionDetectionResult(
                            type = PartitionType.VENDOR,
                            reason = "Marqueurs ro.vendor.build dans ${propPath.substringAfterLast('/')}"
                        )
                    "ro.product.build" in joined ->
                        return PartitionDetectionResult(
                            type = PartitionType.PRODUCT,
                            reason = "Marqueurs ro.product.build dans etc/build.prop"
                        )
                    "ro.system_ext.build" in joined ->
                        return PartitionDetectionResult(
                            type = PartitionType.SYSTEM_EXT,
                            reason = "Marqueurs ro.system_ext.build dans etc/build.prop"
                        )
                    "ro.odm.build" in joined ->
                        return PartitionDetectionResult(
                            type = PartitionType.ODM,
                            reason = "Marqueurs ro.odm.build dans etc/build.prop"
                        )
                    "ro.system.build" in joined || "ro.build.version.release" in joined ->
                        return PartitionDetectionResult(
                            type = PartitionType.SYSTEM,
                            reason = "Propriétés AOSP système détectées dans build.prop"
                        )
                }
            }
        }

        // 5. Structural heuristics when build.prop is absent
        return when {
            leafName == "vendor" || ("vintf" in childNames && "overlay" in childNames) ->
                PartitionDetectionResult(
                    type = PartitionType.VENDOR,
                    reason = "Structure Vendor détectée (vintf/overlay/nom de dossier)"
                )
            leafName == "product" ->
                PartitionDetectionResult(
                    type = PartitionType.PRODUCT,
                    reason = "Dossier nommé product détecté"
                )
            leafName == "system_ext" ->
                PartitionDetectionResult(
                    type = PartitionType.SYSTEM_EXT,
                    reason = "Dossier nommé system_ext détecté"
                )
            leafName == "odm" ->
                PartitionDetectionResult(
                    type = PartitionType.ODM,
                    reason = "Dossier nommé odm détecté"
                )
            leafName == "system" || ("framework" in childNames && ("app" in childNames || "priv-app" in childNames)) ->
                PartitionDetectionResult(
                    type = PartitionType.SYSTEM,
                    reason = "Arborescence System détectée (framework/app/priv-app)"
                )
            normalized.startsWith("/data/local") ->
                PartitionDetectionResult(
                    type = PartitionType.DATA_LOCAL,
                    reason = "Chemin situé dans /data/local"
                )
            else ->
                PartitionDetectionResult(
                    type = PartitionType.CUSTOM,
                    reason = "Partition ou dossier ROM personnalisé (${childNames.size} entrées)"
                )
        }
    }
}
