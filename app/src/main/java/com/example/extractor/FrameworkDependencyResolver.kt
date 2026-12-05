package com.example.extractor

import com.example.analyzer.PartitionIndex
import com.example.model.AppAnalysisReport
import com.example.system.PathConfinement
import com.example.system.SymlinkSafeFileGateway
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class FrameworkClassCorrelation(
    val className: String,
    val jarPath: String,
    val jarName: String
)

data class FrameworkResolutionBundle(
    val scannedJarsCount: Int,
    val frameworkResApkPath: String?,
    val copiedFrameworkFiles: List<Pair<String, File>>,
    val correlations: List<FrameworkClassCorrelation>,
    val unresolvedOemApis: List<String>,
    val diagnostics: List<String>
) {
    fun buildSummaryMarkdown(): String = buildString {
        appendLine("# Corrélation Dépendances Framework & JARs (${correlations.size} classes corrélées)")
        appendLine("- JARs/APK framework inspectés sur les partitions : $scannedJarsCount")
        appendLine("- framework-res.apk détecté : ${frameworkResApkPath ?: "non détecté"}")
        appendLine("- Fichiers framework copiés dans framework_deps/ : ${copiedFrameworkFiles.size}")
        appendLine()
        if (correlations.isNotEmpty()) {
            appendLine("## Classes externes / OEM / @hide localisées dans la ROM")
            correlations.groupBy { it.jarPath }.forEach { (jar, list) ->
                appendLine("\n### `$jar` (${list.size} classes utilisées)")
                list.take(200).forEach { appendLine("- `${it.className}`") }
            }
        }
        if (unresolvedOemApis.isNotEmpty()) {
            appendLine("\n## APIs OEM/système non trouvées localement (bootclasspath distant ou stub)")
            unresolvedOemApis.forEach { appendLine("- `$it`") }
        }
        if (diagnostics.isNotEmpty()) {
            appendLine("\n## Diagnostics d'accès framework")
            diagnostics.forEach { appendLine("- $it") }
        }
    }
}

object FrameworkDependencyResolver {

    suspend fun resolveAndCopy(
        index: PartitionIndex,
        report: AppAnalysisReport,
        externalTypes: Set<String>,
        frameworkOutDir: File,
        tempDir: File,
        useRoot: Boolean
    ): FrameworkResolutionBundle {
        frameworkOutDir.mkdirs()
        val diagnostics = mutableListOf<String>()
        val copiedFiles = mutableListOf<Pair<String, File>>()
        val allWalkNodes = index.allFilesBySource.values.flatten()

        // Filter out standard public JDK / Kotlin / AndroidX packages when correlating OEM/framework classes
        val targetsToMatch = externalTypes.filter { t ->
            !t.startsWith("java.") &&
                !t.startsWith("javax.") &&
                !t.startsWith("kotlin.") &&
                !t.startsWith("kotlinx.") &&
                !t.startsWith("androidx.") &&
                !t.startsWith("dalvik.")
        }.toSet()

        val jarNodes = allWalkNodes.filter { node ->
            node.name.endsWith(".jar", ignoreCase = true) ||
                node.name.equals("framework-res.apk", ignoreCase = true)
        }.distinctBy { it.absolutePath }

        val frameworkResNode = jarNodes.firstOrNull { it.name.equals("framework-res.apk", ignoreCase = true) }
        if (frameworkResNode != null) {
            val dest = PathConfinement.resolveSafeChild(frameworkOutDir, frameworkResNode.name)
            if (dest != null) {
                val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(frameworkResNode.absolutePath, dest, useRoot)
                if (ok) copiedFiles.add("framework-res" to dest)
                else diagnostics.add("Copie framework-res.apk échouée (${frameworkResNode.absolutePath}): ${err ?: "inconnue"}")
            }
        }

        val correlations = mutableListOf<FrameworkClassCorrelation>()
        val matchedJarPaths = linkedSetOf<String>()
        val resolvedClassSet = HashSet<String>()

        // Prioritize declared uses-library jars and core framework jars first
        val declaredJarNames = report.jarDependencies.mapNotNull { it.pathOnPartition }.toSet()
        val prioritizedJars = jarNodes
            .filter { it.name.endsWith(".jar", ignoreCase = true) }
            .sortedBy { node ->
                when {
                    node.absolutePath in declaredJarNames -> 0
                    "framework" in node.name.lowercase() || "services" in node.name.lowercase() -> 1
                    else -> 2
                }
            }
            .take(120)

        var scannedJars = 0
        for (jarNode in prioritizedJars) {
            scannedJars++
            var jarMatched = jarNode.absolutePath in declaredJarNames
            val scanOk = SymlinkSafeFileGateway.streamZipEntries(
                archivePath = jarNode.absolutePath,
                useRootFallback = useRoot,
                tempDir = tempDir,
                requireCentralDirectory = false,
                shouldReadContent = { name -> name.startsWith("classes") && name.endsWith(".dex") },
                onEntry = { entryName, bytes ->
                    if (bytes != null && entryName.startsWith("classes") && entryName.endsWith(".dex")) {
                        val defined = extractDexDefinedClasses(bytes)
                        for (cls in defined) {
                            if (cls in targetsToMatch) {
                                correlations.add(
                                    FrameworkClassCorrelation(
                                        className = cls,
                                        jarPath = jarNode.absolutePath,
                                        jarName = jarNode.name
                                    )
                                )
                                resolvedClassSet.add(cls)
                                jarMatched = true
                            }
                        }
                    } else if (entryName.endsWith(".class")) {
                        val cls = entryName.removeSuffix(".class").replace('/', '.')
                        if (cls in targetsToMatch) {
                            correlations.add(
                                FrameworkClassCorrelation(
                                    className = cls,
                                    jarPath = jarNode.absolutePath,
                                    jarName = jarNode.name
                                )
                            )
                            resolvedClassSet.add(cls)
                            jarMatched = true
                        }
                    }
                }
            )
            if (!scanOk) {
                diagnostics.add("Inspection JAR impossible : ${jarNode.absolutePath}")
            }
            if (jarMatched && matchedJarPaths.add(jarNode.absolutePath)) {
                val safeName = jarNode.name.replace(Regex("[^A-Za-z0-9._-]"), "_")
                val dest = PathConfinement.resolveSafeChild(frameworkOutDir, safeName)
                if (dest != null) {
                    val (ok, err) = SymlinkSafeFileGateway.copyFileToWithDiagnostic(jarNode.absolutePath, dest, useRoot)
                    if (ok) copiedFiles.add(jarNode.name to dest)
                    else diagnostics.add("Copie JAR échouée (${jarNode.absolutePath}): ${err ?: "inconnue"}")
                }
            }
        }

        val unresolvedOem = report.oemFrameworkApis.filterNot { it in resolvedClassSet }

        return FrameworkResolutionBundle(
            scannedJarsCount = scannedJars,
            frameworkResApkPath = frameworkResNode?.absolutePath,
            copiedFrameworkFiles = copiedFiles,
            correlations = correlations.distinctBy { "${it.className}@${it.jarPath}" },
            unresolvedOemApis = unresolvedOem,
            diagnostics = diagnostics
        )
    }

    private fun extractDexDefinedClasses(bytes: ByteArray): Set<String> {
        if (bytes.size < 112 || bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() || bytes[3] != '\n'.code.toByte()
        ) return emptySet()

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56).coerceIn(0, 300_000)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64).coerceIn(0, 150_000)
        val typeIdsOff = buf.getInt(68)
        val classDefsSize = buf.getInt(96).coerceIn(0, 150_000)
        val classDefsOff = buf.getInt(100)

        val out = HashSet<String>(classDefsSize)
        for (i in 0 until classDefsSize) {
            val cOff = classDefsOff + i * 32
            if (cOff + 4 > bytes.size) break
            val typeIdx = buf.getInt(cOff)
            if (typeIdx !in 0 until typeIdsSize) continue
            val tOff = typeIdsOff + typeIdx * 4
            if (tOff + 4 > bytes.size) continue
            val strIdx = buf.getInt(tOff)
            if (strIdx !in 0 until stringIdsSize) continue
            val sIdOff = stringIdsOff + strIdx * 4
            if (sIdOff + 4 > bytes.size) continue
            val dataOff = buf.getInt(sIdOff)
            val raw = readMutf8(bytes, dataOff)
            if (raw.startsWith("L") && raw.endsWith(";")) {
                out.add(raw.substring(1, raw.length - 1).replace('/', '.'))
            }
        }
        return out
    }

    private fun readMutf8(bytes: ByteArray, dataOffset: Int): String {
        if (dataOffset <= 0 || dataOffset >= bytes.size) return ""
        var pos = dataOffset
        var shift = 0
        while (pos < bytes.size && shift < 35) {
            val b = bytes[pos++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
            shift += 7
        }
        val start = pos
        var end = start
        while (end < bytes.size && bytes[end] != 0.toByte() && (end - start) < 1024) end++
        return String(bytes, start, (end - start).coerceAtLeast(0), Charsets.UTF_8)
    }
}
