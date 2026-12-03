package com.example.debloat

import org.xml.sax.InputSource
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory

sealed interface XmlPatchResult {
    data class Patched(val content: String, val removedBlocksCount: Int) : XmlPatchResult
    data class Aborted(val reason: String) : XmlPatchResult
}

object XmlSmartPatcher {

    private val PROTECTED_ROOT_TAGS = setOf("permissions", "config", "manifest", "resources", "map")
    private val OPEN_TAG_REGEX = Regex("^<([A-Za-z0-9_.:-]+)(?:\\s|>|$)")

    fun removeMatchingBlocks(
        xmlContent: String,
        targetTokens: Set<String>
    ): XmlPatchResult {
        if (targetTokens.isEmpty() || xmlContent.isBlank()) {
            return XmlPatchResult.Aborted("Contenu XML ou jetons vides.")
        }
        if (!isValidXml(xmlContent)) {
            return XmlPatchResult.Aborted("Le fichier XML source est déjà malformé — ignoré par sécurité.")
        }

        val lines = xmlContent.lines()
        val outputLines = mutableListOf<String>()
        var i = 0
        var removedBlocks = 0

        while (i < lines.size) {
            val rawLine = lines[i]
            val trimmed = rawLine.trim()

            // Skip comments/declarations as-is
            if (trimmed.isEmpty() || trimmed.startsWith("<!--") || trimmed.startsWith("<?")) {
                outputLines.add(rawLine)
                i++
                continue
            }

            val tagMatch = OPEN_TAG_REGEX.find(trimmed)
            val tagName = tagMatch?.groupValues?.get(1)

            // Check if this line starts an element referencing one of the target tokens (and is not a protected root)
            val matchesToken = tagName != null &&
                tagName !in PROTECTED_ROOT_TAGS &&
                targetTokens.any { token -> token.isNotBlank() && trimmed.contains(token) }

            if (!matchesToken) {
                outputLines.add(rawLine)
                i++
                continue
            }

            // Determine where this tag closes (self-closing '/>', inline '</tag>', or multi-line '</tag>')
            val endIndex = findBlockEndLine(lines, i, tagName!!)
            if (endIndex < i) {
                // Ambiguous block boundary -> abort removing this block to preserve XML integrity
                outputLines.add(rawLine)
                i++
            } else {
                removedBlocks++
                i = endIndex + 1
            }
        }

        if (removedBlocks == 0) {
            return XmlPatchResult.Aborted("Aucun bloc XML complet n'a pu être isolé sans risque.")
        }

        val patched = outputLines.joinToString("\n")
        return if (isValidXml(patched)) {
            XmlPatchResult.Patched(patched, removedBlocks)
        } else {
            XmlPatchResult.Aborted("Validation XML post-patch échouée — fichier original conservé intact.")
        }
    }

    private fun findBlockEndLine(lines: List<String>, startIdx: Int, tagName: String): Int {
        val firstTrim = lines[startIdx].trim()
        // Case 1: Inline self-closing or inline open+close on the exact same line
        if (firstTrim.endsWith("/>") || firstTrim.contains("</$tagName>")) {
            return startIdx
        }

        // Case 2: Multi-line opening tag attributes before '>' or '/>'
        var idx = startIdx
        var headerClosed = firstTrim.contains(">")
        while (!headerClosed && idx + 1 < lines.size) {
            idx++
            val t = lines[idx].trim()
            if (t.endsWith("/>")) return idx
            if (t.contains(">")) {
                headerClosed = true
                if (t.contains("</$tagName>")) return idx
            }
        }
        if (!headerClosed) return -1

        // Case 3: Multi-line body until matching closing tag </tagName>
        var depth = 1
        while (idx + 1 < lines.size) {
            idx++
            val t = lines[idx].trim()
            if (t.startsWith("<!--")) continue
            val nestedOpen = Regex("<$tagName(?:\\s|>)").containsMatchIn(t) && !t.endsWith("/>") && !t.contains("</$tagName>")
            if (nestedOpen) depth++
            if (t.contains("</$tagName>")) {
                depth--
                if (depth <= 0) return idx
            }
        }
        return -1
    }

    fun isValidXml(xmlContent: String): Boolean {
        return try {
            val factory = DocumentBuilderFactory.newInstance().apply {
                isNamespaceAware = false
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                setFeature("http://xml.org/sax/features/external-general-entities", false)
                setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                isExpandEntityReferences = false
            }
            val builder = factory.newDocumentBuilder()
            builder.setErrorHandler(null)
            builder.parse(InputSource(StringReader(xmlContent)))
            true
        } catch (_: Exception) {
            false
        }
    }
}
