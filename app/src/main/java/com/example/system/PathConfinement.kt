package com.example.system

import java.io.File

object PathConfinement {

    /**
     * Resolves [untrustedRelative] strictly inside [baseDir] using canonical path checks
     * to prevent Zip-Slip / path traversal via '..', leading slashes, or mixed separators.
     * Returns null if the resolved target escapes [baseDir].
     */
    fun resolveSafeChild(baseDir: File, untrustedRelative: String): File? {
        if (untrustedRelative.contains('\u0000')) return null
        val sanitized = untrustedRelative
            .replace('\\', '/')
            .trimStart('/')
        if (sanitized.isBlank()) return null

        return try {
            val baseCanonical = baseDir.canonicalFile
            val targetCanonical = File(baseCanonical, sanitized).canonicalFile
            val basePrefix = baseCanonical.path.let {
                if (it.endsWith(File.separator)) it else it + File.separator
            }
            if (targetCanonical.path.startsWith(basePrefix)) targetCanonical else null
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Validates a single directory name (e.g. for folder creation inside the popup manager).
     */
    fun isValidFolderName(name: String): Boolean {
        val trimmed = name.trim()
        return trimmed.isNotEmpty() &&
            trimmed != "." &&
            trimmed != ".." &&
            !trimmed.contains('/') &&
            !trimmed.contains('\\') &&
            !trimmed.contains('\u0000')
    }

    /**
     * Validates an absolute filesystem path for browsing/scanning.
     */
    fun isValidAbsolutePath(path: String): Boolean {
        if (!path.startsWith("/") || path.contains('\u0000')) return false
        val segments = path.split('/')
        return segments.none { it == ".." }
    }
}
