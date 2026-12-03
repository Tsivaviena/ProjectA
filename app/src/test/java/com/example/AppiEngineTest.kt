package com.example

import com.example.debloat.XmlPatchResult
import com.example.debloat.XmlSmartPatcher
import com.example.model.PartitionType
import com.example.parser.ElfInspector
import com.example.system.PartitionDetector
import com.example.system.PathConfinement
import com.example.system.SymlinkSafeFileGateway
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AppiEngineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `symlink safe walker ignores file and directory symlinks`() = runTest {
        val root = tempFolder.newFolder("unpacked_system")
        val realAppDir = File(root, "priv-app/MyCamera").apply { mkdirs() }
        val realApk = File(realAppDir, "MyCamera.apk").apply { writeText("apk") }

        val externalTarget = tempFolder.newFolder("external_secret")
        File(externalTarget, "Leaked.apk").writeText("should_not_appear")

        val symlinkApk = File(root, "app/LinkApp.apk").apply { parentFile?.mkdirs() }
        val symlinkDir = File(root, "vendor_link")

        Files.createSymbolicLink(symlinkApk.toPath(), realApk.toPath())
        Files.createSymbolicLink(symlinkDir.toPath(), externalTarget.toPath())

        val result = SymlinkSafeFileGateway.walkFilesNoSymlinks(
            rootPath = root.absolutePath,
            useRootFallback = false
        )

        assertEquals(1, result.files.size)
        assertEquals("MyCamera.apk", result.files.first().name)
        assertEquals(2, result.skippedSymlinks)
        assertFalse(result.files.any { it.name == "Leaked.apk" || it.name == "LinkApp.apk" })
    }

    @Test
    fun `partition detector identifies system, vendor, GSI root, and unpacked product`() = runTest {
        val gsiRoot = tempFolder.newFolder("gsi")
        File(gsiRoot, "system").mkdirs()
        File(gsiRoot, "vendor").mkdirs()
        File(gsiRoot, "product").mkdirs()
        val gsiDetection = PartitionDetector.detect(gsiRoot.absolutePath, useRootFallback = false)
        assertEquals(PartitionType.GSI_ROOT, gsiDetection.type)

        val vendorDir = tempFolder.newFolder("vendor")
        File(vendorDir, "build.prop").writeText("ro.vendor.build.fingerprint=google/generic\n")
        val vendorDetection = PartitionDetector.detect(vendorDir.absolutePath, useRootFallback = false)
        assertEquals(PartitionType.VENDOR, vendorDetection.type)

        val erofsProduct = File(tempFolder.root, "data/local/UnpackerSystem/erofs/product").apply { mkdirs() }
        File(erofsProduct, "etc").mkdirs()
        File(erofsProduct, "etc/build.prop").writeText("ro.product.build.fingerprint=google/product\n")
        val productDetection = PartitionDetector.detect(erofsProduct.absolutePath, useRootFallback = false)
        assertEquals(PartitionType.PRODUCT, productDetection.type)
    }

    @Test
    fun `unpackZipToDirectory unpacks all valid entries and blocks zip slip`() = runTest {
        val zipFile = File(tempFolder.root, "sample.apk")
        ZipOutputStream(FileOutputStream(zipFile)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("<manifest/>".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/xml/provider_paths.xml"))
            zos.write("<paths/>".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("../../outside_evil.txt"))
            zos.write("blocked".toByteArray())
            zos.closeEntry()
        }

        val outDir = tempFolder.newFolder("apk_unpacked")
        val unpackedCount = SymlinkSafeFileGateway.unpackZipToDirectory(
            archivePath = zipFile.absolutePath,
            destDir = outDir,
            useRootFallback = false,
            tempDir = tempFolder.root
        )

        assertEquals(2, unpackedCount)
        assertTrue(File(outDir, "AndroidManifest.xml").exists())
        assertTrue(File(outDir, "res/xml/provider_paths.xml").exists())
        assertFalse(File(tempFolder.root, "outside_evil.txt").exists())
    }

    @Test
    fun `elf inspector identifies valid elf64 header`() {
        val bytes = ByteArray(64)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // 64-bit
        bytes[5] = 1 // little endian
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putShort(18, 0x00B7.toShort()) // AArch64

        val res = ElfInspector.inspect(bytes, "libtest.so")
        assertTrue(res.isValidElf)
        assertTrue(res.is64Bit)
        assertTrue(res.arch.contains("arm64-v8a"))
    }

    @Test
    fun `xml smart patcher removes multiline block cleanly and keeps valid xml`() {
        val xml = """
            <?xml version="1.0" encoding="utf-8"?>
            <permissions>
                <privapp-permissions package="com.example.keep">
                    <permission name="android.permission.CAMERA"/>
                </privapp-permissions>
                <privapp-permissions package="com.example.bloat">
                    <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE"/>
                    <permission name="android.permission.WRITE_SECURE_SETTINGS"/>
                </privapp-permissions>
                <allow-in-power-save package="com.example.bloat"/>
            </permissions>
        """.trimIndent()

        val result = XmlSmartPatcher.removeMatchingBlocks(xml, setOf("com.example.bloat"))
        assertTrue(result is XmlPatchResult.Patched)
        val patched = result as XmlPatchResult.Patched
        assertEquals(2, patched.removedBlocksCount)
        assertTrue(XmlSmartPatcher.isValidXml(patched.content))
        assertTrue(patched.content.contains("com.example.keep"))
        assertFalse(patched.content.contains("com.example.bloat"))
    }

    @Test
    fun `xml smart patcher aborts on malformed xml or unclosed blocks`() {
        val malformed = """
            <permissions>
                <privapp-permissions package="com.example.bloat">
                    <permission name="android.permission.CAMERA"/>
            </permissions>
        """.trimIndent()

        val result = XmlSmartPatcher.removeMatchingBlocks(malformed, setOf("com.example.bloat"))
        assertTrue(result is XmlPatchResult.Aborted)
    }

    @Test
    fun `path confinement blocks zip slip and traversal attempts`() {
        val baseDir = tempFolder.newFolder("extract_base")

        assertNull(PathConfinement.resolveSafeChild(baseDir, "../etc/passwd"))
        assertNull(PathConfinement.resolveSafeChild(baseDir, "classes/../../outside.txt"))
        assertNull(PathConfinement.resolveSafeChild(baseDir, "bad\u0000name.txt"))
        assertNull(PathConfinement.resolveSafeChild(baseDir, "///"))

        val validNested = PathConfinement.resolveSafeChild(baseDir, "/lib/arm64-v8a/libfoo.so")
        assertNotNull(validNested)
        assertTrue(validNested!!.canonicalPath.startsWith(baseDir.canonicalPath))

        assertFalse(PathConfinement.isValidFolderName(".."))
        assertFalse(PathConfinement.isValidFolderName("sub/dir"))
        assertTrue(PathConfinement.isValidFolderName("custom_rom_dump"))

        assertFalse(PathConfinement.isValidAbsolutePath("relative/path"))
        assertFalse(PathConfinement.isValidAbsolutePath("/data/../etc"))
        assertTrue(PathConfinement.isValidAbsolutePath("/data/local/tmp"))
    }
}
