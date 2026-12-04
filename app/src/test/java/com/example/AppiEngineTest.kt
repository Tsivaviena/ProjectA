package com.example

import com.example.analyzer.AppAnalyserEngine
import com.example.analyzer.PartitionIndex
import com.example.debloat.XmlPatchResult
import com.example.debloat.XmlSmartPatcher
import com.example.extractor.AppExtractor
import com.example.model.AccessMode
import com.example.model.AppLocationType
import com.example.model.PartitionSource
import com.example.model.PartitionType
import com.example.model.ScannedApp
import com.example.parser.DexDisassembler
import com.example.parser.ElfInspector
import com.example.system.PartitionDetector
import com.example.system.PathConfinement
import com.example.system.SymlinkSafeFileGateway
import com.example.system.WalkNode
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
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

    @Test
    fun `dex disassembler detects oem apis and properties and services`() {
        val dexBytes = buildMinimalDex(
            strings = listOf(
                "Lcom/qualcomm/qti/HardwareBridge;",
                "Landroid/os/SystemProperties;",
                "com.qualcomm.qti.CameraPostProcService",
                "persist.vendor.camera.aux.packagelist",
                "liboemcam_jni.so"
            ),
            typeStringIndices = listOf(0, 1)
        )

        val res = DexDisassembler.inspect(dexBytes)
        assertTrue(res.isValidDex)
        assertTrue(res.detectedOemApis.contains("com.qualcomm.qti.HardwareBridge"))
        assertTrue(res.detectedOemApis.contains("android.os.SystemProperties"))
        assertTrue(res.detectedSystemProperties.contains("persist.vendor.camera.aux.packagelist"))
        assertTrue(res.detectedNativeLibs.contains("liboemcam_jni.so"))
        assertTrue(res.detectedServices.contains("com.qualcomm.qti.CameraPostProcService"))
    }

    @Test
    fun `app extractor exports verified non-empty apk plus aosp graft, magisk module, and porting guide`() = runTest {
        val partRoot = tempFolder.newFolder("product")
        val appDir = File(partRoot, "priv-app/OemCamera").apply { mkdirs() }
        val apkFile = File(appDir, "OemCamera.apk")

        val elf64 = ByteArray(64).apply {
            this[0] = 0x7F
            this[1] = 'E'.code.toByte()
            this[2] = 'L'.code.toByte()
            this[3] = 'F'.code.toByte()
            this[4] = 2
            this[5] = 1
            ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN).putShort(18, 0x00B7.toShort())
        }
        val dexBytes = buildMinimalDex(
            strings = listOf(
                "Lcom/qualcomm/qti/CamExtension;",
                "Landroid/os/SystemProperties;",
                "persist.vendor.cam.hal3",
                "libcam_algo.so"
            ),
            typeStringIndices = listOf(0, 1)
        )

        ZipOutputStream(FileOutputStream(apkFile)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("<manifest package=\"com.oem.camera\"/>".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(dexBytes)
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("lib/arm64-v8a/libcam_algo.so"))
            zos.write(elf64)
            zos.closeEntry()
        }

        val extLib = File(partRoot, "lib64/libext_algo.so").apply {
            parentFile?.mkdirs()
            writeBytes(elf64)
        }
        val extPerm = File(partRoot, "etc/permissions/privapp-permissions-oemcamera.xml").apply {
            parentFile?.mkdirs()
            writeText("<permissions><privapp-permissions package=\"com.oem.camera\"/></permissions>")
        }

        val scannedApp = ScannedApp(
            id = "app_1",
            sourceId = "src_1",
            partitionPath = partRoot.absolutePath,
            partitionType = PartitionType.PRODUCT,
            locationType = AppLocationType.PRIV_APP,
            appName = "OemCamera",
            packageName = "com.oem.camera",
            versionName = "2.1.0",
            versionCode = 210L,
            apkPath = apkFile.absolutePath,
            appDirPath = appDir.absolutePath,
            sharedUserId = "android.uid.system",
            sizeBytes = apkFile.length(),
            usesLibraries = emptyList(),
            usesOptionalLibraries = emptyList(),
            usesPermissions = listOf("android.permission.CAMERA", "android.permission.WRITE_SECURE_SETTINGS"),
            isSystemProtected = false,
            hasDex = true,
            abiDirs = listOf("arm64-v8a"),
            adjacentArtifacts = emptyList()
        )

        val index = PartitionIndex(
            sources = listOf(
                PartitionSource(
                    id = "src_1",
                    path = partRoot.absolutePath,
                    partitionType = PartitionType.PRODUCT,
                    detectionReason = "Test",
                    accessMode = AccessMode.DIRECT
                )
            ),
            apps = listOf(scannedApp),
            allFilesBySource = mapOf(
                "src_1" to listOf(
                    WalkNode(extLib.absolutePath, "lib64/libext_algo.so", extLib.name, extLib.length()),
                    WalkNode(extPerm.absolutePath, "etc/permissions/${extPerm.name}", extPerm.name, extPerm.length())
                )
            ),
            totalSkippedSymlinks = 0
        )

        val report = AppAnalyserEngine.analyze(
            app = scannedApp,
            index = index,
            rootGranted = false,
            tempDir = tempFolder.root
        )
        val outDir = tempFolder.newFolder("extract_target")
        val res = AppExtractor.extractToDirectory(
            workOutDir = outDir,
            tempDir = tempFolder.root,
            app = scannedApp,
            report = report,
            useRoot = false
        )

        assertTrue("Extraction failed: ${res.exceptionOrNull()?.stackTraceToString()}", res.isSuccess)
        val ok = res.getOrThrow()
        assertTrue(ok.apkSizeBytes > 0L)
        assertTrue(File(ok.apkFilePath).exists())
        assertTrue(File(outDir, "raw/apk_unpacked/classes.dex").exists())
        assertTrue(File(outDir, "aosp_source_graft/OemCamera/Android.bp").exists())
        assertTrue(File(outDir, "aosp_source_graft/device_mk_snippet.mk").exists())
        assertTrue(File(outDir, "magisk_ksu_module/module.prop").exists())
        assertTrue(File(outDir, "magisk_ksu_module/system/product/priv-app/OemCamera/OemCamera.apk").exists())
        assertTrue(File(outDir, "unpacked_quasi_source/ARCHITECTURE_LOGIQUE.md").exists())

        val guide = File(outDir, "IMPLEMENTATION_ET_PORTAGE_ROM.md").readText()
        assertTrue(guide.contains("com.qualcomm.qti.CamExtension"))
        assertTrue(guide.contains("android.uid.system"))
        assertTrue(guide.contains("Option A"))
        assertTrue(guide.contains("Option B"))
    }

    private fun buildMinimalDex(strings: List<String>, typeStringIndices: List<Int>): ByteArray {
        val stringData = ByteArrayOutputStream()
        val stringOffsets = IntArray(strings.size)
        val headerSize = 112
        val stringIdsOffset = headerSize
        val typeIdsOffset = stringIdsOffset + strings.size * 4
        val dataStart = typeIdsOffset + typeStringIndices.size * 4

        strings.forEachIndexed { i, str ->
            stringOffsets[i] = dataStart + stringData.size()
            val utf8 = str.toByteArray(Charsets.UTF_8)
            stringData.write(utf8.size)
            stringData.write(utf8)
            stringData.write(0)
        }

        val totalSize = dataStart + stringData.size()
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII))
        buf.putInt(32, totalSize)
        buf.putInt(36, headerSize)
        buf.putInt(40, 0x12345678)
        buf.putInt(56, strings.size)
        buf.putInt(60, stringIdsOffset)
        buf.putInt(64, typeStringIndices.size)
        buf.putInt(68, typeIdsOffset)

        strings.indices.forEach { i ->
            buf.putInt(stringIdsOffset + i * 4, stringOffsets[i])
        }
        typeStringIndices.forEachIndexed { idx, strIdx ->
            buf.putInt(typeIdsOffset + idx * 4, strIdx)
        }
        buf.position(dataStart)
        buf.put(stringData.toByteArray())
        return buf.array()
    }
}
