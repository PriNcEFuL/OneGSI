package com.fahadali.oneos.core.patch

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import com.fahadali.oneos.core.model.Hashes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PatchEngineTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun fakeExt4(size: Int = 8192): ByteArray {
        val data = ByteArray(size)
        for (i in 0 until size) data[i] = ((i * 31) and 0xFF).toByte()
        // ext4 magic 0xEF53 little-endian at offset 1080
        data[1080] = 0x53.toByte()
        data[1081] = 0xEF.toByte()
        return data
    }

    private fun fakeErofs(size: Int = 8192): ByteArray {
        val data = ByteArray(size)
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(1024, 0xE0F5E1E2.toInt())
        return data
    }

    private fun buildSparse(raw: ByteArray, blockSize: Int = 4096): ByteArray {
        require(raw.size % blockSize == 0)
        val totalBlocks = raw.size / blockSize
        val out = ByteArrayOutputStream()
        fun writeHdr(bytes: ByteArray) = out.write(bytes)

        val fhdr = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0xED26FF3A.toInt())
            putShort(1) // major
            putShort(0) // minor
            putShort(28) // file hdr size
            putShort(12) // chunk hdr size
            putInt(blockSize)
            putInt(totalBlocks + 2) // 1 RAW + 1 FILL + 1 DONT_CARE
            putInt(4) // RAW, FILL, DONT_CARE, CRC32
            putInt(0)
        }
        writeHdr(fhdr.array())

        // RAW chunk (first block)
        val rawHdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xCAC1.toShort())
            putShort(0)
            putInt(1)
            putInt(12 + blockSize)
        }
        out.write(rawHdr.array())
        out.write(raw, 0, blockSize)

        // CRC32 chunk (0 blocks)
        val crcHdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xCAC4.toShort())
            putShort(0)
            putInt(0)
            putInt(16)
        }
        out.write(crcHdr.array())
        out.write(byteArrayOf(0x11, 0x22, 0x33, 0x44))

        // FILL chunk (1 block of 0xAA 0xBB 0xCC 0xDD)
        val fillHdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xCAC2.toShort())
            putShort(0)
            putInt(1)
            putInt(16)
        }
        out.write(fillHdr.array())
        out.write(byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte()))

        // DONT_CARE chunk (1 block of zeros)
        val dcHdr = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0xCAC3.toShort())
            putShort(0)
            putInt(1)
            putInt(12)
        }
        out.write(dcHdr.array())
        return out.toByteArray()
    }

    @Test
    fun unpackerHandlesRawExt4ErofsGzXzZipAndSparse() {
        val ext4 = fakeExt4(8192)
        val ext4Sha = Hashes.sha256(ext4)

        // Raw ext4
        val outRaw = ByteArrayOutputStream()
        val rRaw = GsiArchiveUnpacker.unpack(ByteArrayInputStream(ext4), "system.img", outRaw)
        assertEquals("ext4", rRaw.fsType)
        assertEquals(ext4Sha, rRaw.rawSha256)
        assertArrayEquals(ext4, outRaw.toByteArray())

        // Raw EROFS
        val erofs = fakeErofs(8192)
        val outErofs = ByteArrayOutputStream()
        val rErofs = GsiArchiveUnpacker.unpack(ByteArrayInputStream(erofs), "system.img", outErofs)
        assertEquals("erofs", rErofs.fsType)
        assertArrayEquals(erofs, outErofs.toByteArray())

        // .img.gz
        val gzBytes = ByteArrayOutputStream().also { baos ->
            GZIPOutputStream(baos).use { it.write(ext4) }
        }.toByteArray()
        val outGz = ByteArrayOutputStream()
        val rGz = GsiArchiveUnpacker.unpack(ByteArrayInputStream(gzBytes), "system.img.gz", outGz)
        assertEquals(ext4Sha, rGz.rawSha256)
        assertTrue("gzip" in rGz.layers)

        // .img.xz
        val xzBytes = ByteArrayOutputStream().also { baos ->
            XZOutputStream(baos, LZMA2Options(1)).use { it.write(erofs) }
        }.toByteArray()
        val outXz = ByteArrayOutputStream()
        val rXz = GsiArchiveUnpacker.unpack(ByteArrayInputStream(xzBytes), "system.img.xz", outXz)
        assertEquals("erofs", rXz.fsType)
        assertEquals(Hashes.sha256(erofs), rXz.rawSha256)
        assertTrue("xz" in rXz.layers)

        // .zip containing system.img
        val zipBytes = ByteArrayOutputStream().also { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("boot.img"))
                zos.write("ANDROID!".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("images/system.img"))
                zos.write(ext4)
                zos.closeEntry()
            }
        }.toByteArray()
        val outZip = ByteArrayOutputStream()
        val rZip = GsiArchiveUnpacker.unpack(ByteArrayInputStream(zipBytes), "rom.zip", outZip)
        assertEquals(ext4Sha, rZip.rawSha256)
        assertTrue("zip" in rZip.layers)

        // Android sparse with RAW + CRC32 + FILL + DONT_CARE
        val sparseInput = ByteArray(4096) { (it and 0xFF).toByte() }.also {
            it[1080] = 0x53.toByte()
            it[1081] = 0xEF.toByte()
        }
        val sparseBytes = buildSparse(sparseInput, 4096)
        val outSparse = ByteArrayOutputStream()
        val rSparse = GsiArchiveUnpacker.unpack(ByteArrayInputStream(sparseBytes), "sparse.img", outSparse)
        assertEquals("ext4", rSparse.fsType)
        assertTrue("sparse" in rSparse.layers)
        val unpacked = outSparse.toByteArray()
        assertEquals(12288, unpacked.size)
        assertEquals(0xAA.toByte(), unpacked[4096])
        assertEquals(0xDD.toByte(), unpacked[4099])
        assertEquals(0.toByte(), unpacked[8192])
    }

    @Test
    fun unpackerRejectsPayloadBinAndBootImg() {
        val payloadBin = ByteArray(4096).also {
            "CrAU".toByteArray().copyInto(it)
        }
        try {
            GsiArchiveUnpacker.unpack(ByteArrayInputStream(payloadBin), "payload.bin", ByteArrayOutputStream())
            fail("Expected payload.bin rejection")
        } catch (_: GsiArchiveUnpacker.UnsupportedImageException) {
            // Expected
        }

        val bootImg = ByteArray(4096).also {
            "ANDROID!".toByteArray().copyInto(it)
        }
        try {
            GsiArchiveUnpacker.unpack(ByteArrayInputStream(bootImg), "boot.img", ByteArrayOutputStream())
            fail("Expected boot.img rejection")
        } catch (_: GsiArchiveUnpacker.UnsupportedImageException) {
            // Expected
        }
    }

    @Test
    fun dexSafetyVerifierRejectsUnpatchedDestroyUserStorage() {
        val smaliDir = tmp.newFolder("bad_smali")
        val smaliFile = File(smaliDir, "BadCaller.smali")
        smaliFile.writeText(
            """
            .class public Lcom/example/BadCaller;
            .super Ljava/lang/Object;

            .method public wipe(Landroid/os/IVold;)V
                .locals 1
                const/4 v0, 0x0
                invoke-interface {p1, v0, v0, v0}, Landroid/os/IVold;->destroyUserStorage(Ljava/lang/String;II)V
                return-void
            .end method
            """.trimIndent(),
            Charsets.UTF_8,
        )
        val dexFile = File(tmp.root, "bad.dex")
        val opts = SmaliOptions().apply {
            apiLevel = Opcodes.forDexVersion(39).api
            jobs = 1
            outputDexFile = dexFile.absolutePath
        }
        assertTrue(Smali.assemble(opts, listOf(smaliFile.absolutePath)))

        val jarFile = File(tmp.root, "bad_services.jar")
        ZipOutputStream(FileOutputStream(jarFile)).use { zos ->
            DexJarWorkspace.writeZipEntry(zos, "classes.dex", dexFile.readBytes(), stored = true)
        }

        try {
            DexSafetyVerifier.verifyJar(jarFile, setOf("classes.dex"), checkForbiddenGuards = true)
            fail("Expected DexSafetyVerifier to refuse forbidden IVold.destroyUserStorage")
        } catch (e: PatchRefusedException) {
            assertTrue(e.message.orEmpty().contains("destroyUserStorage"))
        }
    }

    @Test
    fun voldKeysGuardRemovesForbiddenKeyCallsAndPassesVerifier() {
        val smaliDir = tmp.newFolder("vold_keys_smali")
        val smaliFile = File(smaliDir, "KeyCaller.smali")
        smaliFile.writeText(
            """
            .class public Lcom/example/KeyCaller;
            .super Ljava/lang/Object;

            .method public destroy(Landroid/os/IVold;I)V
                .locals 2
                const/4 v0, 0x0
                const/4 v1, 0x0
                invoke-interface {p1, p2, v0, v1}, Landroid/os/IVold;->createUserStorageKeys(IZLjava/lang/String;)V
                invoke-interface {p1, p2}, Landroid/os/IVold;->destroyUserStorageKeys(I)V
                invoke-interface {p1, p2, v0}, Landroid/os/IVold;->unlockCeStorage(I[B)V
                invoke-interface {p1, p2}, Landroid/os/IVold;->lockCeStorage(I)V
                return-void
            .end method
            """.trimIndent(),
            Charsets.UTF_8,
        )
        val dexFile = File(tmp.root, "keys.dex")
        val opts = SmaliOptions().apply {
            apiLevel = Opcodes.forDexVersion(39).api
            jobs = 1
            outputDexFile = dexFile.absolutePath
        }
        assertTrue(Smali.assemble(opts, listOf(smaliFile.absolutePath)))

        val inJar = File(tmp.root, "keys_in.jar")
        ZipOutputStream(FileOutputStream(inJar)).use { zos ->
            DexJarWorkspace.writeZipEntry(zos, "classes.dex", dexFile.readBytes(), stored = true)
        }

        val ws = DexJarWorkspace.open(inJar)
        SmaliSafetyPatches.applyVoldKeys(ws)
        assertTrue(ws.isDirty())
        val outJar = File(tmp.root, "keys_out.jar")
        ws.writePatchedJar(outJar, tmp.newFolder("work"), checkForbiddenGuards = true)
        assertTrue(outJar.isFile)
    }

    @Test
    fun bundledPatchResourcesArePresent() {
        for (res in listOf(
            "host_camera.txt",
            "host_camera_oneui95.txt",
            "host_camera_oneui8.txt",
            "host_camera_oneui85.txt",
            "host_installd.txt",
            "OneOSInstalldCodes.smali",
            "OneOSOemNetdCodes.smali",
            "OneOSChargePower.smali",
            "OneOSTelephonyComponentFactory.smali",
            "OneOSSignalPollAosp.smali",
            "OneOSSignalPoll.smali",
            "oneui95_floating_add.txt",
        )) {
            val content = PatchResources.text(res)
            assertTrue("Resource $res should be non-empty", content.isNotBlank())
        }
    }
}
