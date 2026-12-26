package com.fahadali.oneos.core.patch

import org.tukaani.xz.XZInputStream
import java.io.BufferedInputStream
import java.io.EOFException
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

/**
 * Streaming GSI archive & Android sparse image unpacker.
 *
 * Accepts:
 * - raw `.img` (ext4 `0xEF53` at offset 1080, or EROFS `0xE0F5E1E2` at offset 1024)
 * - Android sparse `.img` (`0xED26FF3A` v1.0: RAW, FILL, DONT_CARE, CRC32 chunks)
 * - `.img.gz` / `.gz` (containing raw or sparse `.img`)
 * - `.img.xz` / `.xz` (containing raw or sparse `.img`)
 * - `.zip` (auto-locating `system.img` or a valid system `.img` entry, raw or sparse)
 *
 * Refuses `super.img`, OTA `payload.bin` (`CrAU`), `system.new.dat.br`, or boot/vendor images
 * on the first 4 KiB before streaming gigabytes to disk.
 */
object GsiArchiveUnpacker {
    private const val SPARSE_MAGIC = 0xED26FF3A.toInt()
    private const val EROFS_MAGIC = 0xE0F5E1E2.toInt()
    private const val EXT4_MAGIC: Short = 0xEF53.toShort()
    private const val LP_GEOMETRY_MAGIC = 0x616C4467

    data class UnpackResult(
        val rawBytes: Long,
        val rawSha256: String,
        val fsType: String,
        val layers: List<String>,
    )

    class UnsupportedImageException(message: String) : IOException(message)

    /**
     * Unpacks [source] to [sink], hashing every logical unpacked byte with SHA-256 and calling
     * [onProgress] with `(sourceBytesRead, rawBytesWritten)`. Does not close [sink].
     */
    fun unpack(
        source: InputStream,
        fileNameHint: String? = null,
        sink: OutputStream,
        onProgress: (sourceBytesRead: Long, rawBytesWritten: Long) -> Unit = { _, _ -> },
    ): UnpackResult {
        val counting = CountingInputStream(source)
        val layers = mutableListOf<String>()
        var current: InputStream = BufferedInputStream(counting, 131_072)

        // Unwrap up to 2 archive containers (e.g. .zip -> .img.xz -> sparse .img, or .img.xz -> sparse .img).
        for (depth in 0 until 2) {
            current.mark(16)
            val head = readUpTo(current, 16)
            current.reset()
            if (head.size < 4) throw UnsupportedImageException("Image file is empty or too short.")
            when {
                // GZIP: 1F 8B
                head[0] == 0x1F.toByte() && head[1] == 0x8B.toByte() -> {
                    layers += "gzip"
                    current = BufferedInputStream(GZIPInputStream(current, 65_536), 131_072)
                }
                // XZ: FD 37 7A 58 5A 00
                head.size >= 6 &&
                    head[0] == 0xFD.toByte() && head[1] == 0x37.toByte() &&
                    head[2] == 0x7A.toByte() && head[3] == 0x58.toByte() &&
                    head[4] == 0x5A.toByte() && head[5] == 0x00.toByte() -> {
                    layers += "xz"
                    current = BufferedInputStream(XZInputStream(current), 131_072)
                }
                // ZIP: PK\003\004
                head[0] == 0x50.toByte() && head[1] == 0x4B.toByte() &&
                    head[2] == 0x03.toByte() && head[3] == 0x04.toByte() -> {
                    layers += "zip"
                    current = BufferedInputStream(openSystemEntryFromZip(current), 131_072)
                }
                else -> break
            }
        }

        // Check for Android sparse image header or raw filesystem magic.
        current.mark(8192)
        val probe = readUpTo(current, 8192)
        current.reset()
        if (probe.size < 2048) {
            throw UnsupportedImageException("Unpacked image is shorter than 2 KiB (${fileNameHint ?: "stream"}).")
        }

        checkKnownUnsupportedFormats(probe, fileNameHint)

        val magic0 = ByteBuffer.wrap(probe, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val rawStream: InputStream = if (magic0 == SPARSE_MAGIC) {
            layers += "sparse"
            BufferedInputStream(AndroidSparseInputStream(current), 131_072)
        } else {
            layers += "raw"
            current
        }

        // Validate the first 4096 bytes of the unpacked logical image for ext4 or EROFS superblock.
        val firstBlock = readUpTo(rawStream, 4096)
        if (firstBlock.size < 2048) {
            throw UnsupportedImageException("Unpacked system image is truncated (${firstBlock.size} bytes).")
        }
        checkKnownUnsupportedFormats(firstBlock, fileNameHint)
        val fsType = detectFilesystem(firstBlock)
            ?: throw UnsupportedImageException(
                "Not an ext4 or EROFS Android system image${fileNameHint?.let { " ($it)" }.orEmpty()}. " +
                    "Pick a system.img, .img.gz, .img.xz, or .zip containing system.img (not super.img or payload.bin).",
            )

        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        sink.write(firstBlock)
        digest.update(firstBlock)
        written += firstBlock.size
        onProgress(counting.bytesRead, written)

        val buf = ByteArray(262_144)
        var lastReport = written
        while (true) {
            if (Thread.currentThread().isInterrupted) throw InterruptedException("Unpacking stopped")
            val n = rawStream.read(buf)
            if (n < 0) break
            if (n == 0) continue
            sink.write(buf, 0, n)
            digest.update(buf, 0, n)
            written += n
            if (written - lastReport >= 4L * 1024L * 1024L) {
                lastReport = written
                onProgress(counting.bytesRead, written)
            }
        }
        sink.flush()
        onProgress(counting.bytesRead, written)
        val sha = digest.digest().joinToString("") { "%02x".format(it) }
        return UnpackResult(
            rawBytes = written,
            rawSha256 = sha,
            fsType = fsType,
            layers = layers,
        )
    }

    /** Computes logical unpacked size without writing to disk (fast probe when needed, or full stream). */
    fun detectFilesystem(first4k: ByteArray): String? {
        if (first4k.size >= 1028) {
            val erofs = ByteBuffer.wrap(first4k, 1024, 4).order(ByteOrder.LITTLE_ENDIAN).int
            if (erofs == EROFS_MAGIC) return "erofs"
        }
        if (first4k.size >= 1082) {
            val ext4 = ByteBuffer.wrap(first4k, 1080, 2).order(ByteOrder.LITTLE_ENDIAN).short
            if (ext4 == EXT4_MAGIC) return "ext4"
        }
        return null
    }

    private fun checkKnownUnsupportedFormats(head: ByteArray, hint: String?) {
        val label = hint?.let { " ($it)" }.orEmpty()
        if (head.size >= 4 && head[0] == 'C'.code.toByte() && head[1] == 'r'.code.toByte() &&
            head[2] == 'A'.code.toByte() && head[3] == 'U'.code.toByte()
        ) {
            throw UnsupportedImageException("OTA payload.bin$label is not a standalone GSI system image; extract system.img first.")
        }
        if (head.size >= 8 && String(head, 0, 8, Charsets.US_ASCII) == "ANDROID!") {
            throw UnsupportedImageException("This file$label is a kernel boot.img, not an Android GSI system image.")
        }
        if (head.size >= 4100) {
            val lp0 = ByteBuffer.wrap(head, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
            val lp4k = ByteBuffer.wrap(head, 4096, 4).order(ByteOrder.LITTLE_ENDIAN).int
            if (lp0 == LP_GEOMETRY_MAGIC || lp4k == LP_GEOMETRY_MAGIC) {
                throw UnsupportedImageException("super.img$label contains multiple dynamic partitions; unpack system.img from it first.")
            }
        }
    }

    private fun openSystemEntryFromZip(input: InputStream): InputStream {
        val zis = ZipInputStream(input)
        val skipped = mutableListOf<String>()
        while (true) {
            val entry = zis.nextEntry ?: break
            if (entry.isDirectory) continue
            val baseName = entry.name.substringAfterLast('/').lowercase(Locale.ROOT)
            if (baseName == "payload.bin") {
                throw UnsupportedImageException("This ZIP contains an OTA payload.bin rather than a GSI system.img.")
            }
            if (baseName == "system.new.dat.br" || baseName == "system.new.dat") {
                throw UnsupportedImageException("This ZIP is a recovery block-OTA (system.new.dat.br), not a GSI system.img.")
            }
            val forbidden = baseName.startsWith("boot") || baseName.startsWith("vendor") ||
                baseName.startsWith("odm") || baseName.startsWith("vbmeta") ||
                baseName.startsWith("dtbo") || baseName.startsWith("super") ||
                baseName.startsWith("radio") || baseName.startsWith("modem")
            if (forbidden) {
                skipped += entry.name
                continue
            }
            if (baseName == "system.img" || baseName.endsWith(".img") || baseName.endsWith(".img.xz") || baseName.endsWith(".img.gz")) {
                return zis
            }
            skipped += entry.name
        }
        throw UnsupportedImageException(
            "No GSI system.img found inside ZIP archive" +
                (if (skipped.isNotEmpty()) " (saw: ${skipped.take(5).joinToString()})" else "") + ".",
        )
    }

    private fun readUpTo(input: InputStream, max: Int): ByteArray {
        val out = ByteArray(max)
        var off = 0
        while (off < max) {
            val n = input.read(out, off, max - off)
            if (n < 0) break
            off += n
        }
        return if (off == max) out else out.copyOf(off)
    }

    private class CountingInputStream(delegate: InputStream) : FilterInputStream(delegate) {
        var bytesRead: Long = 0L
            private set
        private var markPos: Long = 0L

        override fun read(): Int {
            val r = super.read()
            if (r >= 0) bytesRead++
            return r
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (n > 0) bytesRead += n
            return n
        }

        override fun skip(n: Long): Long {
            val s = super.skip(n)
            if (s > 0) bytesRead += s
            return s
        }

        override fun mark(readlimit: Int) {
            super.mark(readlimit)
            markPos = bytesRead
        }

        override fun reset() {
            super.reset()
            bytesRead = markPos
        }
    }
}

/**
 * Streaming reader for Android Sparse Images (`0xED26FF3A`, format v1.x).
 * Expands `RAW` (`0xCAC1`), `FILL` (`0xCAC2`), `DONT_CARE` (`0xCAC3`), and `CRC32` (`0xCAC4`)
 * chunks on the fly into a contiguous raw filesystem byte stream.
 */
class AndroidSparseInputStream(private val src: InputStream) : InputStream() {
    val blockSize: Int
    val totalBlocks: Long
    val totalLogicalBytes: Long
    private val totalChunks: Int
    private val chunkHdrSize: Int

    private var chunksRead = 0
    private var chunkType = 0
    private var chunkRemainingBytes = 0L
    private val fillPattern = ByteArray(4)
    private var fillOffset = 0
    private var eof = false

    init {
        val hdr = readExact(src, 28)
        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
        val magic = bb.int
        if (magic != 0xED26FF3A.toInt()) {
            throw IOException("Invalid Android sparse magic: 0x${Integer.toUnsignedString(magic, 16)}")
        }
        val major = bb.short.toInt() and 0xFFFF
        /* val minor = */ bb.short
        val fileHdrSz = bb.short.toInt() and 0xFFFF
        chunkHdrSize = bb.short.toInt() and 0xFFFF
        blockSize = bb.int
        totalBlocks = bb.int.toLong() and 0xFFFF_FFFFL
        totalChunks = bb.int
        /* imageChecksum = */ bb.int

        if (major != 1 || fileHdrSz < 28 || chunkHdrSize < 12 || blockSize <= 0 || blockSize % 4 != 0) {
            throw IOException("Unsupported Android sparse header (v$major, hdr=$fileHdrSz/$chunkHdrSize, blk=$blockSize)")
        }
        if (fileHdrSz > 28) skipExact(src, (fileHdrSz - 28).toLong())
        totalLogicalBytes = totalBlocks * blockSize.toLong()
    }

    override fun read(): Int {
        val one = ByteArray(1)
        val n = read(one, 0, 1)
        return if (n < 0) -1 else (one[0].toInt() and 0xFF)
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (chunkRemainingBytes == 0L) {
            if (eof || chunksRead >= totalChunks) {
                eof = true
                return -1
            }
            nextChunk()
        }
        val toRead = minOf(len.toLong(), chunkRemainingBytes).toInt()
        return when (chunkType) {
            CHUNK_RAW -> {
                val n = src.read(b, off, toRead)
                if (n < 0) throw EOFException("Unexpected EOF inside sparse RAW chunk")
                chunkRemainingBytes -= n
                n
            }
            CHUNK_FILL -> {
                var i = 0
                while (i < toRead) {
                    b[off + i] = fillPattern[fillOffset]
                    fillOffset = (fillOffset + 1) and 3
                    i++
                }
                chunkRemainingBytes -= toRead
                toRead
            }
            CHUNK_DONT_CARE -> {
                b.fill(0, off, off + toRead)
                chunkRemainingBytes -= toRead
                toRead
            }
            else -> throw IOException("Unexpected active sparse chunk type 0x${chunkType.toString(16)}")
        }
    }

    private fun nextChunk() {
        while (chunksRead < totalChunks) {
            val hdr = readExact(src, 12)
            chunksRead++
            val bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
            val type = bb.short.toInt() and 0xFFFF
            /* reserved = */ bb.short
            val chunkSzBlocks = bb.int.toLong() and 0xFFFF_FFFFL
            val totalSzBytes = bb.int.toLong() and 0xFFFF_FFFFL
            if (chunkHdrSize > 12) skipExact(src, (chunkHdrSize - 12).toLong())
            val payloadBytes = totalSzBytes - chunkHdrSize
            val logicalBytes = chunkSzBlocks * blockSize.toLong()
            when (type) {
                CHUNK_RAW -> {
                    if (payloadBytes != logicalBytes) {
                        throw IOException("Sparse RAW chunk size mismatch: payload=$payloadBytes logical=$logicalBytes")
                    }
                    chunkType = CHUNK_RAW
                    chunkRemainingBytes = logicalBytes
                    if (logicalBytes > 0) return
                }
                CHUNK_FILL -> {
                    if (payloadBytes < 4) throw IOException("Sparse FILL chunk missing 4-byte pattern")
                    val pat = readExact(src, 4)
                    System.arraycopy(pat, 0, fillPattern, 0, 4)
                    fillOffset = 0
                    if (payloadBytes > 4) skipExact(src, payloadBytes - 4)
                    chunkType = CHUNK_FILL
                    chunkRemainingBytes = logicalBytes
                    if (logicalBytes > 0) return
                }
                CHUNK_DONT_CARE -> {
                    if (payloadBytes > 0) skipExact(src, payloadBytes)
                    chunkType = CHUNK_DONT_CARE
                    chunkRemainingBytes = logicalBytes
                    if (logicalBytes > 0) return
                }
                CHUNK_CRC32 -> {
                    if (payloadBytes > 0) skipExact(src, payloadBytes)
                }
                else -> throw IOException("Unknown Android sparse chunk type: 0x${type.toString(16)}")
            }
        }
        eof = true
    }

    override fun close() {
        src.close()
    }

    companion object {
        private const val CHUNK_RAW = 0xCAC1
        private const val CHUNK_FILL = 0xCAC2
        private const val CHUNK_DONT_CARE = 0xCAC3
        private const val CHUNK_CRC32 = 0xCAC4

        private fun readExact(input: InputStream, n: Int): ByteArray {
            val buf = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = input.read(buf, off, n - off)
                if (r < 0) throw EOFException("Unexpected EOF reading sparse image header ($off/$n)")
                off += r
            }
            return buf
        }

        private fun skipExact(input: InputStream, bytes: Long) {
            var rem = bytes
            val scratch = ByteArray(4096)
            while (rem > 0) {
                val s = input.skip(rem)
                if (s > 0) {
                    rem -= s
                } else {
                    val r = input.read(scratch, 0, minOf(rem, scratch.size.toLong()).toInt())
                    if (r < 0) throw EOFException("Unexpected EOF skipping $bytes bytes in sparse image")
                    rem -= r
                }
            }
        }
    }
}
