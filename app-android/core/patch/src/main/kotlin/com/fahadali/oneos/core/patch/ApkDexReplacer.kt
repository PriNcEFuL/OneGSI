package com.fahadali.oneos.core.patch

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * Pure Kotlin port of `scripts/apk-replace-dex.py`: replaces one stored DEX entry inside a
 * system APK while keeping its APK Signing Block (v2/v3) intact so PackageManager accepts the
 * original certificate for bind-mounted overlays like `SystemUI_glyph.apk`.
 *
 * - For non-verity APKs: appends the new stored DEX (4-byte aligned, signing block aligned to
 *   4096 if it originally was) before the unchanged signing block and updates the central
 *   directory record.
 * - For verity-signed APKs (`VERITY_CHUNKED_SHA256`): deflates the new DEX in-place into the
 *   old entry's slot so the signing block does not move by even a single byte.
 */
object ApkDexReplacer {
    private val EOCD_SIG = byteArrayOf(0x50, 0x4B, 0x05, 0x06)
    private val CDH_SIG = byteArrayOf(0x50, 0x4B, 0x01, 0x02)
    private val LFH_SIG = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val SIG_MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
    private val VERITY_ALGOS = setOf(0x0421, 0x0423, 0x0425)

    fun replaceDex(srcApk: File, entryName: String, newDex: ByteArray, outApk: File) {
        if (newDex.size < 4 || String(newDex, 0, 4, Charsets.US_ASCII) != "dex\n") {
            throw PatchRefusedException("ApkDexReplacer: replacement for $entryName is not a valid DEX")
        }
        val data = srcApk.readBytes()
        val eocd = findEocd(data)
        if (eocd < 0 || eocd + 22 != data.size) {
            throw PatchRefusedException("ApkDexReplacer: no EOCD record or archive has comment")
        }
        val eb = ByteBuffer.wrap(data, eocd + 4, 18).order(ByteOrder.LITTLE_ENDIAN)
        val disk = eb.short.toInt() and 0xFFFF
        val cdDisk = eb.short.toInt() and 0xFFFF
        val nDisk = eb.short.toInt() and 0xFFFF
        val nTotal = eb.short.toInt() and 0xFFFF
        val cdSize = eb.int.toLong() and 0xFFFFFFFFL
        val cdOff = eb.int.toLong() and 0xFFFFFFFFL
        if (disk != 0 || cdDisk != 0 || nDisk != nTotal || nTotal == 0xFFFF || cdOff == 0xFFFFFFFFL) {
            throw PatchRefusedException("ApkDexReplacer: multi-disk or zip64 archive not supported")
        }
        if (cdOff + cdSize != eocd.toLong()) {
            throw PatchRefusedException("ApkDexReplacer: central directory does not end at EOCD")
        }
        val cdOffInt = cdOff.toInt()
        val cdSizeInt = cdSize.toInt()
        if (cdOffInt < 24 || !matches(data, cdOffInt - 16, SIG_MAGIC)) {
            throw PatchRefusedException("ApkDexReplacer: no APK Signing Block before central directory")
        }
        val blkSize = ByteBuffer.wrap(data, cdOffInt - 24, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val sigStartLong = cdOff - blkSize - 8L
        if (sigStartLong < 0 || sigStartLong > cdOff) {
            throw PatchRefusedException("ApkDexReplacer: invalid APK Signing Block size")
        }
        val sigStart = sigStartLong.toInt()
        val sigStartSize = ByteBuffer.wrap(data, sigStart, 8).order(ByteOrder.LITTLE_ENDIAN).long
        if (sigStartSize != blkSize) {
            throw PatchRefusedException("ApkDexReplacer: APK Signing Block sizes disagree")
        }

        val cd = data.copyOfRange(cdOffInt, cdOffInt + cdSizeInt)
        var pos = 0
        var foundRec = -1
        var foundLho = -1
        var lastEnd = 0
        for (i in 0 until nTotal) {
            if (!matches(cd, pos, CDH_SIG)) {
                throw PatchRefusedException("ApkDexReplacer: bad central directory record at $pos")
            }
            val r = ByteBuffer.wrap(cd, pos + 10, 36).order(ByteOrder.LITTLE_ENDIAN)
            val method = r.short.toInt() and 0xFFFF
            r.position(r.position() + 4) // mod time/date
            r.int // crc
            val csize = r.int.toLong() and 0xFFFFFFFFL
            r.int // usize
            val nlen = r.short.toInt() and 0xFFFF
            val xlen = r.short.toInt() and 0xFFFF
            val mlen = r.short.toInt() and 0xFFFF
            r.position(r.position() + 8) // disk, int/ext attr
            val lho = r.int.toLong() and 0xFFFFFFFFL
            val ename = String(cd, pos + 46, nlen, Charsets.UTF_8)
            val lhBuf = ByteBuffer.wrap(data, lho.toInt() + 26, 4).order(ByteOrder.LITTLE_ENDIAN)
            val lnlen = lhBuf.short.toInt() and 0xFFFF
            val lxlen = lhBuf.short.toInt() and 0xFFFF
            val end = (lho + 30L + lnlen + lxlen + csize).toInt()
            if (end > lastEnd) lastEnd = end
            if (ename == entryName) {
                if (method != 0) {
                    throw PatchRefusedException("ApkDexReplacer: $entryName is compressed; only stored DEX is handled")
                }
                foundRec = pos
                foundLho = lho.toInt()
            }
            pos += 46 + nlen + xlen + mlen
        }
        if (foundRec < 0) throw PatchRefusedException("ApkDexReplacer: $entryName not found in ${srcApk.name}")
        if (lastEnd > sigStart) throw PatchRefusedException("ApkDexReplacer: local entries run into signing block")

        val sigBlock = data.copyOfRange(sigStart, cdOffInt)
        if (hasVerity(sigBlock)) {
            replaceInPlace(data, cd, foundRec, foundLho, entryName, newDex, eocd, outApk)
            return
        }

        if (!matches(data, foundLho, LFH_SIG)) {
            throw PatchRefusedException("ApkDexReplacer: bad local header for $entryName")
        }
        val oldLh = ByteBuffer.wrap(data, foundLho + 4, 10).order(ByteOrder.LITTLE_ENDIAN)
        val version = oldLh.short
        val flags = (oldLh.short.toInt() and 0xFFFF) and 0x8.inv()
        oldLh.short // method
        val mtime = oldLh.short
        val mdate = oldLh.short

        if (newDex.size % 4 != 0) {
            throw PatchRefusedException("ApkDexReplacer: replacement DEX size ${newDex.size} is not 4-byte aligned")
        }
        val bname = entryName.toByteArray(Charsets.UTF_8)
        val crc = crc32(newDex)
        val off = sigStart
        val align = if (sigStart % 4096 == 0) 4096 else 4
        val mod = (off + 30 + bname.size + newDex.size) % align
        val pad = if (mod == 0) 0 else align - mod
        if ((off + 30 + bname.size + pad) % 4 != 0) {
            throw PatchRefusedException("ApkDexReplacer: cannot align both DEX and signing block")
        }

        val lfh = ByteBuffer.allocate(30 + bname.size + pad).order(ByteOrder.LITTLE_ENDIAN)
        lfh.put(LFH_SIG)
        lfh.putShort(version)
        lfh.putShort(flags.toShort())
        lfh.putShort(0) // stored
        lfh.putShort(mtime)
        lfh.putShort(mdate)
        lfh.putInt(crc.toInt())
        lfh.putInt(newDex.size)
        lfh.putInt(newDex.size)
        lfh.putShort(bname.size.toShort())
        lfh.putShort(pad.toShort())
        lfh.put(bname)

        val cdBuf = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN)
        cdBuf.putInt(foundRec + 16, crc.toInt())
        cdBuf.putInt(foundRec + 20, newDex.size)
        cdBuf.putInt(foundRec + 24, newDex.size)
        cdBuf.putInt(foundRec + 42, off)

        val newCdOff = off + lfh.capacity() + newDex.size + sigBlock.size
        val eocdOut = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        eocdOut.put(data, eocd, 16)
        eocdOut.putInt(newCdOff)
        eocdOut.putShort(0)

        outApk.outputStream().buffered().use { out ->
            out.write(data, 0, sigStart)
            out.write(lfh.array())
            out.write(newDex)
            out.write(sigBlock)
            out.write(cd)
            out.write(eocdOut.array())
        }
    }

    private fun replaceInPlace(
        data: ByteArray,
        cd: ByteArray,
        rec: Int,
        lho: Int,
        name: String,
        newDex: ByteArray,
        eocd: Int,
        outApk: File,
    ) {
        val lhBuf = ByteBuffer.wrap(data, lho + 26, 4).order(ByteOrder.LITTLE_ENDIAN)
        val nlen = lhBuf.short.toInt() and 0xFFFF
        val xlen = lhBuf.short.toInt() and 0xFFFF
        val oldCsize = ByteBuffer.wrap(cd, rec + 20, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val start = lho + 30 + nlen + xlen

        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        deflater.setInput(newDex)
        deflater.finish()
        val compOut = ByteArrayOutputStream()
        val tmp = ByteArray(8192)
        while (!deflater.finished()) {
            val n = deflater.deflate(tmp)
            if (n > 0) compOut.write(tmp, 0, n)
        }
        deflater.end()
        val comp = compOut.toByteArray()
        if (comp.size > oldCsize) {
            throw PatchRefusedException(
                "ApkDexReplacer: verity-signed APK $name deflated (${comp.size} B) exceeds old slot ($oldCsize B)",
            )
        }

        val crc = crc32(newDex)
        val buf = data.copyOf()
        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
        val oldFlags = bb.getShort(lho + 6).toInt() and 0xFFFF
        bb.putShort(lho + 4, 20)
        bb.putShort(lho + 6, (oldFlags and 0x8.inv()).toShort())
        bb.putShort(lho + 8, 8) // deflated
        bb.putInt(lho + 14, crc.toInt())
        bb.putInt(lho + 18, comp.size)
        bb.putInt(lho + 22, newDex.size)
        System.arraycopy(comp, 0, buf, start, comp.size)

        val cdBuf = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN)
        cdBuf.putShort(rec + 6, 20)
        cdBuf.putShort(rec + 10, 8)
        cdBuf.putInt(rec + 16, crc.toInt())
        cdBuf.putInt(rec + 20, comp.size)
        cdBuf.putInt(rec + 24, newDex.size)
        val cdOff = bb.getInt(eocd + 16)
        System.arraycopy(cd, 0, buf, cdOff, cd.size)
        outApk.writeBytes(buf)
    }

    private fun hasVerity(block: ByteArray): Boolean {
        val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        var off = 8
        while (off + 12 <= block.size - 24) {
            val size = bb.getLong(off)
            val bid = bb.getInt(off + 8)
            val valStart = off + 12
            val valEnd = (off + 8L + size).toInt()
            if (valEnd > block.size - 24 || valEnd < valStart) break
            off = valEnd
            if (bid != 0x7109871A && bid != -0x0FAC9740) continue // 0xF05368C0
            var so = valStart
            val signersLen = bb.getInt(so)
            so += 4
            val signersEnd = (so + signersLen).coerceAtMost(valEnd)
            while (so + 4 <= signersEnd) {
                val signerLen = bb.getInt(so)
                so += 4
                val signerEnd = (so + signerLen).coerceAtMost(signersEnd)
                if (so + 4 <= signerEnd) {
                    val signedLen = bb.getInt(so)
                    val signedStart = so + 4
                    val signedEnd = (signedStart + signedLen).coerceAtMost(signerEnd)
                    if (signedStart + 4 <= signedEnd) {
                        val digestsLen = bb.getInt(signedStart)
                        var d = signedStart + 4
                        val digestsEnd = (d + digestsLen).coerceAtMost(signedEnd)
                        while (d + 8 <= digestsEnd) {
                            val itemLen = bb.getInt(d)
                            val algo = bb.getInt(d + 4)
                            if (algo in VERITY_ALGOS) return true
                            d += 4 + itemLen
                        }
                    }
                }
                so = signerEnd
            }
        }
        return false
    }

    private fun findEocd(data: ByteArray): Int {
        val start = maxOf(0, data.size - 65557)
        for (i in data.size - 22 downTo start) {
            if (matches(data, i, EOCD_SIG)) return i
        }
        return -1
    }

    private fun matches(data: ByteArray, offset: Int, sig: ByteArray): Boolean {
        if (offset < 0 || offset + sig.size > data.size) return false
        for (i in sig.indices) {
            if (data[offset + i] != sig[i]) return false
        }
        return true
    }

    private fun crc32(bytes: ByteArray): Long {
        val c = CRC32()
        c.update(bytes)
        return c.value
    }
}
