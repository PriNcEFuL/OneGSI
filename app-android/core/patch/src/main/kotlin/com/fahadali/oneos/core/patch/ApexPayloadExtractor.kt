package com.fahadali.oneos.core.patch

import com.fahadali.oneos.core.model.Hashes
import com.fahadali.oneos.core.model.PackageSets
import com.fahadali.oneos.core.model.SystemFamily
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Extracts `apex_payload.img` files from a mounted GSI's `/system/apex` (and
 * `/system/product/apex` for `gmssystem_payload.img`), matching `scripts/make-overlays.sh`
 * lines 2365-2485 and `scripts/make-a16-set.sh` for One UI 8 (`SDK 36`) hosts.
 *
 * Handles both plain `.apex` archives and compressed `.capex` / `*_compressed.apex`
 * archives (streaming `original_apex` -> `apex_payload.img` directly to disk without
 * holding large payload images in memory).
 */
object ApexPayloadExtractor {
    data class ExtractedPayload(
        val fileName: String,
        val sourceApex: String,
        val bytes: Long,
        val sha256: String,
    )

    private val COMMON_MODULES = listOf(
        "art", "i18n", "runtime", "sdkext", "nfcservices", "crashrecovery",
        "extservices", "permission", "wifi", "appsearch", "mediaprovider",
        "adservices", "rkpd", "healthfitness", "ondevicepersonalization",
        "configinfrastructure", "bt",
    )

    private val AOSP_SOURCE_FAMILIES = setOf(
        SystemFamily.LINEAGE,
        SystemFamily.PIXELOS,
        SystemFamily.INFINITYX,
    )

    fun extractAll(
        mntRoot: File,
        inspection: GsiImageInspector.Inspection,
        hostSdk: Int,
        outDir: File,
        onStep: (String) -> Unit = {},
    ): List<ExtractedPayload> {
        outDir.mkdirs()
        val apexDir = File(mntRoot, "system/apex")
        if (!apexDir.isDirectory) {
            throw IOException("Mounted GSI has no /system/apex directory.")
        }

        val wanted = linkedSetOf<String>()
        wanted += COMMON_MODULES
        // Source-built custom ROMs (LineageOS, PixelOS, Infinity-X) sign cellbroadcast with their
        // own networkstack key while One UI's tethering stays: keep One UI's cellbroadcast there
        // unless Google's com.google.android.cellbroadcast* is present.
        val hasGoogleCellBroadcast = listOf(
            "com.google.android.cellbroadcast.apex",
            "com.google.android.cellbroadcast.capex",
            "com.google.android.cellbroadcast_compressed.apex",
            "com.google.android.cellbroadcast_tplus_compressed.apex",
        ).any { File(apexDir, it).isFile }
        if (inspection.family !in AOSP_SOURCE_FAMILIES || hasGoogleCellBroadcast) {
            wanted += "cellbroadcast"
        }

        if (inspection.oneUiVersion != null) {
            wanted += listOf("telephonycore", "npumanager", "webapp", "samsung.shell")
        }
        if (inspection.codename != "REL") {
            wanted += listOf("os.statsd", "uprobestats")
        }
        if (!inspection.hasFrameworkTelecom) {
            wanted += listOf("telephonycore", "conscrypt", "profiling")
        }
        // One UI 8 host (SDK 36) running an Android 17+ guest (SDK 37): extract the extra Android 17 APEX payloads
        // that One UI 8's older modules cannot satisfy (PackageSets.A16_EXTRA_PAYLOADS + tzdata/telephonycore).
        if (hostSdk == 36 && inspection.sdk >= 37) {
            wanted += PackageSets.A16_EXTRA_PAYLOADS
            wanted += listOf("npumanager", "webapp", "telephonycore", "conscrypt", "profiling", "tzdata")
        }
        // Never stage tethering_payload.img: the guest shares One UI's netd and its eBPF maps.
        wanted.remove("tethering")

        val results = mutableListOf<ExtractedPayload>()

        for (module in wanted) {
            val candidates = listOf(
                "com.android.$module.apex",
                "com.android.$module.capex",
                "com.google.android.$module.apex",
                "com.google.android.$module.capex",
                "com.google.android.${module}_compressed.apex",
                "com.google.android.${module}_tplus_compressed.apex",
                "com.$module.apex",
                "com.$module.capex",
            )
            val src = candidates.map { File(apexDir, it) }.firstOrNull { it.isFile && it.length() > 0L }
                ?: continue
            val outName = "${module}_payload.img"
            val dst = File(outDir, outName)
            onStep("Extracting APEX payload: $module")
            val sha = extractPayloadFromApex(src, dst)
            if (sha != null && dst.isFile && dst.length() > 0L) {
                results += ExtractedPayload(outName, src.name, dst.length(), sha)
            } else {
                dst.delete()
            }
        }

        // Motorola-specific boot-classpath APEX modules (com.motorola.enterprise, com.motorola.motosecure, ...).
        apexDir.listFiles()?.sortedBy { it.name }?.forEach { f ->
            if (!f.isFile) return@forEach
            val m = MOTO_APEX_RE.matchEntire(f.name) ?: return@forEach
            val short = m.groupValues[1]
            val outName = "motorola.${short}_payload.img"
            val dst = File(outDir, outName)
            onStep("Extracting Motorola APEX payload: $short")
            val sha = extractPayloadFromApex(f, dst)
            if (sha != null && dst.isFile && dst.length() > 0L) {
                results += ExtractedPayload(outName, f.name, dst.length(), sha)
            } else {
                dst.delete()
            }
        }

        // Google Play services product APEX (gmssystem_payload.img) when the image uses APEX-packaged GmsCore.
        if (inspection.hasGmsSystemApex) {
            val productApexDir = listOf(File(mntRoot, "system/product/apex"), File(mntRoot, "product/apex"))
                .firstOrNull { it.isDirectory }
            val gmsApex = productApexDir?.listFiles()?.sortedBy { it.name }?.firstOrNull {
                it.isFile && it.name.startsWith("com.google.android.gmssystem") &&
                    (it.name.endsWith(".apex") || it.name.endsWith(".capex"))
            }
            if (gmsApex != null) {
                val dst = File(outDir, PackageSets.GMS_PAYLOAD)
                onStep("Extracting Google Play services APEX payload")
                val sha = extractPayloadFromApex(gmsApex, dst)
                if (sha != null && dst.isFile && dst.length() > 0L) {
                    results += ExtractedPayload(PackageSets.GMS_PAYLOAD, gmsApex.name, dst.length(), sha)
                } else {
                    dst.delete()
                }
            }
        }

        // Every valid guest set must at least carry art_payload.img and runtime_payload.img.
        val names = results.map { it.fileName }.toSet()
        for (must in listOf("art_payload.img", "i18n_payload.img", "runtime_payload.img")) {
            if (must !in names) {
                throw IOException("Required guest APEX module '$must' could not be extracted from /system/apex.")
            }
        }
        return results
    }

    /**
     * Extracts `apex_payload.img` from a `.apex` or `.capex` file into [dst] and returns its
     * lowercase hex SHA-256, or null if the archive holds no `apex_payload.img`.
     */
    fun extractPayloadFromApex(apexFile: File, dst: File): String? {
        ZipFile(apexFile).use { zip ->
            val direct = zip.getEntry("apex_payload.img")
            if (direct != null) {
                zip.getInputStream(direct).use { input ->
                    return streamToFileWithSha256(input, dst)
                }
            }
            val original = zip.getEntry("original_apex") ?: return null
            ZipInputStream(BufferedInputStream(zip.getInputStream(original), 65_536)).use { inner ->
                while (true) {
                    val e = inner.nextEntry ?: break
                    if (e.name == "apex_payload.img") {
                        return streamToFileWithSha256(inner, dst)
                    }
                }
            }
        }
        return null
    }

    private fun streamToFileWithSha256(input: java.io.InputStream, dst: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileOutputStream(dst).use { out ->
            val buf = ByteArray(131_072)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                out.write(buf, 0, n)
                digest.update(buf, 0, n)
            }
            out.fd.sync()
        }
        return Hashes.hex(digest.digest())
    }

    private val MOTO_APEX_RE = Regex("^com\\.motorola\\.([a-z0-9.]+?)(?:-signed)?\\.(?:apex|capex)$")
}
