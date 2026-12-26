package com.fahadali.oneos.core.patch

import com.fahadali.oneos.core.model.Hashes
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Pure Kotlin/JVM ARM64 ELF64 binary patchers for:
 * - Guest `vold` + `service.incremental.so` (`\0vold\0` -> `\0gvld\0`, `try_start` `tbz` -> `b`)
 *   matching `scripts/make-overlays.sh` (pinned hashes + strict structural fallback).
 * - Guest `surfaceflinger` (skip Qualcomm `IQtiComposer3Client` extension, pinned MTK/Moto fixes).
 * - Guest `libsensorservice.so` & `libcomposer_ext.so` (pinned vivo fixes) and `libbootanimation*.so`
 *   multidisplay fix (`scripts/patch-bootanim-multidisplay.py`).
 * - Guest `libcamera_client.so` & `libcameracompatbilityinfo.so` (full Kotlin port of
 *   `switcher/patches/pixel_camera_native.py`).
 */
object NativeBinaryPatcher {

    private val NAME_OLD = byteArrayOf(0x00, 'v'.code.toByte(), 'o'.code.toByte(), 'l'.code.toByte(), 'd'.code.toByte(), 0x00)
    private val NAME_NEW = byteArrayOf(0x00, 'g'.code.toByte(), 'v'.code.toByte(), 'l'.code.toByte(), 'd'.code.toByte(), 0x00)
    private val TRY_START_OLD = hex("b3060036")
    private val TRY_START_NEW = hex("35000014")
    private val QTI_OLD = hex("680200b4")
    private val QTI_NEW = hex("13000014")

    private const val UNUSED_CODE = 200
    private const val NOP = 0xD503201F.toInt()
    private const val BTI_J = 0xD503249F.toInt()
    private const val BTI_JC = 0xD50324DF.toInt()
    private const val MOV_W1_ZERO = 0x52800001
    private const val CCI_JAVA = "Landroid/content/res/CameraCompatibilityInfo;"
    private const val CCI_MANGLED = "23CameraCompatibilityInfo"
    private const val SYM_WRITE_IFACE = "_ZN7android6Parcel19writeInterfaceTokenERKNS_8String16E"
    private const val SYM_WRITE_PARCELABLE = "_ZN7android6Parcel15writeParcelableERKNS_10ParcelableE"
    private const val SYM_WRITE_INT32 = "_ZN7android6Parcel10writeInt32Ei"

    private val GUEST_ONLY_VOID = setOf(
        "notifySmartWindowChange", "notifyDisplayRotationChange", "onFrozenPackage",
        "injectSessionParamsN", "notifyPrewarmId", "warmUp", "updateOutputConfigurations",
    )
    private val GUEST_ONLY_STATUS = setOf(
        "addFaceListener", "removeFaceListener", "setVersionName", "configureStreams",
        "isFallbackRotateAndCropEnabled", "queryDeviceState",
    )
    private val AIDL_BP = linkedMapOf(
        "android.hardware.ICameraService" to ("7android8hardware" to "BpCameraService"),
        "android.hardware.camera2.ICameraDeviceUser" to ("7android8hardware7camera2" to "BpCameraDeviceUser"),
    )
    private val CALLBACKS = linkedMapOf(
        "android.hardware.ICameraServiceListener" to Triple("7android8hardware", "BpCameraServiceListener", "BnCameraServiceListener"),
        "android.hardware.camera2.ICameraDeviceCallbacks" to Triple("7android8hardware7camera2", "BpCameraDeviceCallbacks", "BnCameraDeviceCallbacks"),
    )

    private data class VoldPin(
        val voldSha: String,
        val incSha: String,
        val voldNameOff: Int,
        val voldTryStartOff: Int,
        val incNameOff: Int,
    )

    // Pinned offsets from scripts/make-overlays.sh lines 73-280.
    private val VOLD_PINS = listOf(
        VoldPin("5ecfb2f67a941129a382a150a865d01ad62898d534dafc102ac1fab832b335b7", "3add0c259ba1e76378359d556d792136f96ce75197c99ff9d3d7fe850d8e4a92", 0xde11, 0x64ac8, 0x64128),
        VoldPin("498c6d86fb7232e1b7d486ac6202672aab60837dd1e665bfc303ba14ff31c16a", "b519753a86b5389434b170434913e8216c263de73606dd368d1098b04d583e9c", 0xdbca, 0x64db8, 0x64327),
        VoldPin("3df4d13bb9636cb9833a6ee2027d189c6acfd25b0404058ca130afb164a55896", "43ae83091df41f9cd43fa985e7b629e09ba9f581d93336d0efb38dd05de1bab8", 0x104e6, 0x78b64, 0x6536b),
        VoldPin("7fe53478f0e482e64a680bd12f6ead83f0501d62cab5d6de085bfeec8acecc5f", "25979ef93ee4b1a781c16adc783febdba2462563e5a7e69f4ba24d011d4b8427", 0x104e6, 0x7ab64, 0x6536b),
        VoldPin("41a7e561a3d0e4a52954aa843d8592dfc6c4aa847c5decdd5fff13386cea0660", "25979ef93ee4b1a781c16adc783febdba2462563e5a7e69f4ba24d011d4b8427", 0x104e2, 0x7ab64, 0x6536b),
        VoldPin("092559c64563dff054aee3dbdef02cef34b08694e3af792229f25b0c90ef551b", "25979ef93ee4b1a781c16adc783febdba2462563e5a7e69f4ba24d011d4b8427", 0x104e6, 0x7ab64, 0x6536b),
        VoldPin("7bc11b794ac19af6a2e1e7dc2bcf9baad3f3a673079f574b90132469a303c613", "c964e27681a3632a7f83acb1698acffa572b3ece773690bc64444dff7bfaf7a7", 0xe163, 0x64d8c, 0x646c0),
        VoldPin("36191041f9c1bd3e853ed08091dc0bd742f7e1aa0e3a8044a267c18a0f714306", "308015cd20592c7bce245a816fb13e045336ef659c326b3107a3bc86c40328ff", 0xdf7b, 0x64aa4, 0x64480),
        VoldPin("06c00894fa5ce1bb1c6bc7821ef60ae18907ed9d9a213d37987cdfe633c798f7", "e7da297ddedc625df330317c2321b5a2fd25f4dd2535f9c65a1490b5b8d6687d", 0xf3fc, 0x6e2d4, 0x64745),
        VoldPin("1b9d1b252c926c954140514205c1b72d7ad16f23d76e2c46da50a326b32ca4be", "8a5ef34a5b219117111b8b41140f780567ecd7aa7ee5f807d46d1e790a04cc0c", 0xef26, 0x6436c, 0x643d0),
        VoldPin("40c858042b4e4be6d0d959c35eb660144ef89a7d9120221cf3901a700d6e6d1b", "8a5ef34a5b219117111b8b41140f780567ecd7aa7ee5f807d46d1e790a04cc0c", 0xef22, 0x6436c, 0x643d0),
        VoldPin("5104274bd3e152bceaaf0a2fdf50fff5a9d3c81f47d5bfec8fd3313b0a166887", "3b541bd10d4d7553fe31f28de309e3d2566ab1095113abd95ebbfa9cddb02667", 0x385b0, 0xa86c8, 0x649ae),
        VoldPin("536cc0b286923afbb6be2aad9457b8420dbd93e78bfe14fcfdbfef06f6901148", "7509ea1a751e70400057bf1afd79876b2630ad0fd1ee2e993ff06a8f1528ca74", 0xe1e7, 0x64728, 0x64410),
        VoldPin("a534a45830cc7d4794f4ee5e0f059c08f4a677f02b7e57e47986e47202ef46fd", "7509ea1a751e70400057bf1afd79876b2630ad0fd1ee2e993ff06a8f1528ca74", 0xe1a7, 0x64728, 0x64410),
        VoldPin("da6af9f4b1152c9ca3b66df5d75ac7a94d4c386d6ce6c991a0151e50e02db4ed", "649cb1e9dd6db10f09a038600fe5818f5542f32f0d0350c43c9404b8ffbbc66d", 0x10e23, 0x83384, 0x6578d),
        VoldPin("db7106d6ff3f45d7b4b2cbb411d6b35233d268b18c9dc971c9bd4166f0836d0b", "649cb1e9dd6db10f09a038600fe5818f5542f32f0d0350c43c9404b8ffbbc66d", 0x10e3f, 0x83384, 0x6578d),
        VoldPin("cd18c5313787c3bd5f182c7bcfb6982d4b23f5629a1c95be41cef2c156d7ebc1", "e24c296c9148f71faa35267e535e65d9ed527206e25d929d371eb400cc8f2279", 0xfd49, 0x758e4, 0x4f882),
        VoldPin("aceec3a938ef2a0445fea8e802d2b19c5aa9f43812fc5c4ada79cc177449dd54", "9f095536c0f612ce6bdaa70cb3cffd418f59e8f010f581496f65e9d47342dd15", 0x12f06, 0xa313c, 0x665b4),
        VoldPin("acb2f2e2ec2baad2336eb0d3de25b6e80dd49afbd242be98be0d9f4ba81ea9fc", "c678f8c861e7da22197e5daf71df2c18076e6ac686f49a10aa3523a89fb220a6", 0x12f57, 0xa313c, 0x666aa),
        VoldPin("a60e511034192a3dc1b7406bd11f1591562061363cab2fbb07f973c24c187b7f", "c678f8c861e7da22197e5daf71df2c18076e6ac686f49a10aa3523a89fb220a6", 0x12f75, 0xa3390, 0x666aa),
    )

    private val SF_QTI_SITES = mapOf(
        "9896c0cba131" to 0x470bc8,
        "a09087821954" to 0x471178,
        "9dd1117ff4ab" to 0x475d24,
        "e5a8726a6687" to 0x452a50,
        "cd253fa4b83b" to 0x452770,
        "b8dc0a4def28" to 0x5d9bb8,
        "57239975c39b" to 0x470a58,
        "1ca3755b692e" to 0x469ff0,
        "492118fbcb25" to 0x471b10,
    )

    private val SF_MTK_SITES = mapOf(
        "f693da9ab9b2" to Triple(0x657250, hex("c80b00b4"), hex("5e000014")),
        "2b227833b558" to Triple(0x65d2b0, hex("c80b00b4"), hex("5e000014")),
    )

    private val SF_MOTO_SITES = mapOf(
        "1ca3755b692e" to listOf(
            Triple(0x51515c, hex("08020034"), hex("10000014")),
            Triple(0x515b08, hex("280a0034"), hex("51000014")),
            Triple(0x4eb9dc, hex("08119f9a"), hex("e8031faa")),
        ),
        "492118fbcb25" to listOf(
            Triple(0x51d1f0, hex("08020034"), hex("10000014")),
            Triple(0x51db9c, hex("280a0034"), hex("51000014")),
            Triple(0x4f3418, hex("08119f9a"), hex("e8031faa")),
        ),
    )

    private val SENSOR_SERVICE_PINS = mapOf(
        "f43b606820527ceca41e989f8863a6fbc60f2b4b7b205f9415c514e0a7ccf826" to listOf(
            Triple(0x18290 + 2 * 5, 0x1dd, 0x1ef),
            Triple(0x18290 + 2 * 36, 0x0fa, 0x1ef),
        ),
        "a06232e1f7e32b630ecd812c87566ec2629540c245aea7d263b55a4b134ef609" to listOf(
            Triple(0x18250 + 2 * 5, 0x1dd, 0x1ef),
            Triple(0x18250 + 2 * 36, 0x0fa, 0x1ef),
        ),
    )

    private val COMPOSER_EXT_PINS = mapOf(
        "ad21236f78393660e11c2b5b28ec6de249d14409b4eda4ed242ff150a37b6bf6" to Triple(
            0x1ca28,
            hex("00d49052"),
            hex("26010014"),
        ),
    )

    /**
     * Patches `/system/bin/vold` and `/system/lib64/service.incremental.so` so the guest's `vold`
     * registers `"gvld"` instead of taking over One UI's `"vold"` (enabling in-place return).
     * Returns `true` only when BOTH binaries were cleanly verified and patched.
     */
    fun patchVoldIfSupported(mntRoot: File, outDir: File): Boolean {
        val voldOut = File(outDir, "vold_patched")
        val incOut = File(outDir, "service.incremental_patched.so")
        voldOut.delete()
        incOut.delete()

        val voldFile = File(mntRoot, "system/bin/vold")
        val incFile = File(mntRoot, "system/lib64/service.incremental.so")
        if (!voldFile.isFile || !incFile.isFile) return false

        val voldBytes = voldFile.readBytes()
        val incBytes = incFile.readBytes()
        if (!isArm64Elf64(voldBytes) || !isArm64Elf64(incBytes)) return false

        val voldSha = Hashes.sha256(voldBytes)
        val incSha = Hashes.sha256(incBytes)

        val pin = VOLD_PINS.firstOrNull { it.voldSha == voldSha && it.incSha == incSha }
        val (nameOff, tryStartOff, incOff) = if (pin != null) {
            if (!matchesAt(voldBytes, pin.voldNameOff, NAME_OLD) ||
                !matchesAt(voldBytes, pin.voldTryStartOff, TRY_START_OLD) ||
                !matchesAt(incBytes, pin.incNameOff, NAME_OLD)
            ) {
                return false
            }
            Triple(pin.voldNameOff, pin.voldTryStartOff, pin.incNameOff)
        } else {
            // Strict structural fallback for novel/updated AOSP & OEM GSIs:
            if (indexOfBytes(voldBytes, "android.system.vold.IVold/default\u0000".toByteArray(Charsets.US_ASCII)) < 0) {
                return false
            }
            val vNames = findAllOccurrences(voldBytes, NAME_OLD)
            val iNames = findAllOccurrences(incBytes, NAME_OLD)
            val tryStarts = findAllInExecutableSegments(voldBytes, TRY_START_OLD)
            if (vNames.size != 1 || iNames.size != 1 || tryStarts.size != 1) {
                return false
            }
            Triple(vNames[0], tryStarts[0], iNames[0])
        }

        NAME_NEW.copyInto(voldBytes, destinationOffset = nameOff)
        TRY_START_NEW.copyInto(voldBytes, destinationOffset = tryStartOff)
        NAME_NEW.copyInto(incBytes, destinationOffset = incOff)

        voldOut.writeBytes(voldBytes)
        voldOut.setExecutable(true, false)
        incOut.writeBytes(incBytes)
        return true
    }

    /**
     * Patches `/system/bin/surfaceflinger` when Qualcomm `IQtiComposer3Client` or MediaTek
     * `IMtkSF_ext` would crash or black-screen on Samsung's composer HAL.
     */
    fun patchSurfaceFlingerIfNeeded(
        mntRoot: File,
        inspection: GsiImageInspector.Inspection,
        outDir: File,
    ): Boolean {
        val dst = File(outDir, "surfaceflinger_patched")
        dst.delete()
        if (inspection.oneUiVersion != null) return false

        val src = File(mntRoot, "system/bin/surfaceflinger")
        if (!src.isFile) return false
        val data = src.readBytes()
        if (!isArm64Elf64(data)) return false

        val sha1Prefix = sha1Hex(data).take(12)
        val hasQti = indexOfBytes(data, "IQtiComposer3Client".toByteArray(Charsets.US_ASCII)) >= 0
        val hasMtk = indexOfBytes(data, "IMtkSF_ext".toByteArray(Charsets.US_ASCII)) >= 0

        val mtk = SF_MTK_SITES[sha1Prefix]
        if (mtk != null) {
            val (moff, mold, mnew) = mtk
            if (!matchesAt(data, moff, mold) || hasQti) return false
            mnew.copyInto(data, destinationOffset = moff)
            var outBytes = data
            val vt = "ro.vivo.device.type\u0000".toByteArray(Charsets.US_ASCII)
            val vn = "ro.oneos.vivo.dtype\u0000".toByteArray(Charsets.US_ASCII)
            val vtHits = findAllOccurrences(outBytes, vt)
            if (vtHits.size == 1 && indexOfBytes(outBytes, vn) < 0) {
                vn.copyInto(outBytes, destinationOffset = vtHits[0])
            }
            dst.writeBytes(outBytes)
            dst.setExecutable(true, false)
            return true
        }
        if (hasMtk) return false
        if (!hasQti) return false

        val pinnedQti = SF_QTI_SITES[sha1Prefix]
        val qtiOff = if (pinnedQti != null) {
            if (!matchesAt(data, pinnedQti, QTI_OLD)) return false
            pinnedQti
        } else {
            // Dynamic structural scan: locate unique `cbz x8, +0x4c` right after `bl AIBinder_getExtension`.
            findDynamicQtiComposerSkipOffset(data) ?: return false
        }

        QTI_NEW.copyInto(data, destinationOffset = qtiOff)
        SF_MOTO_SITES[sha1Prefix]?.forEach { (moff, mold, mnew) ->
            if (matchesAt(data, moff, mold)) mnew.copyInto(data, destinationOffset = moff)
        }
        dst.writeBytes(data)
        dst.setExecutable(true, false)
        return true
    }

    /**
     * Patches pinned vendor libs (`libsensorservice.so`, `libcomposer_ext.so`) and
     * `libbootanimation*.so` (multidisplay support on foldables/covers).
     */
    fun patchPinnedVendorLibsIfMatched(mntRoot: File, outDir: File): List<String> {
        val written = mutableListOf<String>()

        File(mntRoot, "system/lib64/libsensorservice.so").takeIf { it.isFile }?.let { f ->
            val data = f.readBytes()
            val patches = SENSOR_SERVICE_PINS[Hashes.sha256(data)]
            if (patches != null) {
                val bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
                var ok = true
                for ((off, oldVal, _) in patches) {
                    if (off + 2 > data.size || (bb.getShort(off).toInt() and 0xFFFF) != oldVal) {
                        ok = false
                        break
                    }
                }
                if (ok) {
                    for ((off, _, newVal) in patches) bb.putShort(off, newVal.toShort())
                    File(outDir, "libsensorservice_patched.so").writeBytes(data)
                    written += "libsensorservice_patched.so"
                }
            }
        }

        File(mntRoot, "system/system_ext/lib64/libcomposer_ext.so").takeIf { it.isFile }?.let { f ->
            val data = f.readBytes()
            val pin = COMPOSER_EXT_PINS[Hashes.sha256(data)]
            if (pin != null && matchesAt(data, pin.first, pin.second) &&
                matchesAt(data, 0x1cec0, hex("e00d8012")) && matchesAt(data, 0x1ca30, hex("86990094"))
            ) {
                pin.third.copyInto(data, destinationOffset = pin.first)
                File(outDir, "libcomposer_ext_patched.so").writeBytes(data)
                written += "libcomposer_ext_patched.so"
            }
        }

        for (name in listOf("libbootanimation_preapex", "libbootanimation")) {
            val src = File(mntRoot, "system/lib64/$name.so")
            if (!src.isFile) continue
            val data = src.readBytes()
            if (patchBootAnimMultidisplay(data)) {
                val outName = "${name}_patched.so"
                File(outDir, outName).writeBytes(data)
                written += outName
            }
        }

        return written
    }

    /**
     * Port of `switcher/patches/pixel_camera_native.py`: patches `libcamera_client.so` (and
     * `libcameracompatbilityinfo.so` when needed) with One UI's camera binder transaction codes.
     */
    fun patchNativeCameraLibs(
        mntRoot: File,
        hostSdk: Int,
        hostOneUi: Int,
        outDir: File,
        frameworkOneUi95Built: Boolean,
    ): List<String> {
        val written = mutableListOf<String>()
        val clientSrc = File(mntRoot, "system/lib64/libcamera_client.so")
        if (clientSrc.isFile) {
            val out90 = File(outDir, "libcamera_client_patched.so")
            out90.delete()
            runCatching {
                if (patchSingleCameraLib(clientSrc, out90, "host_camera.txt", keepCompat = false, compatAsInt = false)) {
                    written += out90.name
                }
            }.onFailure { out90.delete() }

            if (frameworkOneUi95Built || hostOneUi >= 90500 || hostSdk >= 37) {
                val out95 = File(outDir, "libcamera_client_patched_oneui95.so")
                out95.delete()
                runCatching {
                    if (patchSingleCameraLib(clientSrc, out95, "host_camera_oneui95.txt", keepCompat = true, compatAsInt = false)) {
                        written += out95.name
                    }
                }.onFailure { out95.delete() }
            }
        }

        val compatSrc = File(mntRoot, "system/lib64/libcameracompatbilityinfo.so")
        if (compatSrc.isFile) {
            val outCompat = File(outDir, "libcameracompatbilityinfo_patched.so")
            outCompat.delete()
            runCatching {
                if (patchSingleCameraLib(compatSrc, outCompat, "host_camera.txt", keepCompat = false, compatAsInt = false)) {
                    written += outCompat.name
                }
            }.onFailure { outCompat.delete() }
        }

        return written
    }

    internal fun patchSingleCameraLib(
        src: File,
        dst: File,
        hostTableResource: String,
        keepCompat: Boolean,
        compatAsInt: Boolean,
    ): Boolean {
        val host = readCameraTable(hostTableResource)
        val elf = Elf64(src.readBytes())
        val notToHost = if (keepCompat) emptySet() else setOf("notifyPkgListParamChange")
        val changed = when {
            elf.findSymbols(Regex("^_ZN7android8hardware15BpCameraService")).isNotEmpty() -> {
                patchBp(elf, host, notToHost, compatAsInt) +
                    patchBn(elf, host) +
                    patchCaptureResultExtras(elf, host) +
                    patchCameraStatus(elf)
            }
            elf.findSymbols(Regex("^_ZNK?7android7content3res23CameraCompatibilityInfo")).isNotEmpty() -> {
                if (keepCompat) 0 else patchCompatInfo(elf)
            }
            else -> throw PatchRefusedException("${src.name}: neither libcamera_client.so nor libcameracompatbilityinfo.so")
        }
        if (changed == 0) return false
        dst.writeBytes(elf.buf)
        return true
    }

    private fun readCameraTable(resource: String): Map<String, Map<String, Pair<Int, String>>> {
        val out = linkedMapOf<String, LinkedHashMap<String, Pair<Int, String>>>()
        for (raw in PatchResources.text(resource).lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 4)
            if (parts.size != 4) throw PatchRefusedException("$resource: malformed line '$line'")
            out.getOrPut(parts[0]) { linkedMapOf() }[parts[1]] = parts[2].toInt() to parts[3]
        }
        return out
    }

    private data class BpMethod(val fileOff: Int, val code: Int, val sym: String, val va: Long, val size: Long)

    private fun bpMethods(elf: Elf64, ns: String, cls: String): Map<String, BpMethod> {
        val out = linkedMapOf<String, BpMethod>()
        val rx = Regex("^_ZN$ns${cls.length}$cls(\\d+)(\\w+)E")
        for ((name, fs) in elf.findSymbols(rx)) {
            val m = rx.find(name) ?: continue
            val n = m.groupValues[1].toInt()
            val rest = m.groupValues[2]
            if (rest.length < n) continue
            val meth = rest.substring(0, n)
            if (meth == cls || meth.isEmpty() || (meth[0] in "CD" && meth.getOrNull(1)?.isDigit() == true)) continue
            if (fs.size != 1) throw PatchRefusedException("$cls::$meth: ${fs.size} definitions")
            val (va, size) = fs[0]
            val movs = elf.words(va, size).filter { isMovzW1(it.word) }
            if (movs.isEmpty()) throw PatchRefusedException("$cls::$meth: no mov w1 before transact")
            val last = movs.last()
            if (meth in out) throw PatchRefusedException("$cls::$meth: overloaded")
            out[meth] = BpMethod(last.fileOff, (last.word ushr 5) and 0xFFFF, name, va, size)
        }
        if (out.isEmpty()) throw PatchRefusedException("No $cls methods found")
        return out
    }

    private fun patchBp(
        elf: Elf64,
        host: Map<String, Map<String, Pair<Int, String>>>,
        notToHost: Set<String>,
        compatAsInt: Boolean,
    ): Int {
        var n = 0
        for ((iface, nsCls) in AIDL_BP) {
            val (ns, cls) = nsCls
            val table = host[iface] ?: throw PatchRefusedException("Host table missing $iface")
            for ((meth, info) in bpMethods(elf, ns, cls).toSortedMap()) {
                val h = when {
                    meth in notToHost -> UNUSED_CODE to null
                    meth in table -> table.getValue(meth)
                    meth in GUEST_ONLY_VOID || meth in GUEST_ONLY_STATUS -> UNUSED_CODE to null
                    else -> throw PatchRefusedException("$iface.$meth (${info.code}) is not in host table")
                }
                val (hcode, hsig) = h
                if (hsig != null && CCI_MANGLED in info.sym && CCI_JAVA !in hsig) {
                    if (!compatAsInt) {
                        throw PatchRefusedException("$iface.$meth: guest takes CameraCompatibilityInfo, host expects int")
                    }
                    n += patchBpCompatAsInt(elf, cls, meth, info.sym, info.va, info.size)
                }
                if (hcode != info.code) {
                    elf.putWord(info.fileOff, 0x52800001 or (hcode shl 5))
                    n++
                }
            }
        }
        return n
    }

    private fun patchBpCompatAsInt(elf: Elf64, cls: String, meth: String, sym: String, va: Long, size: Long): Int {
        val pltIface = elf.symToPlt[SYM_WRITE_IFACE]
        val pltWp = elf.symToPlt[SYM_WRITE_PARCELABLE]
        val pltWi = elf.symToPlt[SYM_WRITE_INT32]
        if (pltIface == null || pltWp == null || pltWi == null) {
            throw PatchRefusedException("$cls::$meth: missing Parcel PLT imports")
        }
        val markers = listOf(CCI_MANGLED, "20SessionConfiguration", "22AttributionSourceState")
        val positions = markers.mapNotNull { t -> sym.indexOf(t).takeIf { it >= 0 }?.let { it to t } }.sortedBy { it.first }
        if (positions.isEmpty() || positions[0].second != CCI_MANGLED) {
            throw PatchRefusedException("$cls::$meth: CameraCompatibilityInfo is not first Parcelable input")
        }
        val expectedWp = positions.size
        val ws = elf.words(va, size)
        val ifaceHits = ws.indices.filter { decodeBl(ws[it].va, ws[it].word) == pltIface }
        if (ifaceHits.size != 1) throw PatchRefusedException("$cls::$meth: ${ifaceHits.size} writeInterfaceToken calls")
        val movHits = ws.indices.filter { isMovzW1(ws[it].word) }
        val i0 = ifaceHits[0]
        val i1 = movHits.last()
        val wpHits = (i0 + 1 until i1).filter { decodeBl(ws[it].va, ws[it].word) == pltWp }
        if (wpHits.size == expectedWp - 1) return 0
        if (wpHits.size != expectedWp) {
            throw PatchRefusedException("$cls::$meth: ${wpHits.size} writeParcelable calls (expected $expectedWp)")
        }
        val idx = wpHits[0]
        if (idx < 1 || idx + 1 >= ws.size) throw PatchRefusedException("$cls::$meth: unexpected writeParcelable pos")
        val prev = ws[idx - 1]
        val bl = ws[idx]
        val nxt = ws[idx + 1]
        val isMovX1 = (prev.word and 0xFFE0FFE0.toInt()) == 0xAA0003E0.toInt() && (prev.word and 31) == 1
        val isLdrX1 = (prev.word and 0xFFC0001F.toInt()) == 0xF9400001.toInt()
        if (!isMovX1 && !isLdrX1) throw PatchRefusedException("$cls::$meth: unexpected reg load before writeParcelable")
        if ((nxt.word and 0xFF00001F.toInt()) != 0x35000000) throw PatchRefusedException("$cls::$meth: expected cbnz w0")
        elf.putWord(prev.fileOff, MOV_W1_ZERO)
        elf.putWord(bl.fileOff, encodeBl(bl.va, pltWi))
        return 1
    }

    private data class JumpTable(val minCode: Int, val maxIdx: Int, val defaultVa: Long, val tblVa: Long, val baseVa: Long)

    private fun findJumpTable(ws: List<ElfWord>): JumpTable? {
        val limit = minOf(40, ws.size - 4)
        for (i in 0 until limit) {
            val wt = ws[i]
            val wb = ws[i + 1]
            val wldr = ws[i + 2].word
            val wadd = ws[i + 3].word
            val wbr = ws[i + 4].word
            if ((wt.word and 0x9F000000.toInt()) != 0x10000000 || (wb.word and 0x9F000000.toInt()) != 0x10000000) continue
            val rt = wt.word and 31
            val rb = wb.word and 31
            if (wbr != (0xD61F0000.toInt() or (rb shl 5))) continue
            if ((wldr and 0xFFE0FC00.toInt()) != 0x78607800 || ((wldr ushr 5) and 31) != rt) continue
            val ro = wldr and 31
            val rr = (wldr ushr 16) and 31
            val addOp = wadd and 0xFFE0FC00.toInt()
            if (addOp != 0x8B000800.toInt() && addOp != 0x8B200800.toInt()) continue
            if ((wadd and 31) != rb || ((wadd ushr 5) and 31) != rb || ((wadd ushr 16) and 31) != ro) continue
            var defaultVa: Long? = null
            var maxIdx: Int? = null
            var minCode: Int? = null
            for (j in i - 1 downTo 0) {
                val cur = ws[j]
                if (defaultVa == null && (cur.word and 0xFF00001F.toInt()) == 0x54000008) {
                    defaultVa = cur.va + signExt((cur.word ushr 5) and 0x7FFFF, 19) * 4L
                } else if (maxIdx == null && (cur.word and 0xFFC0001F.toInt()) == 0x7100001F && ((cur.word ushr 5) and 31) == rr) {
                    maxIdx = (cur.word ushr 10) and 0xFFF
                } else if (minCode == null && (cur.word and 0xFFC003E0.toInt()) == 0x51000020 && (cur.word and 31) == rr) {
                    minCode = (cur.word ushr 10) and 0xFFF
                }
            }
            if (defaultVa == null || maxIdx == null || minCode == null) continue
            val tblVa = wt.va + signExt((((wt.word ushr 5) and 0x7FFFF) shl 2) or ((wt.word ushr 29) and 3), 21)
            val baseVa = wb.va + signExt((((wb.word ushr 5) and 0x7FFFF) shl 2) or ((wb.word ushr 29) and 3), 21)
            return JumpTable(minCode, maxIdx, defaultVa, tblVa, baseVa)
        }
        return null
    }

    private fun patchBn(elf: Elf64, host: Map<String, Map<String, Pair<Int, String>>>): Int {
        var n = 0
        for ((iface, triple) in CALLBACKS) {
            val (ns, bp, bn) = triple
            val table = host[iface] ?: continue
            val guest = bpMethods(elf, ns, bp).mapValues { it.value.code }
            val byHost = table.entries.associate { (m, p) -> p.first to m }
            val drop = guest.filter { (m, c) -> c in byHost && byHost[c] != m }.entries.associate { it.value to it.key }
            if (drop.isEmpty()) continue
            val fs = elf.findSymbols(Regex("^_ZN$ns${bn.length}${bn}10onTransactE"))
            if (fs.size != 1 || fs[0].second.size != 1) throw PatchRefusedException("$bn::onTransact not unique")
            val ws = elf.words(fs[0].second[0].first, fs[0].second[0].second)
            val jtab = findJumpTable(ws)
            for ((c, m) in drop.toSortedMap()) {
                val hits = (0 until ws.size - 1).filter { i ->
                    (ws[i].word and (0xFFF shl 10).inv()) == 0x7100003F && ((ws[i].word ushr 10) and 0xFFF) == c
                }
                if (hits.size != 1) {
                    if (hits.isEmpty() && jtab != null) {
                        if (c !in jtab.minCode..(jtab.minCode + jtab.maxIdx)) {
                            throw PatchRefusedException("$bn::onTransact: code $c outside jump table")
                        }
                        val hw = elf.readU16(elf.fileOff(jtab.tblVa) + (c - jtab.minCode) * 2)
                        val caseVa = jtab.baseVa + hw * 4L
                        val firstW = elf.readWord(elf.fileOff(caseVa))
                        val patchVa = if (firstW == BTI_J || firstW == BTI_JC) caseVa + 4L else caseVa
                        val patchOff = elf.fileOff(patchVa)
                        val bDefault = encodeB(patchVa, jtab.defaultVa)
                        if (elf.readWord(patchOff) != bDefault) {
                            elf.putWord(patchOff, bDefault)
                            n++
                        }
                        continue
                    }
                    throw PatchRefusedException("$bn::onTransact: cmp w1, #$c ($m) found ${hits.size} times")
                }
                val bInsn = ws[hits[0] + 1]
                if ((bInsn.word and 0xFC000000.toInt()) == 0x14000000) continue
                if ((bInsn.word and 0xFF000010.toInt()) != 0x54000000 || (bInsn.word and 0xF) !in 0..1) {
                    throw PatchRefusedException("$bn::onTransact: cmp w1, #$c not followed by b.eq/b.ne")
                }
                if ((bInsn.word and 0xF) == 1) {
                    val imm = signExt((bInsn.word ushr 5) and 0x7FFFF, 19)
                    elf.putWord(bInsn.fileOff, 0x14000000 or (imm and 0x3FFFFFF))
                } else {
                    elf.putWord(bInsn.fileOff, NOP)
                }
                n++
            }
        }
        return n
    }

    private fun patchCompatInfo(elf: Elf64): Int {
        val gets = elf.findSymbols(Regex("^_ZNK7android7content3res23CameraCompatibilityInfo35shouldOverrideLensFacingFrontToBackEv$"))
        if (gets.isEmpty()) return 0
        var off: Int? = null
        for (w in elf.words(gets[0].second[0].first, gets[0].second[0].second)) {
            if ((w.word and 0xFFC003FF.toInt()) == 0x39400000) off = (w.word ushr 10) and 0xFFF
        }
        if (off == null) throw PatchRefusedException("shouldOverrideLensFacingFrontToBack: no ldrb")
        val chk = elf.symToPlt["__stack_chk_fail"]
        var n = 0
        for ((rx, isWrite) in listOf(
            Regex("^_ZNK7android7content3res23CameraCompatibilityInfo13writeToParcelEPNS_6ParcelE$") to true,
            Regex("^_ZN7android7content3res23CameraCompatibilityInfo14readFromParcelEPKNS_6ParcelE$") to false,
        )) {
            val fs = elf.findSymbols(rx)
            if (fs.size != 1) throw PatchRefusedException("CameraCompatibilityInfo ${if (isWrite) "write" else "read"}: ${fs.size} defs")
            val ws = elf.words(fs[0].second[0].first, fs[0].second[0].second)
            val bls = ws.indices.filter { i ->
                (ws[i].word and 0xFC000000.toInt()) == 0x94000000.toInt() && (chk == null || decodeBl(ws[i].va, ws[i].word) != chk)
            }
            val mask = if (isWrite) 0x39400001 else 0x91000001.toInt()
            val at = ws.indices.filter { i -> (ws[i].word and 0xFFC0001F.toInt()) == mask && ((ws[i].word ushr 10) and 0xFFF) == off }
            if (at.size != 1) throw PatchRefusedException("CameraCompatibilityInfo: field +0x${off.toString(16)} loaded ${at.size} times")
            if (((at[0] + 1) until minOf(at[0] + 4, ws.size)).any { ws[it].word == NOP } && bls.none { it - at[0] in 1..4 }) continue
            val nxt = bls.filter { it > at[0] }
            if (nxt.isEmpty() || nxt[0] - at[0] > 4 || nxt[0] != bls.last()) {
                throw PatchRefusedException("CameraCompatibilityInfo: sixth field call is not last")
            }
            elf.putWord(ws[nxt[0]].fileOff, NOP)
            n++
        }
        return n
    }

    private fun patchCameraStatus(elf: Elf64): Int {
        val fs = elf.findSymbols(Regex("^_ZN7android8hardware12CameraStatus14readFromParcelEPKNS_6ParcelE$"))
        if (fs.size != 1) return 0
        val ws = elf.words(fs[0].second[0].first, fs[0].second[0].second)
        val r32 = elf.symToPlt["_ZNK7android6Parcel9readInt32EPi"] ?: return 0
        val calls = ws.indices.filter { i -> (ws[i].word and 0xFC000000.toInt()) == 0x94000000.toInt() && decodeBl(ws[i].va, ws[i].word) == r32 }
        if (calls.size == 2) return 0
        if (calls.size != 3) throw PatchRefusedException("CameraStatus::readFromParcel: ${calls.size} readInt32 calls")
        elf.putWord(ws[calls.last()].fileOff, 0x2A1F03E0) // mov w0, wzr
        return 1
    }

    private fun patchCaptureResultExtras(elf: Elf64, host: Map<String, Map<String, Pair<Int, String>>>): Int {
        if (host["android.hardware.camera2.ICameraDeviceUser"]?.containsKey("configureStreams") == true) return 0
        if (elf.findSymbols(Regex(".*MultiResConcurrentReadersStartInfo")).isEmpty()) return 0
        val fs = elf.findSymbols(Regex("^_ZN7android8hardware7camera24impl19CaptureResultExtras14readFromParcelEPKNS_6ParcelE$"))
        if (fs.size != 1) return 0
        val ws = elf.words(fs[0].second[0].first, fs[0].second[0].second)
        val r64 = elf.symToPlt["_ZNK7android6Parcel9readInt64EPl"] ?: return 0
        val r32 = elf.symToPlt["_ZNK7android6Parcel9readInt32EPi"] ?: return 0
        val lastR64 = ws.indexOfLast { decodeBl(it.va, it.word) == r64 }
        if (lastR64 < 0) return 0
        val retZero = ((lastR64 + 1) until minOf(lastR64 + 10, ws.size)).firstOrNull { ws[it].word == 0x2A1F03E0 } ?: return 0
        if (ws[retZero - 1].word == NOP && ((lastR64 + 1) until retZero).all { decodeBl(ws[it].va, ws[it].word) == null }) return 0
        val bls = ((lastR64 + 1) until retZero).mapNotNull { i -> decodeBl(ws[i].va, ws[i].word)?.let { ws[i] to it } }
        if (bls.size != 1) return 0
        val (blWord, tgt) = bls[0]
        if (tgt in elf.pltToSym) return 0
        var readsInt32 = false
        for (hw in elf.words(tgt, 0x100)) {
            if (decodeBl(hw.va, hw.word) == r32) {
                readsInt32 = true
                break
            }
            if (hw.word == 0xD65F03C0.toInt()) break
        }
        if (!readsInt32) return 0
        elf.putWord(blWord.fileOff, NOP)
        return 1
    }

    private fun patchBootAnimMultidisplay(data: ByteArray): Boolean {
        if (!isArm64Elf64(data)) return false
        val elf = Elf64(data)
        val fs = elf.findSymbols(Regex("^_ZN7android13BootAnimation23initDisplaysAndSurfacesEv$"))
        if (fs.size != 1 || fs[0].second.size != 1) return false
        val (va, size) = fs[0].second[0]
        val words = elf.words(va, size - (size % 4))
        val sites = mutableListOf<Pair<Int, Int>>()
        for (i in 0 until words.size - 2) {
            val add = words[i].word
            val cmp = words[i + 1].word
            val beq = words[i + 2].word
            val rd = add and 0x1F
            if ((add and 0xFFFFFC00.toInt()) == 0x91002000.toInt() &&
                (cmp and 0xFFE0FC1F.toInt()) == 0xEB00001F.toInt() &&
                ((cmp ushr 5) and 0x1F) == rd &&
                (beq and 0xFF00001F.toInt()) == 0x54000000
            ) {
                val imm19 = signExt((beq ushr 5) and 0x7FFFF, 19)
                if (imm19 > 0) sites += words[i + 2].fileOff to imm19
            }
        }
        for (i in 0 until words.size - 3) {
            val add = words[i].word
            val subs = words[i + 2].word
            val beq = words[i + 3].word
            val ra = add and 0x1F
            if ((add and 0xFFFFFC00.toInt()) == 0x91002000.toInt() &&
                (subs and 0xFFE0FC00.toInt()) == 0xEB000000.toInt() &&
                ((subs ushr 16) and 0x1F) == ra &&
                (beq and 0xFF00001F.toInt()) == 0x54000000
            ) {
                val imm19 = signExt((beq ushr 5) and 0x7FFFF, 19)
                if (imm19 in 1..15) sites += words[i + 3].fileOff to imm19
            }
        }
        if (sites.size != 1) return false
        val (off, imm) = sites[0]
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(off, 0x14000000 or (imm and 0x3FFFFFF))
        return true
    }

    private fun findDynamicQtiComposerSkipOffset(data: ByteArray): Int? {
        val elf = runCatching { Elf64(data) }.getOrNull() ?: return null
        val getExtPlt = elf.symToPlt["AIBinder_getExtension"] ?: return null
        val hits = mutableListOf<Int>()
        for (seg in elf.execLoads) {
            val ws = elf.words(seg.va, seg.fileSz - (seg.fileSz % 4))
            for (i in 0 until ws.size - 6) {
                if (decodeBl(ws[i].va, ws[i].word) != getExtPlt) continue
                for (j in i + 1..minOf(i + 6, ws.size - 2)) {
                    if (ws[j].word == 0xB4000268.toInt() && // cbz x8, +0x4c
                        (ws[j + 1].word and 0xFC000000.toInt()) == 0x94000000.toInt()
                    ) {
                        hits += ws[j].fileOff
                        break
                    }
                }
            }
        }
        return hits.singleOrNull()
    }

    private fun findAllInExecutableSegments(data: ByteArray, needle: ByteArray): List<Int> {
        val elf = runCatching { Elf64(data) }.getOrNull() ?: return emptyList()
        val hits = mutableListOf<Int>()
        for (seg in elf.execLoads) {
            var pos = seg.fileOff.toInt()
            val end = minOf(data.size, (seg.fileOff + seg.fileSz).toInt())
            while (pos + needle.size <= end) {
                if (matchesAt(data, pos, needle)) hits += pos
                pos += 4
            }
        }
        return hits
    }

    private data class ElfLoad(val va: Long, val fileOff: Long, val fileSz: Long, val flags: Int)
    private data class ElfWord(val va: Long, val fileOff: Int, val word: Int)

    private class Elf64(val buf: ByteArray) {
        val loads: List<ElfLoad>
        val execLoads: List<ElfLoad>
        val funcs = linkedMapOf<String, MutableList<Pair<Long, Long>>>()
        val pltToSym = linkedMapOf<Long, String>()
        val symToPlt = linkedMapOf<String, Long>()
        private val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)

        init {
            if (!isArm64Elf64(buf)) throw PatchRefusedException("Not an aarch64 ELF64 binary")
            val phoff = bb.getLong(0x20)
            val shoff = bb.getLong(0x28)
            val phentsize = bb.getShort(0x36).toInt() and 0xFFFF
            val phnum = bb.getShort(0x38).toInt() and 0xFFFF
            val shentsize = bb.getShort(0x3A).toInt() and 0xFFFF
            val shnum = bb.getShort(0x3C).toInt() and 0xFFFF
            val shstrndx = bb.getShort(0x3E).toInt() and 0xFFFF

            val ls = mutableListOf<ElfLoad>()
            for (i in 0 until phnum) {
                val base = (phoff + i * phentsize).toInt()
                val type = bb.getInt(base)
                val flags = bb.getInt(base + 4)
                val off = bb.getLong(base + 8)
                val va = bb.getLong(base + 16)
                val filesz = bb.getLong(base + 32)
                if (type == 1) ls += ElfLoad(va, off, filesz, flags)
            }
            loads = ls
            execLoads = ls.filter { (it.flags and 1) != 0 }

            data class Sec(val nameOff: Int, val type: Int, val addr: Long, val off: Long, val size: Long, val link: Int)
            val secs = (0 until shnum).map { i ->
                val b = (shoff + i * shentsize).toInt()
                Sec(bb.getInt(b), bb.getInt(b + 4), bb.getLong(b + 16), bb.getLong(b + 24), bb.getLong(b + 32), bb.getInt(b + 40))
            }
            val secByName = linkedMapOf<String, Sec>()
            if (shstrndx in secs.indices) {
                val shstr = secs[shstrndx].off.toInt()
                for (s in secs) secByName[cstr(shstr + s.nameOff)] = s
            }
            val dynsyms = mutableListOf<String>()
            for (s in secs) {
                if (s.type != 11 && s.type != 2) continue // SHT_DYNSYM or SHT_SYMTAB
                if (s.link !in secs.indices) continue
                val stroff = secs[s.link].off.toInt()
                val count = (s.size / 24).toInt()
                for (j in 0 until count) {
                    val e = (s.off + j * 24).toInt()
                    val nm = bb.getInt(e)
                    val info = buf[e + 4].toInt() and 0xFF
                    val shndx = bb.getShort(e + 6).toInt() and 0xFFFF
                    val value = bb.getLong(e + 8)
                    val size = bb.getLong(e + 16)
                    val sname = cstr(stroff + nm)
                    if (s.type == 11) dynsyms += sname
                    if (shndx != 0 && size > 0 && (info and 0xF) == 2) {
                        funcs.getOrPut(sname) { mutableListOf() } += value to size
                    }
                }
            }
            val gotToSym = linkedMapOf<Long, String>()
            for (rname in listOf(".rela.plt", ".rela.dyn")) {
                val rs = secByName[rname] ?: continue
                val count = (rs.size / 24).toInt()
                for (j in 0 until count) {
                    val e = (rs.off + j * 24).toInt()
                    val rOff = bb.getLong(e)
                    val rInfo = bb.getLong(e + 8)
                    val si = (rInfo ushr 32).toInt()
                    if (si in dynsyms.indices) gotToSym[rOff] = dynsyms[si]
                }
            }
            val ps = secByName[".plt"]
            if (ps != null) {
                var off = 0L
                while (off + 8 <= ps.size) {
                    val pOff = (ps.off + off).toInt()
                    val w = bb.getInt(pOff)
                    if ((w and 0x9F00001F.toInt()) == 0x90000010.toInt()) {
                        val w2 = bb.getInt(pOff + 4)
                        if ((w2 and 0xFFC003FF.toInt()) == 0xF9400211.toInt()) {
                            val imm = signExt((((w ushr 5) and 0x7FFFF) shl 2) or ((w ushr 29) and 3), 21)
                            val va = ps.addr + off
                            val got = (va and -0x1000L) + (imm.toLong() shl 12) + (((w2 ushr 10) and 0xFFF) * 8L)
                            val sym = gotToSym[got]
                            if (sym != null) {
                                pltToSym[va] = sym
                                symToPlt.putIfAbsent(sym, va)
                            }
                        }
                    }
                    off += 4
                }
            }
        }

        private fun cstr(offset: Int): String {
            var end = offset
            while (end < buf.size && buf[end] != 0.toByte()) end++
            return String(buf, offset, end - offset, Charsets.US_ASCII)
        }

        fun fileOff(va: Long): Int {
            for (l in loads) {
                if (va >= l.va && va < l.va + l.fileSz) return (va - l.va + l.fileOff).toInt()
            }
            throw PatchRefusedException("Address 0x${va.toString(16)} is in no PT_LOAD segment")
        }

        fun words(va: Long, size: Long): List<ElfWord> {
            val base = fileOff(va)
            val n = (size / 4).toInt()
            val out = ArrayList<ElfWord>(n)
            for (i in 0 until n) {
                out += ElfWord(va + i * 4L, base + i * 4, bb.getInt(base + i * 4))
            }
            return out
        }

        fun readWord(fileOff: Int): Int = bb.getInt(fileOff)
        fun readU16(fileOff: Int): Int = bb.getShort(fileOff).toInt() and 0xFFFF
        fun putWord(fileOff: Int, word: Int) { bb.putInt(fileOff, word) }
        fun findSymbols(rx: Regex): List<Pair<String, List<Pair<Long, Long>>>> =
            funcs.entries.filter { rx.containsMatchIn(it.key) }.map { it.key to it.value }
    }

    private fun isArm64Elf64(b: ByteArray): Boolean =
        b.size >= 0x40 &&
            b[0] == 0x7F.toByte() && b[1] == 'E'.code.toByte() && b[2] == 'L'.code.toByte() && b[3] == 'F'.code.toByte() &&
            b[4] == 2.toByte() && b[5] == 1.toByte() &&
            (ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).getShort(0x12).toInt() and 0xFFFF) == 183

    private fun isMovzW1(w: Int): Boolean = (w and 0xFFE0001F.toInt()) == 0x52800001

    private fun signExt(value: Int, bits: Int): Int {
        val shift = 32 - bits
        return (value shl shift) shr shift
    }

    private fun decodeBl(pc: Long, w: Int): Long? {
        if ((w and 0xFC000000.toInt()) != 0x94000000.toInt()) return null
        return pc + signExt(w and 0x3FFFFFF, 26) * 4L
    }

    private fun encodeBl(pc: Long, target: Long): Int {
        val diff = target - pc
        if ((diff and 3L) != 0L) throw PatchRefusedException("Unaligned BL target")
        val imm = diff shr 2
        if (imm < -(1L shl 25) || imm >= (1L shl 25)) throw PatchRefusedException("BL target out of range")
        return 0x94000000.toInt() or (imm.toInt() and 0x3FFFFFF)
    }

    private fun encodeB(pc: Long, target: Long): Int {
        val diff = target - pc
        if ((diff and 3L) != 0L) throw PatchRefusedException("Unaligned B target")
        val imm = diff shr 2
        if (imm < -(1L shl 25) || imm >= (1L shl 25)) throw PatchRefusedException("B target out of range")
        return 0x14000000 or (imm.toInt() and 0x3FFFFFF)
    }

    private fun matchesAt(hay: ByteArray, off: Int, needle: ByteArray): Boolean {
        if (off < 0 || off + needle.size > hay.size) return false
        for (i in needle.indices) if (hay[off + i] != needle[i]) return false
        return true
    }

    private fun indexOfBytes(hay: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..(hay.size - needle.size)) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun findAllOccurrences(hay: ByteArray, needle: ByteArray): List<Int> {
        val hits = mutableListOf<Int>()
        var i = 0
        outer@ while (i <= hay.size - needle.size) {
            for (j in needle.indices) {
                if (hay[i + j] != needle[j]) {
                    i++
                    continue@outer
                }
            }
            hits += i
            i += needle.size
        }
        return hits
    }

    private fun sha1Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-1").digest(data).joinToString("") { "%02x".format(it) }

    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}
