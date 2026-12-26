package com.fahadali.oneos.core.model

import java.util.Locale

/**
 * User-added custom GSI images and user-supplied updates for built-in catalog GSIs.
 *
 * Kept empty by default (all JVM tests against [Images.ALL], [PackageSets.ALL] and
 * [Profiles.BUILT_IN] see the exact built-in catalog); populated at app start from
 * `filesDir/custom-gsis.json` and updated whenever the user adds, updates, or resets
 * a GSI image.
 *
 * Every custom or updated GSI:
 * - maps to a matched donor [PackageSet] for the user's [PhoneProfile] and host SDK,
 *   inheriting its per-device fixes (`OneOSGuest.apk`, static RROs, Samsung Camera
 *   `samcam*.tar` kits, Fold8 relays, One UI 8 `a17_connectivity_native.tar`, etc.);
 * - generates its own `services_patched.jar`, `framework_patched*.jar`,
 *   `telephony-common_patched.jar`, OEM guard jars, `vold_patched`,
 *   `surfaceflinger_patched`, `libcamera_client_patched*.so`, `guards.txt` and
 *   `*_payload.img` directly from the user's image via the on-device patch engine.
 */
data class CustomGsiEntry(
    /** Stable image ID: either a new `<prefix>-custom-<slug>` ID or an existing built-in [ImageRef.id] when updating. */
    val id: String,
    /** Dynamic package set ID (`custom-<slug>`), matching `oneos_root.sh`'s `custom-*` staging path. */
    val setId: String,
    /** True when this entry overrides/updates an existing built-in [Images.ALL] entry in place (preserving `/data`). */
    val updatesBuiltIn: Boolean,
    /** User-facing system name, e.g. "crDroid 12" or the built-in system's name. */
    val name: String,
    /** Build/variant subtitle, e.g. "Custom GSI" or "Updated · 20261225". */
    val variant: String?,
    val shortName: String,
    val label: String,
    val blurb: String,
    val family: SystemFamily,
    val sdk: Int,
    val buildId: String,
    /** Persisted SAF URI or file path of the user-selected `.img` / `.img.gz` / `.img.xz` / `.zip`. */
    val sourceUri: String,
    val sourceName: String,
    val sourceBytes: Long,
    /** Unpacked raw ext4/EROFS size and SHA-256 once staged (placeholder values before first setup). */
    val rawBytes: Long,
    val rawSha256: String,
    val googleServices: Boolean,
    val presentsGms: Boolean,
    /** Preferred donor [PackageSet.id] per profile (or fallback donor family); resolved per [PhoneProfile] at runtime. */
    val preferredDonorSetId: String? = null,
    /** Whether this dynamic set carries One UI 8 (`-a16`) extra payloads + One UI 8/8.5 camera bridges for an SDK 37 image. */
    val a17OnA16Ready: Boolean = false,
    /** Exact `<name> -> <sha256>` manifest of the prepared custom package set (generated files + inherited donor files). */
    val stagedFiles: Map<String, String> = emptyMap(),
    /** Approximate total bytes of [stagedFiles], for free-space checks. */
    val stagedFilesBytes: Long = 650_000_000L,
    val addedAtEpochSec: Long = 0L,
) {
    fun toImageRef(base: ImageRef? = null): ImageRef {
        val effRawBytes = if (rawBytes > 0L) rawBytes else (base?.rawBytes ?: (sourceBytes.coerceAtLeast(1_073_741_824L)))
        val effRawSha = if (HEX64.matches(rawSha256)) rawSha256.lowercase(Locale.ROOT) else "0".repeat(64)
        val effGzBytes = if (sourceBytes > 0L) sourceBytes else (base?.gzBytes ?: effRawBytes)
        return ImageRef(
            id = id,
            label = label.ifBlank { "$name (${sourceName.ifBlank { "Custom GSI" }})" },
            shortName = shortName.ifBlank { base?.shortName ?: name },
            name = name.ifBlank { base?.name ?: "Custom GSI" },
            variant = variant ?: if (updatesBuiltIn) "Updated build" else "Custom GSI",
            blurb = blurb.ifBlank {
                if (updatesBuiltIn) "User-updated GSI build with on-device safety patches and device fixes."
                else "Custom GSI imported on this device with OneOS safety guards and device fixes."
            },
            downloadUrl = base?.downloadUrl,
            sdk = sdk,
            buildId = buildId.ifBlank { "Custom" },
            gzName = sourceName.ifBlank { base?.gzName ?: "$id.img" },
            gzBytes = effGzBytes,
            gzSha256 = effRawSha,
            rawBytes = effRawBytes,
            rawSha256 = effRawSha,
            testedOn = base?.testedOn,
            cpuRequired = emptyList(),
            cpuUsedByApps = emptyList(),
            googleServices = googleServices,
            presentsGms = presentsGms,
            family = family,
        )
    }

    fun toPackageSet(donor: PackageSet?): PackageSet {
        val files: List<PackageFile> = if (stagedFiles.isNotEmpty()) {
            stagedFiles.keys.sorted().map { name -> PackageFile(name, CustomGsiRegistry.roleForFile(name, donor)) }
        } else {
            // Pre-setup placeholder satisfying PackageSet invariants (common payloads + services_patched.jar + guards.txt + donor fixes).
            val base = linkedMapOf<String, FileRole>()
            base["services_patched.jar"] = FileRole.GUARD_JAR
            base["guards.txt"] = FileRole.GUARDS
            for (p in COMMON_PAYLOADS) base["${p}_payload.img"] = FileRole.APEX_PAYLOAD
            if (presentsGms) base[PackageSets.GMS_PAYLOAD] = FileRole.APEX_PAYLOAD
            donor?.let { d ->
                for (df in CustomGsiRegistry.inheritableDonorFiles(d)) {
                    base.putIfAbsent(df.name, df.role)
                }
            }
            base.putIfAbsent(PackageSets.GUEST_APP, FileRole.GUEST_APP)
            base.entries.map { (n, r) -> PackageFile(n, r) }
        }
        return PackageSet(
            id = setId,
            imageId = id,
            sourceDir = "custom/$setId",
            files = files,
            omitted = listOf(PackageSets.TETHERING),
            approxBytes = stagedFilesBytes.coerceAtLeast(350_000_000L),
            hasReturnApp = files.any { it.name == PackageSets.GUEST_APP },
        )
    }

    companion object {
        private val HEX64 = Regex("^[0-9a-fA-F]{64}$")
        private val COMMON_PAYLOADS = listOf(
            "art", "i18n", "runtime", "sdkext", "crashrecovery", "extservices", "permission", "wifi",
            "appsearch", "mediaprovider", "adservices", "rkpd", "healthfitness", "ondevicepersonalization",
            "configinfrastructure",
        )
    }
}

object CustomGsiRegistry {
    @Volatile
    private var entries: List<CustomGsiEntry> = emptyList()

    fun allEntries(): List<CustomGsiEntry> = entries

    fun isEmpty(): Boolean = entries.isEmpty()

    fun replaceAll(newEntries: List<CustomGsiEntry>) {
        entries = newEntries.toList()
    }

    fun clear() {
        entries = emptyList()
    }

    fun byImageId(imageId: String): CustomGsiEntry? = entries.firstOrNull { it.id == imageId }

    fun bySetId(setId: String): CustomGsiEntry? = entries.firstOrNull { it.setId == setId }

    fun isCustomSetId(setId: String): Boolean = setId.startsWith("custom-") && CUSTOM_SET_RE.matches(setId)

    fun isA17OnA16Set(setId: String): Boolean = bySetId(setId)?.a17OnA16Ready == true

    /** Active image catalog: built-in [Images.ALL] (with any user-updated overrides applied) plus user-added custom GSIs. */
    fun activeImages(builtIn: List<ImageRef> = Images.ALL): List<ImageRef> {
        val snap = entries
        if (snap.isEmpty()) return builtIn
        val byId = snap.associateBy { it.id }
        val replaced = builtIn.map { b ->
            val upd = byId[b.id]
            if (upd != null && upd.updatesBuiltIn) upd.toImageRef(b) else b
        }
        val builtInIds = builtIn.map { it.id }.toSet()
        val added = snap.filter { !it.updatesBuiltIn && it.id !in builtInIds }.map { it.toImageRef(null) }
        return replaced + added
    }

    /** Active package sets: built-in [PackageSets.ALL] plus dynamic `custom-*` sets. */
    fun activePackageSets(builtIn: List<PackageSet> = PackageSets.ALL): List<PackageSet> {
        val snap = entries
        if (snap.isEmpty()) return builtIn
        val dynamic = snap.map { e ->
            val donor = e.preferredDonorSetId?.let { id -> builtIn.firstOrNull { it.id == id } }
            e.toPackageSet(donor)
        }
        return builtIn + dynamic
    }

    /** Active profiles: each [PhoneProfile] updated with any built-in GSI overrides and appended custom GSIs. */
    fun activeProfiles(
        builtIn: List<PhoneProfile> = Profiles.BUILT_IN,
        hostSdk: Int = Experimental.hostSdk,
    ): List<PhoneProfile> {
        val snap = entries
        if (snap.isEmpty()) return builtIn
        val updates = snap.filter { it.updatesBuiltIn }.associateBy { it.id }
        val customs = snap.filter { !it.updatesBuiltIn }
        return builtIn.map { p -> augmentProfile(p, updates, customs, hostSdk) }
    }

    fun augmentProfile(
        profile: PhoneProfile,
        hostSdk: Int = Experimental.hostSdk,
    ): PhoneProfile {
        val snap = entries
        if (snap.isEmpty()) return profile
        val updates = snap.filter { it.updatesBuiltIn }.associateBy { it.id }
        val customs = snap.filter { !it.updatesBuiltIn }
        return augmentProfile(profile, updates, customs, hostSdk)
    }

    private fun augmentProfile(
        profile: PhoneProfile,
        updates: Map<String, CustomGsiEntry>,
        customs: List<CustomGsiEntry>,
        hostSdk: Int,
    ): PhoneProfile {
        var changed = false
        val mappedChoices = profile.choices.map { c ->
            val u = updates[c.imageId]
            if (u != null) {
                changed = true
                ImageChoice(c.imageId, u.setId, tested = false)
            } else {
                c
            }
        }.toMutableList()
        val existingIds = mappedChoices.map { it.imageId }.toSet()
        for (custom in customs) {
            if (custom.id !in existingIds) {
                // Only offer SDK-compatible custom GSIs on this host (same SDK, or SDK 37 on SDK 36 when a17OnA16 is on).
                val sdkOk = hostSdk <= 0 || custom.sdk == hostSdk ||
                    (hostSdk == Experimental.A16_HOST_SDK && custom.sdk == Experimental.A17_IMAGE_SDK && Experimental.a17OnA16)
                if (sdkOk) {
                    mappedChoices += ImageChoice(custom.id, custom.setId, tested = false)
                    changed = true
                }
            }
        }
        return if (changed) profile.copy(choices = mappedChoices) else profile
    }

    /**
     * Selects the best built-in donor [PackageSet] on [profile] for [family] (and [existingBuiltInImageId] when updating
     * an existing catalog GSI), preserving per-device RROs, Samsung Camera `samcam*.tar` kits, Fold8 hinge relays, and
     * One UI 8 `-a16` connectivity bridges.
     */
    fun selectDonorSet(
        profile: PhoneProfile?,
        family: SystemFamily,
        guestSdk: Int,
        hostSdk: Int = Experimental.hostSdk,
        existingBuiltInImageId: String? = null,
    ): PackageSet {
        val wantA16 = hostSdk == Experimental.A16_HOST_SDK && guestSdk == Experimental.A17_IMAGE_SDK
        if (profile != null && existingBuiltInImageId != null) {
            // Look up against the unmodified built-in profile first so we always find the original donor set.
            val rawProfile = Profiles.BUILT_IN.firstOrNull { it.id == profile.id } ?: profile
            rawProfile.choice(existingBuiltInImageId)?.packageSetId?.let { setId ->
                PackageSets.ALL.firstOrNull { it.id == setId }?.let { return it }
            }
        }
        if (profile != null) {
            val rawProfile = Profiles.BUILT_IN.firstOrNull { it.id == profile.id } ?: profile
            // Exact family match on this device profile first.
            val familyChoice = rawProfile.choices.firstOrNull { c ->
                val img = Images.ALL.firstOrNull { it.id == c.imageId }
                img != null && img.family == family && (!wantA16 || c.packageSetId.endsWith("-a16"))
            } ?: rawProfile.choices.firstOrNull { c ->
                val img = Images.ALL.firstOrNull { it.id == c.imageId }
                img != null && img.family == family
            }
            if (familyChoice != null) {
                PackageSets.ALL.firstOrNull { it.id == familyChoice.packageSetId }?.let { return it }
            }
            // Fallback to AOSP-family donor on this profile (LineageOS / PixelOS / Evolution X / Infinity-X / Pixel).
            val aospFamilies = setOf(SystemFamily.LINEAGE, SystemFamily.PIXELOS, SystemFamily.PIXEL, SystemFamily.INFINITYX)
            val aospChoice = rawProfile.choices.firstOrNull { c ->
                val img = Images.ALL.firstOrNull { it.id == c.imageId }
                img != null && img.family in aospFamilies && (!wantA16 || c.packageSetId.endsWith("-a16"))
            } ?: rawProfile.choices.firstOrNull { c ->
                val img = Images.ALL.firstOrNull { it.id == c.imageId }
                img != null && img.family in aospFamilies
            }
            if (aospChoice != null) {
                PackageSets.ALL.firstOrNull { it.id == aospChoice.packageSetId }?.let { return it }
            }
        }
        // Global fallback by family & host SDK.
        return when (family) {
            SystemFamily.COLOROS -> if (wantA16) PackageSets.X9U_IN_1105_A16 else if (profile?.form == FormFactor.FOLD) PackageSets.N6_F8U else PackageSets.X9U_IN_1105_SULTRA
            SystemFamily.OXYGENOS -> if (guestSdk == 36) PackageSets.OXYGEN16 else PackageSets.OXYGEN17_PAD
            SystemFamily.HYPEROS -> if (wantA16) PackageSets.HYPER_HK_A16 else PackageSets.HYPER_HK
            SystemFamily.ORIGINOS -> if (wantA16) PackageSets.ORIGINOS_A16 else PackageSets.ORIGINOS
            SystemFamily.NOTHING -> if (wantA16) PackageSets.NOTHING_A_A16 else PackageSets.NOTHING_A
            SystemFamily.ONEUI -> if (wantA16) PackageSets.ONEUI95_A16 else if (profile?.id == Profiles.ID_FOLD8 || profile?.id == Profiles.ID_F8U) PackageSets.ONEUI95_F8 else PackageSets.ONEUI95
            SystemFamily.MOTOROLA -> PackageSets.HELLOUI17
            SystemFamily.INFINITYX -> if (wantA16) PackageSets.INFINITYX_A16 else PackageSets.INFINITYX
            SystemFamily.PIXELOS -> if (wantA16) PackageSets.PIXELOS_A16 else PackageSets.PIXELOS
            SystemFamily.PIXEL -> if (wantA16) PackageSets.EVOX_A16 else if (profile?.form == FormFactor.FOLD) PackageSets.PIXEL_F8U else PackageSets.EVOX
            SystemFamily.LINEAGE -> if (wantA16) PackageSets.LINEAGE_A16 else PackageSets.LINEAGE
        }
    }

    /**
     * Prefix for a custom GSI's image ID so runtime shell scripts (`boot_status.sh`,
     * `oneos_switch.sh` thermal maps, `guest_prepare.sh`) recognize its OS family.
     */
    fun imageIdPrefix(family: SystemFamily): String = when (family) {
        SystemFamily.COLOROS -> "coloros17"
        SystemFamily.PIXEL -> "pixel"
        SystemFamily.INFINITYX -> "infinityx"
        SystemFamily.HYPEROS -> "hyperos"
        SystemFamily.NOTHING -> "nothingos5"
        SystemFamily.OXYGENOS -> "oxygenos"
        SystemFamily.ORIGINOS -> "originos7"
        SystemFamily.LINEAGE -> "lineage"
        SystemFamily.ONEUI -> "oneui95"
        SystemFamily.PIXELOS -> "pixelos17"
        SystemFamily.MOTOROLA -> "helloui17"
    }

    /**
     * Donor [PackageSet] files that are device/OS addons rather than build-pinned framework jars/APEXes
     * from the donor's own system image. Build-specific SystemUI/Launcher replacements without a
     * `.src_sha256` guard are excluded so they never bind over a newer/custom GSI build's SystemUI.
     */
    fun inheritableDonorFiles(donor: PackageSet): List<PackageFile> {
        val names = donor.names.toSet()
        return donor.files.filter { f ->
            when (f.role) {
                FileRole.GUEST_APP, FileRole.RRO -> true
                FileRole.GUEST_FIX -> {
                    when {
                        f.name in SAFE_STANDALONE_GUEST_FIXES -> true
                        f.name.startsWith("samcam") && f.name.endsWith(".tar") -> true
                        f.name.endsWith(".src_sha256") -> {
                            val base = f.name.removeSuffix(".src_sha256")
                            base in names
                        }
                        "${f.name}.src_sha256" in names -> true
                        else -> false
                    }
                }
                else -> false
            }
        }
    }

    fun roleForFile(name: String, donor: PackageSet? = null): FileRole {
        donor?.file(name)?.role?.let { r ->
            if (r == FileRole.RRO || r == FileRole.GUEST_APP || r == FileRole.GUEST_FIX) return r
        }
        return when {
            name == "guards.txt" -> FileRole.GUARDS
            name == PackageSets.GUEST_APP -> FileRole.GUEST_APP
            name == "vold_patched" -> FileRole.GUARD_EXECUTABLE
            name == "surfaceflinger_patched" -> FileRole.SURFACEFLINGER
            name == "oneos-telephony.jar" -> FileRole.INJECTION_JAR
            name == "oneos-telephony.sha256" -> FileRole.INJECTION_SHA256
            name.endsWith("_payload.img") -> FileRole.APEX_PAYLOAD
            name in GUARD_JARS -> FileRole.GUARD_JAR
            name in GUARD_LIBRARIES -> FileRole.GUARD_LIBRARY
            name.endsWith("_patched.jar") -> FileRole.FRAMEWORK_JAR
            name.startsWith("OneOS") && name.endsWith(".apk") -> FileRole.RRO
            else -> FileRole.GUEST_FIX
        }
    }

    private val CUSTOM_SET_RE = Regex("^custom-[a-z0-9][a-z0-9-]{0,48}$")

    private val SAFE_STANDALONE_GUEST_FIXES = setOf(
        "Fold8AngleRelay.dex",
        PackageSets.A17_CONNECTIVITY_NATIVE,
        "socket_exec",
        "OneOSCameraProcessingStub.apk",
        "oneui_floating_add.txt",
        "oneos-apex-requires.txt",
        "oneos-vivo-features.txt",
        "oplus_odm_ai.tar",
        PackageSets.THEME_STORE_APK,
        "GlobalVerifiedAddons.tar",
        "nothing_customringtone.tar",
        "nothing_product_media.tar",
    )

    private val GUARD_JARS = setOf(
        "services_patched.jar",
        "framework_patched.jar",
        "framework_patched_oneui95.jar",
        "framework_patched_oneui8.jar",
        "framework_patched_oneui85.jar",
        "telephony-common_patched.jar",
        "oplus-services_patched.jar",
        "oplus-framework_patched.jar",
        "miui-services_patched.jar",
        "apprecovery.proinstaller_patched.jar",
        "miui-wifi-service_patched.jar",
        "miui-telephony-common_patched.jar",
        "miui-framework_patched.jar",
        "vivo-services_patched.jar",
        "vivo-telephony-common-platform-ex_patched.jar",
    )

    private val GUARD_LIBRARIES = setOf(
        "service.incremental_patched.so",
        "libcamera_client_patched.so",
        "libcamera_client_patched_oneui95.so",
        "libcamera_client_patched_oneui8.so",
        "libcamera_client_patched_oneui85.so",
        "libcameracompatbilityinfo_patched.so",
        "libsurfaceflinger_patched.so",
    )
}
