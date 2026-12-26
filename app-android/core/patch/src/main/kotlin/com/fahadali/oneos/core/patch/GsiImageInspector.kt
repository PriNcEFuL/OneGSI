package com.fahadali.oneos.core.patch

import com.fahadali.oneos.core.model.SystemFamily
import java.io.File
import java.util.Locale

/**
 * Inspects a read-only mounted GSI filesystem tree (`mntRoot`) to validate that it is an
 * arm64 Android 16/17+ system image and determine its [SystemFamily], SDK, display name,
 * build ID, OEM framework jars, and Google Play services layout.
 */
object GsiImageInspector {
    data class Inspection(
        val sdk: Int,
        val codename: String,
        val buildId: String,
        val fingerprint: String,
        val detectedName: String,
        val family: SystemFamily,
        val oneUiVersion: Int?,
        val hasGmsSystemApex: Boolean,
        val hasBuiltInGmsApp: Boolean,
        val hasOplusServices: Boolean,
        val hasMiuiServices: Boolean,
        val hasVivoServices: Boolean,
        val hasNtTelephony: Boolean,
        val hasFrameworkTelecom: Boolean,
        val props: Map<String, String>,
    ) {
        val googleServices: Boolean
            get() = hasGmsSystemApex || hasBuiltInGmsApp || family == SystemFamily.LINEAGE || family == SystemFamily.COLOROS
        val presentsGms: Boolean
            get() = hasGmsSystemApex
    }

    class InvalidGsiException(message: String) : IllegalArgumentException(message)

    fun inspect(mntRoot: File, familyOverride: SystemFamily? = null): Inspection {
        val systemBuildProp = File(mntRoot, "system/build.prop")
        if (!systemBuildProp.isFile) {
            throw InvalidGsiException("Mounted image has no /system/build.prop: not a valid Android GSI system image.")
        }
        val servicesJar = File(mntRoot, "system/framework/services.jar")
        val frameworkJar = File(mntRoot, "system/framework/framework.jar")
        if (!servicesJar.isFile || !frameworkJar.isFile) {
            throw InvalidGsiException("Mounted image lacks /system/framework/services.jar or framework.jar.")
        }

        val props = linkedMapOf<String, String>()
        for (rel in listOf(
            "system/build.prop",
            "system/product/etc/build.prop",
            "product/etc/build.prop",
            "system/system_ext/etc/build.prop",
            "system_ext/etc/build.prop",
            "my_manifest/build.prop",
            "system/etc/prop.default",
        )) {
            val f = File(mntRoot, rel)
            if (f.isFile) parsePropsInto(f, props)
        }

        val abi64 = props["ro.system.product.cpu.abilist64"]
            ?: props["ro.product.cpu.abilist64"]
            ?: props["ro.product.system.abi"]
            ?: ""
        val hasLinker64 = File(mntRoot, "system/bin/linker64").exists() ||
            File(mntRoot, "system/bin/bootstrap/linker64").exists()
        if (!abi64.contains("arm64") && !hasLinker64) {
            throw InvalidGsiException("GSI is not 64-bit arm64-v8a (abilist64='$abi64').")
        }

        val sdk = (props["ro.system.build.version.sdk"] ?: props["ro.build.version.sdk"])?.trim()?.toIntOrNull()
            ?: throw InvalidGsiException("Could not read ro.build.version.sdk from /system/build.prop.")
        if (sdk < 36) {
            throw InvalidGsiException("GSI is Android SDK $sdk; OneOS supports Android 16 (SDK 36) and Android 17+ (SDK 37) images.")
        }

        val codename = (props["ro.system.build.version.codename"] ?: props["ro.build.version.codename"] ?: "REL").trim()
        val buildId = (props["ro.system.build.id"] ?: props["ro.build.id"] ?: "Custom").trim()
        val fingerprint = (props["ro.system.build.fingerprint"] ?: props["ro.build.fingerprint"] ?: "").trim()
        val oneUi = props["ro.build.version.oneui"]?.trim()?.toIntOrNull()

        val hasOplusServices = File(mntRoot, "system/framework/oplus-services.jar").isFile
        val hasMiuiServices = File(mntRoot, "system/system_ext/framework/miui-services.jar").isFile ||
            File(mntRoot, "system_ext/framework/miui-services.jar").isFile
        val hasVivoServices = File(mntRoot, "system/framework/vivo-services.jar").isFile
        val hasNtTelephony = File(mntRoot, "system/system_ext/framework/nt-telephony-common.jar").isFile ||
            File(mntRoot, "system_ext/framework/nt-telephony-common.jar").isFile
        val hasFrameworkTelecom = File(mntRoot, "system/framework/framework-telecom.jar").isFile

        val detectedFamily = familyOverride ?: detectFamily(
            mntRoot = mntRoot,
            props = props,
            oneUi = oneUi,
            hasOplus = hasOplusServices,
            hasMiui = hasMiuiServices,
            hasVivo = hasVivoServices,
            hasNt = hasNtTelephony,
            sdk = sdk,
        )
        val detectedName = detectDisplayName(mntRoot, props, detectedFamily, sdk, oneUi)

        // GMS APEX detection mirrors make-overlays.sh lines 2423-2437:
        val productApexDir = when {
            File(mntRoot, "system/product/apex").isDirectory -> File(mntRoot, "system/product/apex")
            File(mntRoot, "product/apex").isDirectory -> File(mntRoot, "product/apex")
            else -> null
        }
        val gmsApexFile = productApexDir?.listFiles()?.firstOrNull {
            it.isFile && it.name.startsWith("com.google.android.gmssystem") && (it.name.endsWith(".apex") || it.name.endsWith(".capex"))
        }
        val hasMyProductGms = File(mntRoot, "my_product/priv-app/GmsCore").exists()
        val hasPixelOrVivoGmsStub =
            File(mntRoot, "system/product/priv-app/PrebuiltGmsCore/app_chimera").exists() ||
                File(mntRoot, "system/product/priv-app/PrebuiltGmsCore/m").exists() ||
                File(mntRoot, "system/product/priv-app/GmsCore/m").exists() ||
                File(mntRoot, "product/priv-app/PrebuiltGmsCore/app_chimera").exists() ||
                File(mntRoot, "product/priv-app/PrebuiltGmsCore/m").exists() ||
                File(mntRoot, "product/priv-app/GmsCore/m").exists()
        val hasGmsSystemApex = gmsApexFile != null && !hasMyProductGms &&
            (hasPixelOrVivoGmsStub || detectedFamily == SystemFamily.ONEUI || detectedFamily == SystemFamily.HYPEROS || detectedFamily == SystemFamily.MOTOROLA)

        val hasBuiltInGmsApp = hasApkUnder(
            mntRoot,
            listOf(
                "system/product/priv-app/PrebuiltGmsCore",
                "system/product/priv-app/PrebuiltGmsCoreQt",
                "system/product/priv-app/PrebuiltGmsCoreVic",
                "system/product/priv-app/GmsCore",
                "product/priv-app/PrebuiltGmsCore",
                "product/priv-app/GmsCore",
                "system/priv-app/PrebuiltGmsCore",
                "system/priv-app/GmsCore",
                "my_product/priv-app/GmsCore",
            ),
        )

        return Inspection(
            sdk = sdk,
            codename = codename,
            buildId = buildId,
            fingerprint = fingerprint,
            detectedName = detectedName,
            family = detectedFamily,
            oneUiVersion = oneUi,
            hasGmsSystemApex = hasGmsSystemApex,
            hasBuiltInGmsApp = hasBuiltInGmsApp,
            hasOplusServices = hasOplusServices,
            hasMiuiServices = hasMiuiServices,
            hasVivoServices = hasVivoServices,
            hasNtTelephony = hasNtTelephony,
            hasFrameworkTelecom = hasFrameworkTelecom,
            props = props,
        )
    }

    private fun detectFamily(
        mntRoot: File,
        props: Map<String, String>,
        oneUi: Int?,
        hasOplus: Boolean,
        hasMiui: Boolean,
        hasVivo: Boolean,
        hasNt: Boolean,
        sdk: Int,
    ): SystemFamily {
        if (oneUi != null) return SystemFamily.ONEUI
        if (hasMiui || props.keys.any { it.startsWith("ro.miui.") || it.startsWith("ro.mi.os.") }) return SystemFamily.HYPEROS
        if (hasVivo || props.keys.any { it.startsWith("ro.vivo.") }) return SystemFamily.ORIGINOS
        if (hasNt || props.keys.any { it.startsWith("ro.nothing.") }) return SystemFamily.NOTHING
        if (props.keys.any { it.startsWith("ro.infinity.") } || hasDir(mntRoot, "system/priv-app/InfinityUpdater", "system_ext/priv-app/InfinityUpdater")) {
            return SystemFamily.INFINITYX
        }
        if (hasOplus) {
            val brand = (props["ro.product.system.brand"] ?: props["ro.product.brand"] ?: "").lowercase(Locale.ROOT)
            val oplusVer = (props["ro.build.version.oplusrom"] ?: "").lowercase(Locale.ROOT)
            return if (sdk == 36 || brand == "oneplus" || oplusVer.contains("oxygen")) SystemFamily.OXYGENOS else SystemFamily.COLOROS
        }
        if (props.keys.any { it.startsWith("ro.mot.") } ||
            File(mntRoot, "system/system_ext/priv-app/SettingsMoto").exists() ||
            File(mntRoot, "system_ext/priv-app/SettingsMoto").exists()
        ) {
            return SystemFamily.MOTOROLA
        }
        if (props.keys.any { it.startsWith("org.pixelos.") || it.startsWith("ro.pixelos.") }) {
            return SystemFamily.PIXELOS
        }
        if (props.keys.any { it.startsWith("org.evolution.") || it.startsWith("ro.evolution.") }) {
            return SystemFamily.PIXEL
        }
        if (File(mntRoot, "system/system_ext/priv-app/SettingsGoogle").exists() ||
            File(mntRoot, "system_ext/priv-app/SettingsGoogle").exists() ||
            File(mntRoot, "system/priv-app/NexusLauncherRelease").exists() ||
            File(mntRoot, "system/product/priv-app/NexusLauncherRelease").exists() ||
            File(mntRoot, "product/priv-app/NexusLauncherRelease").exists()
        ) {
            return SystemFamily.PIXEL
        }
        if (props.keys.any {
                it.startsWith("ro.lineage.") || it.startsWith("ro.crdroid.") ||
                    it.startsWith("ro.derpfest.") || it.startsWith("ro.rising.") ||
                    it.startsWith("ro.cherish.") || it.startsWith("ro.arrow.") ||
                    it.startsWith("ro.alpha.") || it.startsWith("ro.yaap.") ||
                    it.startsWith("ro.aicp.")
            }
        ) {
            return SystemFamily.LINEAGE
        }
        // Generic AOSP / TrebleDroid / Phh GSI: use LINEAGE family when vanilla (so guest_google.sh can overlay GMS if wanted)
        // or PIXEL family when Google apps are already preinstalled.
        val hasGms = hasApkUnder(
            mntRoot,
            listOf("system/product/priv-app/PrebuiltGmsCore", "product/priv-app/PrebuiltGmsCore", "system/priv-app/PrebuiltGmsCore"),
        )
        return if (hasGms) SystemFamily.PIXEL else SystemFamily.LINEAGE
    }

    private fun detectDisplayName(
        mntRoot: File,
        props: Map<String, String>,
        family: SystemFamily,
        sdk: Int,
        oneUi: Int?,
    ): String {
        props["ro.crdroid.display.version"]?.takeIf { it.isNotBlank() }?.let { return "crDroid $it" }
        props["ro.evolution.version"]?.takeIf { it.isNotBlank() }?.let { return "Evolution X" }
        props["org.pixelos.version"]?.takeIf { it.isNotBlank() }?.let { return "PixelOS" }
        props["ro.infinity.version"]?.takeIf { it.isNotBlank() }?.let { return "Infinity-X $it" }
        props["ro.derpfest.version"]?.takeIf { it.isNotBlank() }?.let { return "DerpFest" }
        props["ro.rising.version"]?.takeIf { it.isNotBlank() }?.let { return "RisingOS" }
        props["ro.lineage.display.version"]?.takeIf { it.isNotBlank() }?.let { v ->
            return "LineageOS ${v.substringBefore('-')}"
        }
        props["ro.vivo.os.build.display.id"]?.takeIf { it.isNotBlank() }?.let { return it }
        props["ro.mi.os.version.show"]?.takeIf { it.isNotBlank() }?.let { return "HyperOS $it" }
        if (oneUi != null) {
            val major = oneUi / 10000
            val minor = (oneUi % 10000) / 100
            return "One UI $major.$minor"
        }
        return when (family) {
            SystemFamily.COLOROS -> "ColorOS ${if (sdk >= 37) "17" else "16"}"
            SystemFamily.OXYGENOS -> "OxygenOS ${if (sdk >= 37) "17" else "16"}"
            SystemFamily.HYPEROS -> "HyperOS"
            SystemFamily.ORIGINOS -> "OriginOS"
            SystemFamily.NOTHING -> "Nothing OS"
            SystemFamily.ONEUI -> "One UI"
            SystemFamily.MOTOROLA -> "Hello UI"
            SystemFamily.INFINITYX -> "Infinity-X"
            SystemFamily.PIXELOS -> "PixelOS"
            SystemFamily.PIXEL -> if (File(mntRoot, "system/system_ext/priv-app/SettingsGoogle").exists() ||
                File(mntRoot, "system_ext/priv-app/SettingsGoogle").exists()
            ) "Pixel GSI" else "AOSP GSI (GApps)"
            SystemFamily.LINEAGE -> "AOSP / Lineage GSI"
        }
    }

    private fun hasDir(root: File, vararg rels: String): Boolean = rels.any { File(root, it).isDirectory }

    private fun hasApkUnder(root: File, dirs: List<String>): Boolean {
        for (rel in dirs) {
            val d = File(root, rel)
            if (d.isDirectory && d.walkTopDown().maxDepth(3).any { it.isFile && it.name.endsWith(".apk") }) {
                return true
            }
        }
        return false
    }

    private fun parsePropsInto(file: File, out: MutableMap<String, String>) {
        file.forEachLine(Charsets.UTF_8) { raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachLine
            val eq = line.indexOf('=')
            if (eq > 0) {
                val k = line.substring(0, eq).trim()
                val v = line.substring(eq + 1).trim()
                if (k.isNotEmpty() && k !in out) out[k] = v
            }
        }
    }
}
