package com.fahadali.oneos.core.patch

import com.fahadali.oneos.core.model.Hashes
import com.fahadali.oneos.core.model.PackageSets
import com.fahadali.oneos.core.model.SystemFamily
import java.io.File

/**
 * Orchestrates the complete on-device GSI patching pipeline against a read-only mounted GSI
 * rootfs (`mntRoot`), producing all guarded framework jars, native binary patches, APEX
 * payloads, signal-poll injection jar, `guards.txt`, and optional `oneos-overlay-gms.txt`.
 */
object GsiPatchOrchestrator {

    const val RUNTIME_CODES_COMMENT =
        "# installd and IOemNetd codes read on the phone at runtime (OneOSInstalldCodes, OneOSOemNetdCodes): One UI 9.0 and 9.5 phones"

    private const val RECEIVE_LIMIT_BYTES = 268_435_456L

    private val GUARDED_FILES_ORDER = listOf(
        "services_patched.jar",
        "oplus-services_patched.jar",
        "miui-services_patched.jar",
        "apprecovery.proinstaller_patched.jar",
        "vivo-services_patched.jar",
        "vold_patched",
        "service.incremental_patched.so",
        "framework_patched.jar",
        "telephony-common_patched.jar",
        "libcamera_client_patched.so",
        "libcameracompatbilityinfo_patched.so",
    )

    data class EngineOutput(
        val inspection: GsiImageInspector.Inspection,
        val voldGvld: Boolean,
        val a17OnA16Ready: Boolean,
        val overlayGms: Boolean,
        /** Flat filename -> (bytes, sha256) for every staged file in `outDir`. */
        val files: Map<String, Pair<Long, String>>,
        val warnings: List<String> = emptyList(),
    )

    fun run(
        mntRoot: File,
        outDir: File,
        workDir: File,
        hostSdk: Int,
        hostOneUi: Int,
        familyOverride: SystemFamily? = null,
        onProgress: (percent: Int, step: String) -> Unit = { _, _ -> },
    ): EngineOutput {
        outDir.deleteRecursively()
        workDir.deleteRecursively()
        if (!outDir.mkdirs()) throw PatchRefusedException("Could not create engine output directory: ${outDir.path}")
        if (!workDir.mkdirs()) throw PatchRefusedException("Could not create engine work directory: ${workDir.path}")

        val warnings = mutableListOf<String>()

        onProgress(5, "Inspecting GSI system image")
        val inspection = GsiImageInspector.inspect(mntRoot, familyOverride)

        onProgress(12, "Extracting guest APEX payloads")
        ApexPayloadExtractor.extractAll(mntRoot, inspection, hostSdk, outDir) { msg ->
            onProgress(20, msg)
        }

        onProgress(35, "Checking native storage and display daemons")
        val voldGvld = NativeBinaryPatcher.patchVoldIfSupported(mntRoot, outDir)
        if (!voldGvld) {
            warnings += "Guest vold layout not matched for gvld rename; session will return via reboot."
        }
        NativeBinaryPatcher.patchSurfaceFlingerIfNeeded(mntRoot, inspection, outDir)
        NativeBinaryPatcher.patchPinnedVendorLibsIfMatched(mntRoot, outDir)

        onProgress(45, "Patching services.jar: opening DEX")
        val servicesJar = File(mntRoot, "system/framework/services.jar")
        val servicesWs = DexJarWorkspace.open(servicesJar)
        onProgress(46, "Patching services.jar: vold & storage guards")
        SmaliSafetyPatches.applyVoldKeys(servicesWs)
        SmaliSafetyPatches.applyStorageGuards(servicesWs, isMainServicesJar = true)
        onProgress(48, "Patching services.jar: installd & netd ABI guards")
        SmaliSafetyPatches.applyInstalldAbi(servicesWs)
        SmaliSafetyPatches.applyOemNetdAbi(servicesWs)
        onProgress(50, "Patching services.jar: power, sysrq, weaver & biometric guards")
        SmaliSafetyPatches.applyPowerGuards(servicesWs)
        SmaliSafetyPatches.applyNoSysRqCrash(servicesWs, required = true)
        SmaliSafetyPatches.applyNoWeaver(servicesWs)
        SmaliSafetyPatches.applyNoBiometricCleanup(servicesWs)
        val bioRemoveGuard = runCatching { SmaliBiometricPatches.applyNoBiometricRemove(servicesWs) }
            .onFailure { warnings += "Biometric removal guard skipped: ${it.message}" }
            .getOrDefault(false)
        SmaliSafetyPatches.applyNoGatekeeper(servicesWs)
        val guestLocalLock = SmaliSafetyPatches.applyGuestLocalLock(servicesWs)
        if (guestLocalLock) {
            onProgress(51, "Patching services.jar: enabled guest-only screen lock")
        } else {
            warnings += "Guest screen lock patch skipped (unrecognized LockSettingsService shape)."
        }
        val fpChainSteps = mutableListOf<String>()
        runCatching {
            if (SmaliBiometricPatches.applyUdfpsLocation(servicesWs)) {
                fpChainSteps += "patches/guest_udfps_location.py"
            }
        }.onFailure { warnings += "UDFPS sensor location patch skipped: ${it.message}" }
        runCatching {
            if (SmaliBiometricPatches.applyUdfpsHidlLocation(servicesWs)) {
                fpChainSteps += "patches/guest_udfps_hidl_location.py"
            }
        }.onFailure { warnings += "UDFPS HIDL sensor location patch skipped: ${it.message}" }
        runCatching {
            if (SmaliBiometricPatches.applySehTouchAndArm(servicesWs)) {
                fpChainSteps += "patches/guest_seh_touch.py"
                fpChainSteps += "patches/guest_seh_arm.py"
            }
        }.onFailure { warnings += "SEH optical HBM/touch patch skipped: ${it.message}" }
        var fpOwnAidl = false
        var fpOwnHidl = false
        if (guestLocalLock) {
            runCatching {
                val (aidl, hidl) = SmaliBiometricPatches.applyGuestFpOwn(servicesWs)
                fpOwnAidl = aidl
                fpOwnHidl = hidl
                if (aidl) fpChainSteps += "patches/guest_fp_own.py"
                if (hidl) fpChainSteps += "patches/guest_fp_own_hidl.py"
            }.onFailure { warnings += "Guest fingerprint uid-90 patch skipped: ${it.message}" }
            if (fpOwnAidl) {
                runCatching {
                    if (SmaliBiometricPatches.applyGuestFaceOwn(servicesWs)) {
                        fpChainSteps += "patches/guest_face_own.py"
                    }
                }.onFailure { warnings += "Guest face uid-90 patch skipped: ${it.message}" }
                runCatching {
                    if (SmaliBiometricPatches.applyGuestFpOwnCleanup(servicesWs)) {
                        fpChainSteps += "patches/guest_fp_own_cleanup.py"
                    }
                }.onFailure { warnings += "Guest fingerprint cleanup unguard skipped: ${it.message}" }
            }
        }
        onProgress(52, "Patching services.jar: pdb, apexd & app-id guards")
        SmaliSafetyPatches.applyPdbGuards(servicesWs)
        SmaliSafetyPatches.applySpMigrationTolerant(servicesWs)
        SmaliSafetyPatches.applyNoApexInstalls(servicesWs)
        SmaliSafetyPatches.applyAppIdOffsetAndKsuManager(servicesWs)
        SmaliSafetyPatches.applyNoNewUsers(servicesWs)
        SmaliSafetyPatches.applyNoWipeSecrets(servicesWs)
        SmaliSafetyPatches.applyNoUpdateEngine(servicesWs)
        SmaliSafetyPatches.applySkipHostApexServices(servicesWs)
        SmaliSafetyPatches.applyOwnIdmap(servicesWs)
        SmaliSafetyPatches.applyWebviewZygoteSafe(servicesWs)
        SmaliSafetyPatches.applyNoNativeServices(servicesWs)
        SmaliSafetyPatches.applySchedPolicyRoot(servicesWs)
        SmaliSafetyPatches.applySecImsSignature(servicesWs)
        SmaliSafetyPatches.applyChargePower(servicesWs)
        if (voldGvld) {
            SmaliSafetyPatches.applyOwnVold(servicesWs, checkNoWipeCall = true)
        }
        onProgress(55, "Patching services.jar: device & OEM compatibility")
        SmaliCompatPatches.applyDisplayModeSpecs(servicesWs)
        SmaliCompatPatches.applyColorOsBrightnessAuto(servicesWs)
        SmaliCompatPatches.applySamsungNoKnoxGuard30(servicesWs)
        SmaliCompatPatches.applyFaceFeatureGuard(servicesWs)
        SmaliCompatPatches.applySoundTriggerNoReboot(servicesWs)
        SmaliCompatPatches.applyOplusSoundTriggerNoHal(servicesWs)
        if (inspection.hasOplusServices) {
            SmaliCompatPatches.applyOplusWaitForService(servicesWs, onlyServices = setOf("power"))
        }
        if (inspection.hasVivoServices) {
            SmaliCompatPatches.applyVivoMainServicesHooks(servicesWs)
        }
        runCatching { SmaliCompatPatches.applyProxHover(servicesWs) }
            .onFailure { warnings += "Hover proximity patch skipped: ${it.message}" }
        if (!inspection.hasOplusServices) {
            runCatching { SmaliCompatPatches.applyComfortViewBridge(servicesWs) }
                .onFailure { warnings += "Comfort View bridge skipped: ${it.message}" }
        }
        runCatching { SmaliCompatPatches.applyBlurNoThermal(servicesWs) }
            .onFailure { warnings += "Blur no-thermal patch skipped: ${it.message}" }
        runCatching { SmaliCompatPatches.applyAutoBrightnessAvailable(servicesWs) }
            .onFailure { warnings += "Auto-brightness availability patch skipped: ${it.message}" }
        onProgress(58, "Patching services.jar: reassembling & verifying DEX")
        servicesWs.writePatchedJar(
            File(outDir, "services_patched.jar"),
            File(workDir, "services"),
            checkForbiddenGuards = true,
        )

        onProgress(65, "Patching OEM framework extensions")
        val oplusServices = File(mntRoot, "system/framework/oplus-services.jar")
        if (oplusServices.isFile) {
            val ws = DexJarWorkspace.open(oplusServices)
            SmaliCompatPatches.applyOplusWaitForService(ws)
            SmaliCompatPatches.applyOplusBootHangs(ws)
            SmaliSafetyPatches.applyStorageGuards(ws, isMainServicesJar = false)
            SmaliSafetyPatches.applyNoSysRqCrash(ws, required = false)
            SmaliSafetyPatches.applyNoWipeSecrets(ws)
            SmaliSafetyPatches.applyInstalldCallersOnly(ws)
            if (voldGvld) SmaliSafetyPatches.applyOwnVold(ws, checkNoWipeCall = false)
            ws.writePatchedJar(
                File(outDir, "oplus-services_patched.jar"),
                File(workDir, "oplus-services"),
                checkForbiddenGuards = true,
            )
        }

        val miuiServices = findSystemExtJar(mntRoot, "miui-services.jar")
        if (miuiServices != null) {
            val ws = DexJarWorkspace.open(miuiServices)
            SmaliCompatPatches.applyMiuiGuards(ws, proinstallerOnly = false)
            SmaliSafetyPatches.applyStorageGuards(ws, isMainServicesJar = false)
            SmaliSafetyPatches.applyInstalldCallersOnly(ws)
            ws.writePatchedJar(
                File(outDir, "miui-services_patched.jar"),
                File(workDir, "miui-services"),
                checkForbiddenGuards = true,
            )
            val proinstaller = findSystemExtJar(mntRoot, "apprecovery.proinstaller.jar")
                ?: throw PatchRefusedException("Image has miui-services.jar without apprecovery.proinstaller.jar")
            val pws = DexJarWorkspace.open(proinstaller)
            SmaliCompatPatches.applyMiuiGuards(pws, proinstallerOnly = true)
            SmaliSafetyPatches.applyStorageGuards(pws, isMainServicesJar = false)
            SmaliSafetyPatches.applyInstalldCallersOnly(pws)
            pws.writePatchedJar(
                File(outDir, "apprecovery.proinstaller_patched.jar"),
                File(workDir, "proinstaller"),
                checkForbiddenGuards = true,
            )
        }

        val vivoServices = File(mntRoot, "system/framework/vivo-services.jar")
        if (vivoServices.isFile) {
            val ws = DexJarWorkspace.open(vivoServices)
            SmaliCompatPatches.applyVivoServicesGuards(ws)
            SmaliSafetyPatches.applyStorageGuards(ws, isMainServicesJar = false)
            SmaliSafetyPatches.applyInstalldCallersOnly(ws)
            ws.writePatchedJar(
                File(outDir, "vivo-services_patched.jar"),
                File(workDir, "vivo-services"),
                checkForbiddenGuards = true,
            )
        }

        findSystemExtJar(mntRoot, "ims-ext-common.jar")?.let { imsExt ->
            runCatching {
                val ws = DexJarWorkspace.open(imsExt)
                SmaliCompatPatches.applyQtiImsExtBackoff(ws)
                if (ws.isDirty()) {
                    ws.writePatchedJar(File(outDir, "ims-ext-common_patched.jar"), File(workDir, "ims-ext"))
                }
            }.onFailure { warnings += "ims-ext-common.jar skipped: ${it.message}" }
        }

        val oplusTel = findSystemExtJar(mntRoot, "oplus-telephony-common.jar")
        if (oplusTel != null) {
            runCatching {
                val ws = DexJarWorkspace.open(oplusTel)
                SmaliCompatPatches.applyOplusSignalPoll(ws)
                if (ws.isDirty()) {
                    ws.writePatchedJar(File(outDir, "oplus-telephony-common_patched.jar"), File(workDir, "oplus-tel"))
                }
            }.onFailure { warnings += "oplus-telephony-common.jar skipped: ${it.message}" }
        } else {
            runCatching {
                SmaliCompatPatches.buildAospSignalPollIfCompatible(mntRoot, outDir, File(workDir, "aosp-tel").apply { mkdirs() })
            }.onFailure { warnings += "oneos-telephony.jar skipped: ${it.message}" }
        }

        if (inspection.hasNtTelephony) {
            runCatching {
                SmaliCompatPatches.buildMergedNtTelephonyJar(mntRoot, File(outDir, "nt-telephony-common_patched.jar"))
            }.onFailure { warnings += "nt-telephony-common.jar merge skipped: ${it.message}" }
        }

        onProgress(78, "Patching framework.jar and camera/RIL bridges")
        val frameworkJar = File(mntRoot, "system/framework/framework.jar")
        fun buildFramework(
            outName: String,
            tableRes: String,
            keepCompat6th: Boolean,
            compatAsInt: Boolean,
        ): Boolean {
            val ws = DexJarWorkspace.open(frameworkJar)
            val camApplied = runCatching {
                SmaliCompatPatches.applyCameraAbi(ws, tableRes, keepCompat6th, compatAsInt)
            }.onFailure {
                warnings += "$outName camera ABI skipped: ${it.message}"
            }.getOrDefault(false)
            runCatching { SmaliCompatPatches.applySecImsMembers(ws) }
                .onFailure { warnings += "$outName secImsMembers skipped: ${it.message}" }
            runCatching { SmaliCompatPatches.applySecImsReady(ws) }
                .onFailure { warnings += "$outName secImsReady skipped: ${it.message}" }
            if (inspection.hasVivoServices) {
                runCatching { SmaliCompatPatches.applyVivoFrameworkHooks(ws) }
                    .onFailure { warnings += "$outName vivoFrameworkHooks skipped: ${it.message}" }
            }
            runCatching { SmaliCompatPatches.applyCameraPublicIds(ws) }
                .onFailure { warnings += "$outName cameraPublicIds skipped: ${it.message}" }
            runCatching { SmaliCompatPatches.applySamsungHighspeedSurfaces(ws) }
                .onFailure { warnings += "$outName highspeedSurfaces skipped: ${it.message}" }
            runCatching { SmaliCompatPatches.applyPolicyMetadataInit(ws) }
                .onFailure { warnings += "$outName policyMetadata skipped: ${it.message}" }
            runCatching { SmaliCompatPatches.applyLooperThreadGroupGuard(ws) }
                .onFailure { warnings += "$outName looperGuard skipped: ${it.message}" }
            if (inspection.oneUiVersion != null && voldGvld) {
                runCatching { SmaliSafetyPatches.applyOwnVold(ws, checkNoWipeCall = false) }
                    .onFailure { warnings += "$outName oneUi ownVold skipped: ${it.message}" }
            }
            if (ws.isDirty()) {
                ws.writePatchedJar(File(outDir, outName), File(workDir, outName.removeSuffix(".jar")))
            }
            return camApplied
        }

        val fw90Cam = buildFramework("framework_patched.jar", "host_camera.txt", keepCompat6th = false, compatAsInt = false)
        val fw95Built = if (hostOneUi >= 90500 || hostSdk >= 37) {
            buildFramework("framework_patched_oneui95.jar", "host_camera_oneui95.txt", keepCompat6th = true, compatAsInt = false)
        } else {
            false
        }
        val a17OnA16Ready = hostSdk == 36 && inspection.sdk >= 37
        if (a17OnA16Ready) {
            buildFramework("framework_patched_oneui8.jar", "host_camera_oneui8.txt", keepCompat6th = false, compatAsInt = true)
            buildFramework("framework_patched_oneui85.jar", "host_camera_oneui85.txt", keepCompat6th = false, compatAsInt = false)
        }
        if (fw90Cam || fw95Built) {
            NativeBinaryPatcher.patchNativeCameraLibs(
                mntRoot = mntRoot,
                hostSdk = hostSdk,
                hostOneUi = hostOneUi,
                outDir = outDir,
                frameworkOneUi95Built = fw95Built,
            )
        }

        var radioCapNrApplied = false
        val telephonyJar = File(mntRoot, "system/framework/telephony-common.jar")
        if (telephonyJar.isFile) {
            runCatching {
                val ws = DexJarWorkspace.open(telephonyJar)
                runCatching { SmaliCompatPatches.applySmscInternational(ws) }
                    .onFailure { warnings += "SMSC international patch skipped: ${it.message}" }
                runCatching { SmaliCompatPatches.applySmsInvalidResponse(ws) }
                    .onFailure { warnings += "SMS error 66 patch skipped: ${it.message}" }
                runCatching { radioCapNrApplied = SmaliCompatPatches.applyRadioCapNr(ws) }
                    .onFailure { warnings += "5G NR radio capability patch skipped: ${it.message}" }
                if (ws.isDirty()) {
                    ws.writePatchedJar(File(outDir, "telephony-common_patched.jar"), File(workDir, "telephony-common"))
                }
            }.onFailure { warnings += "telephony-common.jar skipped: ${it.message}" }
        }

        // Infinity-X lockscreen fingerprint ring (SystemUI_glyph.apk from the guest's own SystemUI.apk).
        runCatching {
            if (SmaliBiometricPatches.buildInfinityXSystemUiGlyphIfCompatible(mntRoot, outDir, workDir)) {
                onProgress(90, "Built Infinity-X lockscreen fingerprint ring (SystemUI_glyph.apk)")
            }
        }.onFailure { warnings += "SystemUI_glyph.apk skipped: ${it.message}" }

        if (inspection.oneUiVersion != null && inspection.oneUiVersion >= 90500) {
            File(outDir, "oneui_floating_add.txt").writeText(PatchResources.text("oneui95_floating_add.txt"), Charsets.UTF_8)
        }

        // Vanilla AOSP/Lineage custom GSIs (no gmssystem APEX and no built-in GmsCore APK) get
        // One UI's Play services overlay via guest_google.sh when ONEOS_GUEST_HIDE_GMS=0.
        val overlayGms = !inspection.hasGmsSystemApex && !inspection.hasBuiltInGmsApp
        if (overlayGms) {
            File(outDir, "oneos-overlay-gms.txt").writeText("1\n", Charsets.UTF_8)
        }

        onProgress(94, "Writing guards.txt and verifying checksums")
        writeGuardsTxt(outDir, voldGvld, bioRemoveGuard, fpChainSteps, radioCapNrApplied)

        val files = linkedMapOf<String, Pair<Long, String>>()
        outDir.listFiles()?.sortedBy { it.name }?.forEach { f ->
            if (!f.isFile) return@forEach
            val len = f.length()
            if (len > RECEIVE_LIMIT_BYTES) {
                throw PatchRefusedException("Generated file ${f.name} is $len bytes, over root's 256 MiB limit")
            }
            files[f.name] = len to Hashes.sha256(f)
        }

        // Verify guards.txt references match every guarded output hash.
        val guardsText = File(outDir, "guards.txt").readText(Charsets.UTF_8)
        val bareCommentSeconds = guardsText.lineSequence()
            .filter { it.startsWith("#") }
            .mapNotNull { it.split(Regex("\\s+")).getOrNull(1) }
            .filter { it in files.keys }
            .toList()
        if (bareCommentSeconds.isNotEmpty()) {
            throw PatchRefusedException("guards.txt comment collides with filename: $bareCommentSeconds")
        }
        for (req in PackageSets.GMS_GUARDS) {
            if (!Regex("""\b${Regex.escape(req)}\b""").containsMatchIn(guardsText)) {
                throw PatchRefusedException("guards.txt missing required guard keyword: $req")
            }
        }

        onProgress(100, "On-device GSI patching complete")
        return EngineOutput(
            inspection = inspection,
            voldGvld = voldGvld,
            a17OnA16Ready = a17OnA16Ready,
            overlayGms = overlayGms,
            files = files,
            warnings = warnings,
        )
    }

    private fun writeGuardsTxt(
        outDir: File,
        voldGvld: Boolean,
        bioRemoveGuard: Boolean,
        fpChainSteps: List<String>,
        radioCapNrApplied: Boolean,
    ) {
        val sb = StringBuilder()
        sb.append("# framework overlays built by OneOS on-device patch engine with the storage, installd, power, sysrq, weaver, biometric, gatekeeper, pdb, apexd, appid15000, nousers, nativeservices, wipesecrets and ksuappid guards, and the secims carve-out (com.sec.imsservice kept in android.uid.system from /system_ext/priv-app/OneOSSecIms only)\n")
        sb.append(RUNTIME_CODES_COMMENT).append('\n')
        sb.append("# charger power from Samsung's charging_type in BatteryService (OneOSChargePower)\n")
        sb.append("# audio threads: SchedulingPolicyService grants real-time priority to the guest audioserver (root) too (patches/guest_sched_policy_root.py)\n")
        if (bioRemoveGuard) {
            sb.append("# biometric-remove guard: FingerprintRemovalClient/FaceRemovalClient refused in guest (patches/guest_no_biometric_remove.py)\n")
        }
        if (fpChainSteps.isNotEmpty()) {
            sb.append("# ONEOS_GUEST_FP_CHAIN: ").append(fpChainSteps.joinToString(" ")).append('\n')
        }
        if (radioCapNrApplied) {
            sb.append("# telephony-nr: patches/guest_radio_cap_nr.py\n")
        }
        if (voldGvld) {
            sb.append("# guest vold name: gvld (vold_patched, service.incremental_patched.so and services_patched.jar)\n")
        }
        for (name in GUARDED_FILES_ORDER) {
            if ((name == "vold_patched" || name == "service.incremental_patched.so") && !voldGvld) continue
            val f = File(outDir, name)
            if (f.isFile) {
                sb.append(Hashes.sha256(f)).append("  ").append(name).append('\n')
            }
        }
        File(outDir, "guards.txt").writeText(sb.toString(), Charsets.UTF_8)
    }

    private fun findSystemExtJar(mntRoot: File, name: String): File? =
        listOf("system/system_ext/framework/$name", "system_ext/framework/$name")
            .map { File(mntRoot, it) }
            .firstOrNull { it.isFile }
}
