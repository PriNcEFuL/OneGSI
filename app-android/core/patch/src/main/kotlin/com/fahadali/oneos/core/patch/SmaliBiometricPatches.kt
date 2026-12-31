package com.fahadali.oneos.core.patch

import com.fahadali.oneos.core.model.Hashes
import java.io.File

/**
 * Biometric, UDFPS sensor placement, Samsung optical local-HBM / touch signaling, throwaway
 * uid-90 fingerprint & face enrolment, and Infinity-X lockscreen fingerprint ring (`SystemUI_glyph.apk`)
 * patches for custom GSIs.
 *
 * Ports:
 * - `guest_no_biometric_remove.py`
 * - `guest_udfps_location.py` (including Android 17 `Sensor.isAnySidefpsType` override)
 * - `guest_udfps_hidl_location.py`
 * - `guest_seh_touch.py` + `guest_seh_arm.py` + `guest_fp_touchwatch.py`
 * - `guest_fp_own.py` + `guest_fp_own_hidl.py`
 * - `guest_face_own.py`
 * - `guest_fp_own_cleanup.py`
 * - `scripts/make-systemui-glyph.sh` (Infinity-X `OneOSGlyphView` ring)
 */
object SmaliBiometricPatches {
    private const val BASE_CM = "Lcom/android/server/biometrics/sensors/BaseClientMonitor;"
    private const val CB = "Lcom/android/server/biometrics/sensors/ClientMonitorCallback;"
    private const val FP_HELPER = "Lcom/android/server/locksettings/OneOSGuestFp;"
    private const val UDFPS_HELPER = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/OneOSUdfps;"
    private const val SEH_HELPER = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/OneOSSehTouch;"
    private const val FP_TOUCH_HELPER = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/OneOSFpTouch;"
    private const val CRED = "Lcom/android/internal/widget/LockscreenCredential;"
    private const val BUILDER = "Lcom/android/internal/widget/VerifyCredentialResponse\$Builder;"
    private const val VCR = "Lcom/android/internal/widget/VerifyCredentialResponse;"

    /**
     * `guest_no_biometric_remove.py`: block user-driven `*RemovalClient.startHalOperation()V`
     * under `com/android/server/biometrics/sensors/` (except ParanoidSense `sensors/face/sense/`).
     * Returns true if at least one removal client was guarded.
     */
    fun applyNoBiometricRemove(ws: DexJarWorkspace): Boolean {
        val headerRe = Regex("""^\.method (?:(?:public|protected|private|final) )*startHalOperation\(\)V$""")
        val nameRe = Regex("""(?:Fingerprint|Face)RemovalClient;$""")
        val candidates = ws.classesWithPrefix("Lcom/android/server/biometrics/sensors/")
            .filter { nameRe.containsMatchIn(it) && !it.contains("/biometrics/sensors/face/sense/") }
            .sorted()
        if (candidates.isEmpty()) return false

        var done = 0
        for (type in candidates) {
            val text = ws.requireClass(type)
            if (text.contains("BiometricsRemoval")) {
                done++
                continue
            }
            val lines = text.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(lines) { headerRe.matches(it) } ?: continue
            val owner = if (text.contains("$type->mCallback:$CB")) type else BASE_CM
            SmaliEdit.ensureMinLocals(lines, bounds.first, bounds.second, 2)
            val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
            lines.addAll(
                at,
                listOf(
                    "    # OneOS: the sensors are the phone's; a fingerprint or face listed here is One UI's. Never removed.",
                    "    const-string v0, \"BiometricsRemoval\"",
                    "    const-string v1, \"OneOS: removal refused: the phone's sensor holds One UI's enrolment\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    iget-object v0, p0, $owner->mCallback:$CB",
                    "    const/4 v1, 0x0",
                    "    invoke-interface {v0, p0, v1}, $CB->onClientFinished(${BASE_CM}Z)V",
                    "    return-void",
                    "",
                ),
            )
            ws.updateClass(type, lines.joinToString("\n"))
            done++
        }
        return done > 0
    }

    /**
     * `guest_udfps_location.py` + Android 17 `Sensor.isAnySidefpsType` override:
     * gives the AIDL fingerprint provider the phone's sensor coordinates from `/data/system/oneos_udfps`.
     */
    fun applyUdfpsLocation(ws: DexJarWorkspace): Boolean {
        val fpType = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintProvider;"
        val sensorType = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/Sensor;"
        val sidefps = "Landroid/hardware/fingerprint/FingerprintSensorPropertiesInternal;->isAnySidefpsType()Z"
        val sensorMark = "# OneOS: the workaround place for any sensor type"

        // Android 17 / Hello UI 17+: allow workaround list for in-display sensors too.
        ws.readClass(sensorType)?.let { sText ->
            if (!sText.contains(sensorMark)) {
                val lines = sText.split("\n").toMutableList()
                val bounds = SmaliEdit.findMethodBounds(lines) {
                    it.startsWith(".method ") && it.contains(" getFingerprintSensorPropertiesInternal(")
                }
                if (bounds != null) {
                    val calls = (bounds.first..bounds.second).filter { lines[it].contains(sidefps) }
                    if (calls.size == 1 && (bounds.first until calls[0]).any { lines[it].contains("Ljava/util/List;->isEmpty()Z") }) {
                        val c = calls[0]
                        val k = (c + 1..bounds.second).firstOrNull { lines[it].trim().isNotEmpty() }
                        val mr = k?.let { Regex("""^\s*move-result (v(?:\d|1[0-5]))$""").matchEntire(lines[it]) }
                        if (k != null && mr != null) {
                            lines[c] = "    $sensorMark (the phone's in-display sensor too)"
                            lines[k] = "    const/4 ${mr.groupValues[1]}, 0x1"
                            ws.updateClass(sensorType, lines.joinToString("\n"))
                        }
                    }
                }
            }
        }

        val fpText = ws.readClass(fpType) ?: return false
        if (fpText.contains(UDFPS_HELPER)) return true
        val headRe = Regex("""^\.method (?:[a-z]+ )*getWorkaroundSensorProps\(Landroid/content/Context;\)Ljava/util/List;$""")
        val lines = fpText.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) { headRe.matches(it) } ?: return false
        SmaliEdit.ensureMinLocals(lines, bounds.first, bounds.second, 1)
        val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
        lines.addAll(
            at,
            listOf(
                "    # OneOS: the phone's own sensor place (Samsung's HAL gives the guest none); null: the image's answer.",
                "    invoke-static {}, $UDFPS_HELPER->props()Ljava/util/List;",
                "    move-result-object v0",
                "    if-eqz v0, :oneos_udfps_image",
                "    return-object v0",
                "    :oneos_udfps_image",
            ),
        )
        ws.updateClass(fpType, lines.joinToString("\n"))
        if (!ws.hasClass(UDFPS_HELPER)) {
            ws.addClass(UDFPS_HELPER, PatchResources.text("OneOSUdfps.smali"), ws.findSectionOf(fpType))
        }
        return true
    }

    /** `guest_udfps_hidl_location.py`: sensor coordinates for Samsung HIDL fingerprint HALs. */
    fun applyUdfpsHidlLocation(ws: DexJarWorkspace): Boolean {
        val authType = "Lcom/android/server/biometrics/AuthService;"
        val text = ws.readClass(authType) ?: return false
        val mRe = Regex(
            """^\.method private getHidlFingerprintSensorProps\(II\)Landroid/hardware/fingerprint/FingerprintSensorPropertiesInternal;\n.*?^\.end method$""",
            setOf(RegexOption.MULTILINE, RegexOption.DOT_MATCHES_ALL),
        )
        val m = mRe.find(text) ?: return false
        var body = m.value
        if (!body.contains("$UDFPS_HELPER->hidlLocation")) {
            val readRe = Regex(
                """(    invoke-virtual \{(v\d+), v\d+\}, Landroid/content/res/Resources;->getIntArray\(I\)\[I\n+(?:    \.line \d+\n+)*    move-result-object (v\d+)\n)""",
            )
            val r = readRe.find(body) ?: return false
            val reg = r.groupValues[3]
            val hook = "    invoke-static {$reg}, $UDFPS_HELPER->hidlLocation([I)[I\n    move-result-object $reg\n"
            body = body.replaceRange(r.range, r.value + hook)
            ws.updateClass(authType, text.replaceRange(m.range, body))
        }
        if (!ws.hasClass(UDFPS_HELPER)) {
            ws.addClass(UDFPS_HELPER, PatchResources.text("OneOSUdfps.smali"), ws.findSectionOf(authType))
        }
        return true
    }

    /**
     * `guest_seh_touch.py` + `guest_seh_arm.py` + `guest_fp_touchwatch.py`:
     * local HBM arm/light/disarm and Samsung `ISehBiometricsFingerprint` touch signaling.
     */
    fun applySehTouchAndArm(ws: DexJarWorkspace): Boolean {
        val fpType = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintProvider;"
        val soType = "Lcom/android/server/biometrics/sensors/SensorOverlays;"
        val sig = "(JILandroid/hardware/biometrics/fingerprint/PointerContext;)V"

        val fpText = ws.readClass(fpType) ?: return false
        var touched = false
        if (!fpText.contains(SEH_HELPER)) {
            val lines = fpText.split("\n").toMutableList()
            for ((name, call) in listOf("onPointerDown" to "down", "onPointerUp" to "up")) {
                val headRe = Regex("""^\.method (?:[a-z]+ )*$name${Regex.escape(sig)}$""")
                val bounds = SmaliEdit.findMethodBounds(lines) { headRe.matches(it) } ?: continue
                val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
                lines.addAll(
                    at,
                    listOf(
                        "    # OneOS: local HBM and Samsung's finger $call request first, as One UI (OneOSSehTouch).",
                        "    invoke-static {}, $SEH_HELPER->$call()V",
                    ),
                )
                touched = true
            }
            if (touched) {
                ws.updateClass(fpType, lines.joinToString("\n"))
                if (!ws.hasClass(SEH_HELPER)) {
                    ws.addClass(SEH_HELPER, PatchResources.text("OneOSSehTouch.smali"), ws.findSectionOf(fpType))
                }
            }
        } else {
            touched = true
        }

        // guest_seh_arm.py: SensorOverlays.show(...) / hide(I) -> arm() / disarm()
        if (touched) {
            ws.readClass(soType)?.let { soText ->
                if (!soText.contains("$SEH_HELPER->arm()V")) {
                    val lines = soText.split("\n").toMutableList()
                    val showHdr = ".method public show(IILcom/android/server/biometrics/sensors/AcquisitionClient;)V"
                    val hideHdr = ".method public hide(I)V"
                    var soDirty = false
                    for ((hdr, call) in listOf(hideHdr to "disarm", showHdr to "arm")) {
                        val bounds = SmaliEdit.findMethodBounds(lines) { it.trim() == hdr } ?: continue
                        val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
                        lines.addAll(
                            at,
                            listOf(
                                "    # OneOS: local HBM arm/disarm while the fingerprint overlay is up.",
                                "    invoke-static {}, $SEH_HELPER->$call()V",
                            ),
                        )
                        soDirty = true
                    }
                    if (soDirty) ws.updateClass(soType, lines.joinToString("\n"))
                }
            }

            // guest_fp_touchwatch.py: FingerprintProvider.<init> -> OneOSFpTouch.start(this)
            val fpNow = ws.requireClass(fpType)
            if (!fpNow.contains(FP_TOUCH_HELPER)) {
                val lines = fpNow.split("\n")
                val out = mutableListOf<String>()
                var inside = false
                var calls = 0
                for (l in lines) {
                    if (l.startsWith(".method") && l.contains(" constructor <init>(")) inside = true
                    else if (l.startsWith(".end method")) inside = false
                    if (inside && l.trim() == "return-void") {
                        out += "    # OneOS: a finger on the in-display sensor from the touch panel (OneOSFpTouch)."
                        out += "    invoke-static {p0}, $FP_TOUCH_HELPER->start(Ljava/lang/Object;)V"
                        calls++
                    }
                    out += l
                }
                if (calls > 0) {
                    ws.updateClass(fpType, out.joinToString("\n"))
                    if (!ws.hasClass(FP_TOUCH_HELPER)) {
                        ws.addClass(FP_TOUCH_HELPER, PatchResources.text("OneOSFpTouch.smali"), ws.findSectionOf(fpType))
                    }
                }
            }
        }
        return touched
    }

    /**
     * `guest_fp_own.py` + `guest_fp_own_hidl.py`:
     * enrolls throwaway Gatekeeper user 90 for real HardwareAuthTokens and remaps fingerprint
     * HAL sessions (AIDL & HIDL) to user 90 so One UI's user 0 is never touched.
     *
     * Returns `(aidlApplied, hidlApplied)`.
     */
    fun applyGuestFpOwn(ws: DexJarWorkspace): Pair<Boolean, Boolean> {
        val lssType = "Lcom/android/server/locksettings/LockSettingsService;"
        val fsuType = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintStartUserClient;"
        val glMagic = "const-wide v0, 0x4f4e454f53L"
        val glHatCall = "invoke-static {p1, p2, p5}, Lcom/android/server/locksettings/OneOSGuestLock;->hat(JI)[B"

        val lssText0 = ws.readClass(lssType) ?: return false to false
        val fsuText0 = ws.readClass(fsuType) ?: return false to false
        if (!lssText0.contains(glMagic) || !lssText0.contains(glHatCall)) return false to false

        var aidlApplied = lssText0.contains(FP_HELPER)
        if (!aidlApplied) {
            var lssText = lssText0
            val verifyBlock =
                "    # OneOS fp-own: enrol the throwaway gatekeeper user with the matched guest PIN.\n" +
                    "    invoke-virtual {p1}, $CRED->getCredential()[B\n" +
                    "    move-result-object v0\n" +
                    "    invoke-static {v0}, $FP_HELPER->onPinVerified([B)V\n"
            val t1 = insertBeforeUnique(lssText, glMagic, verifyBlock) ?: return false to false
            lssText = t1

            val hatBlock =
                "    # OneOS fp-own: real challenge-bound token for uid 90; null falls back to placeholder.\n" +
                    "    invoke-static {p3, p4}, $FP_HELPER->hatForChallenge(J)[B\n" +
                    "    move-result-object v0\n" +
                    "    if-eqz v0, :oneos_fp_skip\n" +
                    "    new-instance v1, $BUILDER\n" +
                    "    invoke-direct {v1}, $BUILDER-><init>()V\n" +
                    "    invoke-virtual {v1, v0}, $BUILDER->setGatekeeperHAT([B)$BUILDER\n" +
                    "    move-result-object v1\n" +
                    "    invoke-virtual {v1}, $BUILDER->build()$VCR\n" +
                    "    move-result-object v1\n" +
                    "    return-object v1\n" +
                    "    :oneos_fp_skip\n"
            val t2 = insertBeforeUnique(lssText, glHatCall, hatBlock) ?: return false to false
            lssText = t2

            val createRe = Regex(
                """^ *invoke-interface \{(v\d+), (v\d+), (v\d+), (v\d+)\}, Landroid/hardware/biometrics/fingerprint/IFingerprint;->createSession\(IILandroid/hardware/biometrics/fingerprint/ISessionCallback;\)Landroid/hardware/biometrics/fingerprint/ISession;$""",
                RegexOption.MULTILINE,
            )
            val cm = createRe.find(fsuText0) ?: return false to false
            val reg = cm.groupValues[3]
            val regIdx = reg.removePrefix("v").toIntOrNull() ?: return false to false
            if (regIdx >= 16) return false to false
            val mapBlock =
                "    # OneOS fp-own: guest fingerprints live under uid 90, not One UI's user 0.\n" +
                    "    invoke-static {$reg}, $FP_HELPER->mapUser(I)I\n" +
                    "    move-result $reg\n"
            val fsuNew = insertBeforeUnique(fsuText0, cm.value.trim(), mapBlock) ?: return false to false

            ws.updateClass(lssType, lssText)
            ws.updateClass(fsuType, fsuNew)
            if (!ws.hasClass(FP_HELPER)) {
                ws.addClass(FP_HELPER, PatchResources.text("OneOSGuestFp.smali"), ws.findSectionOf(lssType))
            }
            aidlApplied = true
        }

        // guest_fp_own_hidl.py: HidlToAidlSessionAdapter (and One UI 9.5 FingerprintUpdateActiveUserClient)
        var hidlApplied = false
        val adapterType = "Lcom/android/server/biometrics/sensors/fingerprint/hidl/HidlToAidlSessionAdapter;"
        val adapterText = ws.readClass(adapterType)
        if (adapterText != null && ws.hasClass(FP_HELPER)) {
            if (adapterText.contains("OneOS fp-own HIDL")) {
                hidlApplied = true
            } else {
                val setGroupRe = Regex("""^\.method (?:(?:public|protected|private|final|synthetic|bridge) )*setActiveGroup\(ILjava/lang/String;\)V$""")
                val userReadRe = Regex("""^(\s*)iget ([vp]\d+), [vp]\d+, ${Regex.escape(adapterType)}->mUserId:I$""")
                val lines = adapterText.split("\n").toMutableList()
                val hasSetGroup = lines.any { setGroupRe.matches(it) }
                if (!hasSetGroup) {
                    val clientType = "Lcom/android/server/biometrics/sensors/fingerprint/hidl/FingerprintUpdateActiveUserClient;"
                    ws.readClass(clientType)?.let { cText ->
                        val halSetRe = Regex("""^(\s*)invoke-interface \{([vp]\d+), ([vp]\d+), ([vp]\d+)\}, (Landroid/hardware/biometrics/fingerprint/V2_1/IBiometricsFingerprint;->setActiveGroup\(ILjava/lang/String;\)I)$""")
                        val cLines = cText.split("\n").toMutableList()
                        val hits = cLines.indices.filter { halSetRe.matches(cLines[it]) }
                        if (hits.size == 1) {
                            val idx = hits[0]
                            val m = halSetRe.matchEntire(cLines[idx])!!
                            val methodStart = (idx downTo 0).first { cLines[it].startsWith(".method ") }
                            val locIdx = (methodStart..idx).firstOrNull { Regex("""^\s*\.locals (\d+)$""").matches(cLines[it]) }
                            if (locIdx != null) {
                                val n = Regex("""^\s*\.locals (\d+)$""").matchEntire(cLines[locIdx])!!.groupValues[1].toInt()
                                if (n + 1 <= 15) {
                                    val ind = m.groupValues[1]
                                    val t = "v$n"
                                    val u = "v${n + 1}"
                                    cLines[locIdx] = "    .locals ${n + 2}"
                                    cLines.removeAt(idx)
                                    cLines.addAll(
                                        idx,
                                        listOf(
                                            "$ind# OneOS fp-own HIDL: group 0 -> 90 and its own folder",
                                            "${ind}invoke-static/range {${m.groupValues[3]} .. ${m.groupValues[3]}}, $FP_HELPER->mapUser(I)I",
                                            "${ind}move-result $t",
                                            "${ind}move-object/from16 $u, ${m.groupValues[4]}",
                                            "${ind}invoke-static/range {$t .. $u}, $FP_HELPER->hidlDir(ILjava/lang/String;)Ljava/lang/String;",
                                            "${ind}move-result-object $u",
                                            "${ind}invoke-interface {${m.groupValues[2]}, $t, $u}, ${m.groupValues[5]}",
                                        ),
                                    )
                                    ws.updateClass(clientType, cLines.joinToString("\n"))
                                }
                            }
                        }
                    }
                }
                val out = mutableListOf<String>()
                var inSet = false
                var inAnn = false
                var reads = 0
                for (l in lines) {
                    if (setGroupRe.matches(l)) {
                        inSet = true
                        out += l
                        continue
                    }
                    if (inSet) {
                        val s = l.trim()
                        if (inAnn) {
                            if (s == ".end annotation") inAnn = false
                            out += l
                            continue
                        }
                        if (s.startsWith(".annotation")) {
                            inAnn = true
                            out += l
                            continue
                        }
                        if (s.isEmpty() || s.startsWith(".") || s.startsWith("#")) {
                            out += l
                            continue
                        }
                        out += "    # OneOS fp-own HIDL: group 0 -> 90 and its own folder"
                        out += "    invoke-static/range {p1 .. p1}, $FP_HELPER->mapUser(I)I"
                        out += "    move-result p1"
                        out += "    invoke-static/range {p1 .. p2}, $FP_HELPER->hidlDir(ILjava/lang/String;)Ljava/lang/String;"
                        out += "    move-result-object p2"
                        out += l
                        inSet = false
                        continue
                    }
                    out += l
                    val um = userReadRe.matchEntire(l)
                    if (um != null) {
                        val ind = um.groupValues[1]
                        val reg = um.groupValues[2]
                        out += "$ind# OneOS fp-own HIDL: the HAL group is the guest's own"
                        out += "${ind}invoke-static/range {$reg .. $reg}, $FP_HELPER->mapUser(I)I"
                        out += "${ind}move-result $reg"
                        reads++
                    }
                }
                if (reads > 0) {
                    ws.updateClass(adapterType, out.joinToString("\n"))
                    hidlApplied = true
                }
            }
        }
        return aidlApplied to hidlApplied
    }

    /** `guest_fp_own_cleanup.py`: allow guest cleanup/delete of its own uid-90 fingerprints. */
    fun applyGuestFpOwnCleanup(ws: DexJarWorkspace): Boolean {
        val cleanupType = "Lcom/android/server/biometrics/sensors/InternalCleanupClient;"
        val removalType = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintRemovalClient;"
        val fpCleanup = "Lcom/android/server/biometrics/sensors/fingerprint/aidl/FingerprintInternalCleanupClient;"
        var changed = false

        ws.readClass(cleanupType)?.let { text ->
            if (!text.contains("$FP_HELPER->on()Z")) {
                val pre = listOf(
                    "    # OneOS fp-own: allow fingerprint cleanup for uid 90 (face stays guarded).",
                    "    invoke-static {}, $FP_HELPER->on()Z",
                    "    move-result v0",
                    "    if-eqz v0, :oneos_fp_own_c_guard",
                    "    instance-of v0, p0, $fpCleanup",
                    "    if-nez v0, :oneos_fp_own_c_skip",
                )
                if (unguardMethod(ws, cleanupType, "startCleanupUnknownHalTemplates()V", "iget-object v0, p0, $cleanupType->mUnknownHALTemplates:Ljava/util/ArrayList;", pre, "c")) {
                    changed = true
                }
            }
        }
        ws.readClass(removalType)?.let { text ->
            if (!text.contains("$FP_HELPER->own()Z")) {
                val pre = listOf(
                    "    # OneOS fp-own: guest fingerprint may be deleted when uid 90 is active.",
                    "    invoke-static {}, $FP_HELPER->own()Z",
                    "    move-result v0",
                    "    if-nez v0, :oneos_fp_own_r_skip",
                )
                if (unguardMethod(ws, removalType, "startHalOperation()V", "const-string v0, \"BiometricsRemoval\"", pre, "r")) {
                    changed = true
                }
            }
        }
        return changed
    }

    /** `guest_face_own.py`: uid-90 face HAL remap, null-session guard, vendor hint filter, removal unguard. */
    fun applyGuestFaceOwn(ws: DexJarWorkspace): Boolean {
        if (!ws.hasClass(FP_HELPER)) return false
        val faceType = "Lcom/android/server/biometrics/sensors/face/aidl/FaceStartUserClient;"
        val faceText0 = ws.readClass(faceType) ?: return false
        var applied = faceText0.contains(FP_HELPER)
        if (!applied) {
            val createRe = Regex(
                """^ *invoke-interface \{(v\d+), (v\d+), (v\d+), (v\d+)\}, Landroid/hardware/biometrics/face/IFace;->createSession\(IILandroid/hardware/biometrics/face/ISessionCallback;\)Landroid/hardware/biometrics/face/ISession;$""",
                RegexOption.MULTILINE,
            )
            val m = createRe.find(faceText0) ?: return false
            val reg = m.groupValues[3]
            if ((reg.removePrefix("v").toIntOrNull() ?: 99) < 16) {
                val block = "    # OneOS face-own: guest face lives under uid 90, not One UI's user 0.\n" +
                    "    invoke-static {$reg}, $FP_HELPER->mapUser(I)I\n" +
                    "    move-result $reg\n"
                val next = insertBeforeUnique(faceText0, m.value.trim(), block)
                if (next != null) {
                    ws.updateClass(faceType, next)
                    applied = true
                }
            }
        }

        // Null-session guard
        ws.readClass(faceType)?.let { ft ->
            if (!ft.contains("oneos_face_null_session")) {
                val createRe = Regex(
                    """^ *invoke-interface \{(v\d+), (v\d+), (v\d+), (v\d+)\}, Landroid/hardware/biometrics/face/IFace;->createSession\(IILandroid/hardware/biometrics/face/ISessionCallback;\)Landroid/hardware/biometrics/face/ISession;$""",
                    RegexOption.MULTILINE,
                )
                val cm = createRe.find(ft)
                val resRe = Regex("""^ *move-result-object (v\d+)$""", RegexOption.MULTILINE)
                val rm = cm?.let { resRe.find(ft, it.range.last + 1) }
                if (cm != null && rm != null && ft.substring(cm.range.last + 1, rm.range.first).isBlank()) {
                    val r = rm.groupValues[1]
                    val end = ft.indexOf("\n.end method", rm.range.last)
                    val head = ft.lastIndexOf("\n.method ", rm.range.last)
                    val locM = if (head >= 0) Regex("""\.locals (\d+)""").find(ft, head) else null
                    if (end > 0 && locM != null && locM.range.first < rm.range.last && locM.groupValues[1].toInt() >= 2 && (r.removePrefix("v").toIntOrNull() ?: 99) < 16) {
                        val cbInvoke = if (locM.groupValues[1].toInt() >= 16) {
                            "    invoke-virtual/range {p0 .. p0}, $BASE_CM->getCallback()$CB\n" +
                                "    move-result-object v0\n    const/4 v1, 0x0\n    move-object/from16 v2, p0\n" +
                                "    invoke-interface {v0, v2, v1}, $CB->onClientFinished(${BASE_CM}Z)V\n"
                        } else {
                            "    invoke-virtual {p0}, $BASE_CM->getCallback()$CB\n" +
                                "    move-result-object v0\n    const/4 v1, 0x0\n" +
                                "    invoke-interface {v0, p0, v1}, $CB->onClientFinished(${BASE_CM}Z)V\n"
                        }
                        val jump = "\n    if-eqz $r, :oneos_face_null_session"
                        val tail = "    :oneos_face_null_session\n" +
                            "    const-string v0, \"FaceStartUserClient\"\n" +
                            "    const-string v1, \"OneOS: the face HAL gave no session; face unlock is off (next try in 5 s)\"\n" +
                            "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I\n" +
                            "    const-wide/16 v0, 0x1388\n" +
                            "    invoke-static {v0, v1}, Landroid/os/SystemClock;->sleep(J)V\n" +
                            cbInvoke + "    return-void\n"
                        ws.updateClass(faceType, ft.substring(0, rm.range.last + 1) + jump + ft.substring(rm.range.last + 1, end) + "\n\n" + tail + ft.substring(end))
                    }
                }
            }
        }

        // FaceRemovalClient unguard
        val removalType = "Lcom/android/server/biometrics/sensors/face/aidl/FaceRemovalClient;"
        ws.readClass(removalType)?.let { rt ->
            if (!rt.contains("$FP_HELPER->on()Z")) {
                val pre = listOf(
                    "    # OneOS face-own: guest face may be deleted when uid 90 is active.",
                    "    invoke-static {}, $FP_HELPER->on()Z",
                    "    move-result v0",
                    "    if-nez v0, :oneos_fp_own_fr_skip",
                )
                unguardMethod(ws, removalType, "startHalOperation()V", "const-string v0, \"BiometricsRemoval\"", pre, "fr")
            }
        }

        // FaceEnrollClient vendor hint filter
        val enrollType = "Lcom/android/server/biometrics/sensors/face/aidl/FaceEnrollClient;"
        ws.readClass(enrollType)?.let { et ->
            val lines = et.split("\n").toMutableList()
            var dirty = false
            SmaliEdit.findMethodBounds(lines) { Regex("""^\.method (?:[a-z]+ )*onAcquired\(II\)V$""").matches(it) }?.let { (s, e) ->
                if (lines.subList(s, e).none { it.contains("$FP_HELPER->on()Z") }) {
                    SmaliEdit.ensureMinLocals(lines, s, e, 2)
                    val at = SmaliEdit.firstCodeIndex(lines, s, e)
                    lines.addAll(
                        at,
                        listOf(
                            "    invoke-static {}, $FP_HELPER->on()Z",
                            "    move-result v0",
                            "    if-eqz v0, :oneos_face_hint_keep",
                            "    move/from16 v0, p1",
                            "    const/16 v1, 0x16",
                            "    if-ne v0, v1, :oneos_face_hint_keep",
                            "    move/from16 v0, p2",
                            "    const/16 v1, 0x3e8",
                            "    if-lt v0, v1, :oneos_face_hint_keep",
                            "    return-void",
                            "    :oneos_face_hint_keep",
                        ),
                    )
                    dirty = true
                }
            }
            if (dirty) ws.updateClass(enrollType, lines.joinToString("\n"))
        }
        return applied
    }

    /**
     * Builds `SystemUI_glyph.apk` + `SystemUI_glyph.sha256` directly from an Infinity-X GSI's
     * own `SystemUI.apk`, injecting `com.oneos.glyph.OneOSGlyphView` and hooking
     * `NotificationShadeWindowView.onAttachedToWindow()` while preserving the APK Signing Block.
     */
    fun buildInfinityXSystemUiGlyphIfCompatible(mntRoot: File, outDir: File, workDir: File): Boolean {
        val buildProp = File(mntRoot, "system/build.prop")
        if (!buildProp.isFile || !buildProp.readText(Charsets.UTF_8).contains("ro.infinity.")) return false
        val sysUiApk = listOf(
            "system/system_ext/priv-app/SystemUI/SystemUI.apk",
            "system_ext/priv-app/SystemUI/SystemUI.apk",
        ).map { File(mntRoot, it) }.firstOrNull { it.isFile } ?: return false

        val ws = DexJarWorkspace.open(sysUiApk)
        val viewType = "Lcom/android/systemui/shade/NotificationShadeWindowView;"
        val viewText = ws.readClass(viewType) ?: return false
        val targetDex = ws.findSectionOf(viewType) ?: return false
        val glyphType = "Lcom/oneos/glyph/OneOSGlyphView;"
        if (!viewText.contains(glyphType)) {
            val lines = viewText.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(lines) {
                it.trim() == ".method public final onAttachedToWindow()V"
            } ?: return false
            val retIdx = (bounds.first..bounds.second).lastOrNull { lines[it].trim() == "return-void" } ?: return false
            SmaliEdit.ensureMinLocals(lines, bounds.first, bounds.second, 4)
            lines.addAll(
                retIdx,
                listOf(
                    "    const v0, 0xe05ee01",
                    "    invoke-virtual {p0, v0}, Landroid/view/View;->findViewById(I)Landroid/view/View;",
                    "    move-result-object v1",
                    "    if-nez v1, :oneos_glyph_exists",
                    "    new-instance v1, $glyphType",
                    "    invoke-virtual {p0}, Landroid/view/View;->getContext()Landroid/content/Context;",
                    "    move-result-object v2",
                    "    invoke-direct {v1, v2}, $glyphType-><init>(Landroid/content/Context;)V",
                    "    new-instance v2, Landroid/widget/FrameLayout\$LayoutParams;",
                    "    const/4 v3, -0x1",
                    "    invoke-direct {v2, v3, v3}, Landroid/widget/FrameLayout\$LayoutParams;-><init>(II)V",
                    "    invoke-virtual {p0, v1, v2}, Landroid/view/ViewGroup;->addView(Landroid/view/View;Landroid/view/ViewGroup\$LayoutParams;)V",
                    "    :oneos_glyph_exists",
                ),
            )
            ws.updateClass(viewType, lines.joinToString("\n"))
            ws.addClass(glyphType, PatchResources.text("OneOSGlyphView.smali"), targetDex)
            ws.addClass("Lcom/oneos/glyph/OneOSGlyphView\$1;", PatchResources.text("OneOSGlyphView\$1.smali"), targetDex)
            ws.addClass("Lcom/oneos/glyph/OneOSGlyphView\$2;", PatchResources.text("OneOSGlyphView\$2.smali"), targetDex)
        }

        val tmpJar = File(workDir, "sysui_glyph_tmp.jar")
        ws.writePatchedJar(tmpJar, File(workDir, "sysui_glyph_dex"), checkForbiddenGuards = false)
        val entryName = when {
            targetDex == "smali" -> "classes.dex"
            targetDex.startsWith("smali_") -> "${targetDex.removePrefix("smali_")}.dex"
            else -> "classes.dex"
        }
        val newDexBytes = java.util.zip.ZipFile(tmpJar).use { z ->
            val e = z.getEntry(entryName) ?: return false
            z.getInputStream(e).use { it.readBytes() }
        }
        tmpJar.delete()

        val outApk = File(outDir, "SystemUI_glyph.apk")
        ApkDexReplacer.replaceDex(sysUiApk, entryName, newDexBytes, outApk)
        File(outDir, "SystemUI_glyph.sha256").writeText("${Hashes.sha256(sysUiApk)}  SystemUI.apk\n", Charsets.UTF_8)
        return true
    }

    private fun unguardMethod(
        ws: DexJarWorkspace,
        type: String,
        methodSig: String,
        anchor: String,
        pre: List<String>,
        tag: String,
    ): Boolean {
        val text = ws.readClass(type) ?: return false
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) { it.startsWith(".method") && it.contains(methodSig) }
            ?: return false
        val s = (bounds.first + 1 until bounds.second).firstOrNull { lines[it].trim() == anchor } ?: return false
        val e = (s until bounds.second).firstOrNull { lines[it].trim() == "return-void" } ?: return false
        if (e - s > 25) return false
        val span = lines.subList(s, e + 1).joinToString("\n")
        if (!span.contains("->onClientFinished($BASE_CM" + "Z)V")) return false
        lines.addAll(e + 1, listOf("    :oneos_fp_own_${tag}_skip"))
        lines.addAll(s, pre + listOf("    :oneos_fp_own_${tag}_guard"))
        ws.updateClass(type, lines.joinToString("\n"))
        return true
    }

    private fun insertBeforeUnique(text: String, anchor: String, block: String): String? {
        val i = text.indexOf(anchor)
        if (i < 0 || text.indexOf(anchor, i + anchor.length) >= 0) return null
        val lineStart = text.lastIndexOf('\n', i) + 1
        return text.substring(0, lineStart) + block + text.substring(lineStart)
    }
}
