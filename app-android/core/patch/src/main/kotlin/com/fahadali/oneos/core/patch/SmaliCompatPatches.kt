package com.fahadali.oneos.core.patch

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import com.fahadali.oneos.core.model.Hashes
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Samsung hardware compatibility, camera ABI, RIL/SMS/VoLTE, display, sound-trigger,
 * and OEM framework patches (`framework.jar`, `telephony-common.jar`, `ims-ext-common.jar`,
 * `nt-telephony-common.jar`, `oplus-services.jar`, `miui-services.jar`, `vivo-services.jar`, etc.).
 */
object SmaliCompatPatches {

    // =========================================================================
    // services.jar Samsung & OEM compatibility hooks
    // =========================================================================

    /** `display_mode_specs.py`: fallback to active display mode when SurfaceFlinger returns null desired specs. */
    fun applyDisplayModeSpecs(ws: DexJarWorkspace) {
        val ldaType = "Lcom/android/server/display/LocalDisplayAdapter\$LocalDisplayDevice;"
        val text = ws.readClass(ldaType) ?: return
        if (text.contains("using the active mode")) return

        val ds = "Landroid/view/SurfaceControl\$DesiredDisplayModeSpecs;"
        val rs = "Landroid/view/SurfaceControl\$RefreshRateRanges;"
        val rr = "Landroid/view/SurfaceControl\$RefreshRateRange;"
        fun rangesToInfinity(specReg: String, chain: String, inf: String): String = buildString {
            for (ranges in listOf("primaryRanges", "appRequestRanges")) {
                for (kind in listOf("physical", "render")) {
                    append("    iget-object $chain, $specReg, $ds->$ranges:$rs\n")
                    append("    iget-object $chain, $chain, $rs->$kind:$rr\n")
                    append("    iput $inf, $chain, $rr->max:F\n")
                }
            }
        }

        val samsungOld = Regex(
            """    const-string v0, "Desired display mode specs from SurfaceFlinger are null"\n\n    invoke-static \{v6, v0\}, Lcom/android/server/power/Slog;->w\(Ljava/lang/String;Ljava/lang/String;\)I\n\n    return-void\n""",
        )
        if (samsungOld.findAll(text).count() == 1 &&
            text.contains("SurfaceControl;->getDesiredDisplayModeSpecs(Landroid/os/IBinder;)$ds\n\n    move-result-object v8")
        ) {
            val rep = """    const-string v9, "OneOS: desired display mode specs from SurfaceFlinger are null, using the active mode"
    invoke-static {v6, v9}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I
    new-instance v8, $ds
    invoke-direct {v8}, $ds-><init>()V
    iput-object v2, v8, $ds->displayToken:Landroid/os/IBinder;
    iget v9, v7, Landroid/view/SurfaceControl${'$'}DynamicDisplayInfo;->activeDisplayModeId:I
    iput v9, v8, $ds->defaultMode:I
    const v9, 0x7f800000
${rangesToInfinity("v8", "v6", "v9")}"""
            ws.updateClass(ldaType, samsungOld.replaceFirst(text, rep))
            return
        }

        val aospOld = Regex(
            """    const-string ([vp]\d+), "Desired display mode specs from SurfaceFlinger are null"\n\n    invoke-static \{v0, \1\}, Landroid/util/Slog;->w\(Ljava/lang/String;Ljava/lang/String;\)I\n\n(?:    \.line \d+\n)?    return-void\n""",
        )
        if (aospOld.findAll(text).count() == 1) {
            if (text.contains("getDesiredDisplayModeSpecs(Landroid/os/IBinder;)$ds\n\n    move-result-object v8") &&
                text.contains("v7, Landroid/view/SurfaceControl\$DynamicDisplayInfo;->activeDisplayModeId:I")
            ) {
                val rep = """    const-string v1, "OneOS: desired display mode specs from SurfaceFlinger are null, using the active mode"
    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I
    new-instance v8, $ds
    invoke-direct {v8}, $ds-><init>()V
    iput-object v3, v8, $ds->displayToken:Landroid/os/IBinder;
    iget v1, v7, Landroid/view/SurfaceControl${'$'}DynamicDisplayInfo;->activeDisplayModeId:I
    iput v1, v8, $ds->defaultMode:I
    const v2, 0x7f800000
${rangesToInfinity("v8", "v1", "v2")}"""
                ws.updateClass(ldaType, aospOld.replaceFirst(text, rep))
            } else if (text.contains("getDesiredDisplayModeSpecs(Landroid/os/IBinder;)$ds\n\n    move-result-object v7") &&
                text.contains("v6, Landroid/view/SurfaceControl\$DynamicDisplayInfo;->activeDisplayModeId:I")
            ) {
                val rep = """    const-string v1, "OneOS: desired display mode specs from SurfaceFlinger are null, using the active mode"
    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I
    new-instance v7, $ds
    invoke-direct {v7}, $ds-><init>()V
    iput-object v2, v7, $ds->displayToken:Landroid/os/IBinder;
    iget v1, v6, Landroid/view/SurfaceControl${'$'}DynamicDisplayInfo;->activeDisplayModeId:I
    iput v1, v7, $ds->defaultMode:I
    const v1, 0x7f800000
${rangesToInfinity("v7", "v0", "v1")}"""
                ws.updateClass(ldaType, aospOld.replaceFirst(text, rep))
            }
        }
    }

    /** `coloros_sc_brightness_auto.py`: gate ColorOS's forced HWC brightness on `persist.oneos.bl_hwc_auto` (MediaTek Galaxies). */
    fun applyColorOsBrightnessAuto(ws: DexJarWorkspace) {
        val type = "Lcom/android/server/display/LocalDisplayAdapter\$LocalDisplayDevice;"
        val s = ws.readClass(type) ?: return
        if (s.contains(":oneos_bl_hwc_auto") || !s.contains("canSetBrightnessViaHwc")) return
        val a = "Lcom/android/server/display/LocalDisplayAdapter\$BacklightAdapter;"
        val forcedRe = Regex(
            """(    invoke-virtual \{v\d+, v\d+\}, ${Regex.escape(a)}->setForceSurfaceControl\(Z\)V\n)\n(?:    \.line \d+\n)?    iget-object (v\d+), p0, Lcom/android/server/display/LocalDisplayAdapter\${'$'}LocalDisplayDevice;->mBacklightAdapter:${Regex.escape(a)}\n\n    const/4 (v\d+), 0x1\n\n    invoke-virtual \{\2, \3\}, ${Regex.escape(a)}->setForceSurfaceControl\(Z\)V\n""",
        )
        val hits = forcedRe.findAll(s).toList()
        if (hits.size == 1) {
            val patched = forcedRe.replaceFirstMatch(s) { mr ->
                val adapter = mr.groupValues[2]
                val flag = mr.groupValues[3]
                mr.groupValues[1] +
                    "\n    const-string $flag, \"persist.oneos.bl_hwc_auto\"\n" +
                    "    const/4 $adapter, 0x0\n" +
                    "    invoke-static {$flag, $adapter}, Landroid/os/SystemProperties;->getBoolean(Ljava/lang/String;Z)Z\n" +
                    "    move-result $flag\n" +
                    "    if-nez $flag, :oneos_bl_hwc_auto\n" +
                    "    iget-object $adapter, p0, Lcom/android/server/display/LocalDisplayAdapter\$LocalDisplayDevice;->mBacklightAdapter:$a\n" +
                    "    const/4 $flag, 0x1\n" +
                    "    invoke-virtual {$adapter, $flag}, $a->setForceSurfaceControl(Z)V\n" +
                    "    :oneos_bl_hwc_auto\n"
            }
            ws.updateClass(type, patched)
        }
    }

    /** `samsung_no_knoxguard30.py`: skip KnoxGuard 3.0 startup in One UI guests. */
    fun applySamsungNoKnoxGuard30(ws: DexJarWorkspace) {
        val ssType = "Lcom/android/server/SystemServer;"
        val text = ws.readClass(ssType) ?: return
        if (!text.contains("Lcom/samsung/android/knoxguard30/service/KnoxGuard30Service;-><init>") ||
            text.contains("KnoxGuard 3.0 not started")
        ) return
        val pat = Regex(
            """(    invoke-static \{\}, Landroid/os/FactoryTest;->isFactoryBinary\(\)Z\n\n    move-result (v\d+)\n\n)    if-nez \2, (:cond_\w+)\n(\n    const-string(?:/jumbo)? \2, "StartKnoxGuard"\n)""",
        )
        if (pat.findAll(text).count() == 1) {
            ws.updateClass(ssType, pat.replaceFirstMatch(text) { mr ->
                "${mr.groupValues[1]}    # OneOS: KnoxGuard 3.0 not started in guest\n    goto ${mr.groupValues[3]}\n${mr.groupValues[4]}"
            })
        }
    }

    /** `guest_face_feature_guard.py`: prevent Samsung face HAL extra features from overflowing `FaceGetFeatureClient` arrays. */
    fun applyFaceFeatureGuard(ws: DexJarWorkspace) {
        val type = "Lcom/android/server/biometrics/sensors/face/aidl/FaceGetFeatureClient;"
        val s = ws.readClass(type) ?: return
        if (s.contains(":oneos_feature_skip")) return
        val putRe = Regex(
            """(invoke-static \{v\d+\}, Lcom/android/server/biometrics/sensors/face/aidl/AidlConversionUtils;->convertAidlToFrameworkFeature\(B\)I\n(?:\s*\.line \d+\n)?\s*move-result (v\d+)\n(?:\s*\.line \d+\n)?\s*invoke-static \{\2\}, Ljava/lang/Integer;->valueOf\(I\)Ljava/lang/Integer;\n(?:\s*\.line \d+\n)?\s*move-result-object (v\d+)\n)((?:\s*\.line \d+\n)?\s*sget-object (v\d+), Ljava/lang/Boolean;->TRUE:Ljava/lang/Boolean;\n(?:\s*\.line \d+\n)?\s*invoke-virtual \{(v\d+), \3, \5\}, Ljava/util/HashMap;->put\(Ljava/lang/Object;Ljava/lang/Object;\)Ljava/lang/Object;\n)""",
        )
        val m = putRe.find(s) ?: return
        val k = m.groupValues[3]
        val t = m.groupValues[5]
        val map = m.groupValues[6]
        val guard = "    invoke-virtual {$map, $k}, Ljava/util/HashMap;->containsKey(Ljava/lang/Object;)Z\n    move-result $t\n    if-eqz $t, :oneos_feature_skip\n"
        val updated = s.substring(0, m.groups[4]!!.range.first) + guard + m.groupValues[4] + "    :oneos_feature_skip\n" + s.substring(m.groups[4]!!.range.last + 1)
        ws.updateClass(type, updated)
    }

    /** `guest_soundtrigger_no_reboot.py`: do not reboot One UI's audio HAL when a sound-trigger model is refused. */
    fun applySoundTriggerNoReboot(ws: DexJarWorkspace) {
        val type = "Lcom/android/server/soundtrigger_middleware/SoundTriggerHalEnforcer;"
        val t = ws.readClass(type) ?: return
        if (t.contains("oneos_st_no_reboot")) return
        val msg = "\"Exception caught from HAL, rebooting HAL\""
        if (!t.contains(msg)) return
        val mRe = Regex("""^\.method (?:public |private |protected )?(?:final )?handleException\(Ljava/lang/RuntimeException;\)(?:Ljava/lang/RuntimeException;|V)\n([\s\S]*?)^\.end method""", RegexOption.MULTILINE)
        val m = mRe.find(t) ?: return
        val body = m.groupValues[1]
        val cm = Regex("""^(\s*)const-string (v\d+), "Exception caught from HAL, rebooting HAL"$""", RegexOption.MULTILINE).find(body) ?: return
        if (!Regex("""->reboot\(\)V\n(?:\s*\.line \d+\n|\s*\n)*\s*throw p1\n""").containsMatchIn(body)) return
        val ind = cm.groupValues[1]
        val reg = cm.groupValues[2]
        val ins = "${ind}instance-of $reg, p1, Landroid/os/ServiceSpecificException;\n" +
            "${ind}if-eqz $reg, :oneos_st_no_reboot\n" +
            "${ind}throw p1\n" +
            "${ind}:oneos_st_no_reboot\n"
        val body2 = body.substring(0, cm.range.first) + ins + body.substring(cm.range.first)
        ws.updateClass(type, t.substring(0, m.groups[1]!!.range.first) + body2 + t.substring(m.groups[1]!!.range.last + 1))
    }

    /** `oplus_soundtrigger_no_hal.py`: stop ColorOS's infinite sound-trigger HAL retry on Exynos phones without soundtrigger. */
    fun applyOplusSoundTriggerNoHal(ws: DexJarWorkspace) {
        val type = "Lcom/android/server/soundtrigger_middleware/SoundTriggerModule;"
        val t = ws.readClass(type) ?: return
        val msg = "\"Failed to init SoundTriggerHal.\""
        if (!t.contains(msg) || t.contains("oplus_soundtrigger_no_hal")) return
        val mRe = Regex("""^\.method private attachToHal\(\)V\n([\s\S]*?)^\.end method""", RegexOption.MULTILINE)
        val m = mRe.find(t) ?: return
        val body = m.groupValues[1]
        val pat = Regex("""(^\s*move-exception (v\d+)\n(?:\s*\.local [^\n]*\n|\s*\.line \d+\n|\s*\n)*)(\s*const-string (v\d+), "Failed to init SoundTriggerHal\."\n)""", RegexOption.MULTILINE)
        val mm = pat.find(body) ?: return
        val exc = mm.groupValues[2]
        val tmp = mm.groupValues[4]
        if (exc == tmp) return
        val ins = "    # OneOS: oplus_soundtrigger_no_hal\n" +
            "    instance-of $tmp, $exc, Ljava/util/NoSuchElementException;\n" +
            "    if-eqz $tmp, :oplus_soundtrigger_no_hal_retry\n" +
            "    throw $exc\n" +
            "    :oplus_soundtrigger_no_hal_retry\n"
        val body2 = body.substring(0, mm.groups[1]!!.range.last + 1) + ins + body.substring(mm.groups[1]!!.range.last + 1)
        ws.updateClass(type, t.substring(0, m.groups[1]!!.range.first) + body2 + t.substring(m.groups[1]!!.range.last + 1))
    }

    /** `oplus_wait_for_service.py`: swap `ServiceManager.waitForService` -> `checkService` for absent OPPO daemons. */
    fun applyOplusWaitForService(ws: DexJarWorkspace, onlyServices: Set<String>? = null) {
        val waitCall = "Landroid/os/ServiceManager;->waitForService(Ljava/lang/String;)Landroid/os/IBinder;"
        val checkCall = "Landroid/os/ServiceManager;->checkService(Ljava/lang/String;)Landroid/os/IBinder;"
        val keep = setOf("installd", "cotaservice")
        val candidates = ws.selectClasses(methodOwners = setOf("Landroid/os/ServiceManager;"))

        for (type in candidates) {
            val text = ws.requireClass(type)
            if (!text.contains(waitCall)) continue
            val lines = text.split("\n").toMutableList()
            var dirty = false
            var i = 0
            while (i < lines.size) {
                val line = lines[i]
                if (!line.contains(waitCall)) {
                    i++
                    continue
                }
                val invM = Regex("""invoke-static(?:/range)?\s*\{([^}]+)\},\s*${Regex.escape(waitCall)}""").find(line)
                var argReg = invM?.groupValues?.get(1)?.substringBefore(',')?.substringBefore("..")?.trim()
                var target: String? = null
                for (j in i - 1 downTo maxOf(0, i - 15)) {
                    val lj = lines[j].trim()
                    if (lj.startsWith(".method ")) break
                    if (argReg != null) {
                        val cm = Regex("""^const-string(?:/jumbo)?\s+${Regex.escape(argReg)},\s*"(.*)"$""").matchEntire(lj)
                        if (cm != null) {
                            target = cm.groupValues[1]
                            break
                        }
                        val mv = Regex("""^move(?:-object)?(?:/from16|/16)?\s+${Regex.escape(argReg)},\s*(\S+)$""").matchEntire(lj)
                        if (mv != null) {
                            argReg = mv.groupValues[1]
                            continue
                        }
                    }
                }
                if (target in keep || (onlyServices != null && target !in onlyServices)) {
                    i++
                    continue
                }
                lines[i] = line.replace(waitCall, checkCall)
                dirty = true
                // Add null check if void method uses returned binder unchecked
                var k = i + 1
                while (k < lines.size && (lines[k].trim().isEmpty() || lines[k].trim().startsWith(".") || lines[k].trim().startsWith(":"))) k++
                if (k < lines.size && lines[k].trim().startsWith("move-result-object ")) {
                    val reg = lines[k].trim().split(Regex("\\s+"))[1]
                    var at = k + 1
                    while (at < lines.size && (lines[at].trim().isEmpty() || lines[at].trim().startsWith(".local"))) at++
                    var nullChecked = false
                    for (scan in at until minOf(lines.size, at + 15)) {
                        val sc = lines[scan].trim()
                        if (sc == ".end method") break
                        if (sc.isEmpty() || sc.startsWith(".") || sc.startsWith(":") || sc.startsWith("#")) continue
                        if (sc.startsWith("if-eqz $reg,") || sc.startsWith("if-nez $reg,")) {
                            nullChecked = true
                        }
                        break
                    }
                    val mHdr = (i - 1 downTo 0).firstOrNull { lines[it].startsWith(".method ") }?.let { lines[it] } ?: ""
                    if (!nullChecked && mHdr.trim().endsWith(")V")) {
                        val lbl = "oneos_have_binder_$i"
                        lines.addAll(at, listOf("    if-nez $reg, :$lbl", "    return-void", "    :$lbl"))
                        i += 3
                    }
                }
                i++
            }
            if (dirty) ws.updateClass(type, lines.joinToString("\n"))
        }
    }

    /** `oplus_boot_hangs.py`: ColorOS `oplus-services.jar` QSPM wait, `dumpenvironment`, `zygote_ocomp`, and `gettpinfo` guards. */
    fun applyOplusBootHangs(ws: DexJarWorkspace) {
        // 1. GameGpuControlPanel.onBootCompleted
        val gameType = "Lcom/android/server/app/features/GameGpuControlPanel;"
        ws.readClass(gameType)?.let { src ->
            val ls = src.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(ls) {
                it == ".method public onBootCompleted(Landroid/content/Context;Landroid/os/Handler;)V"
            }
            if (bounds != null) {
                SmaliEdit.ensureMinLocals(ls, bounds.first, bounds.second, 2)
                val at = SmaliEdit.firstCodeIndex(ls, bounds.first, bounds.second)
                ls.addAll(
                    at,
                    listOf(
                        "    const-string v0, \"OneOS\"",
                        "    const-string v1, \"GameGpuControlPanel.onBootCompleted skipped\"",
                        "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                        "    return-void",
                        "",
                    ),
                )
                ws.updateClass(gameType, ls.joinToString("\n"))
            }
        }
        // 2. ctl.start dumpenvironment
        val dumpRe = Regex("""    const-string v0, "ctl\.start"\n\n    const-string v2, "dumpenvironment"\n\n    invoke-static \{v0, v2\}, Landroid/os/SystemProperties;->set\(Ljava/lang/String;Ljava/lang/String;\)V\n""")
        for (type in ws.selectClasses(constStrings = setOf("dumpenvironment"))) {
            val src = ws.requireClass(type)
            val rep = dumpRe.replace(src, "    # OneOS: ctl.start dumpenvironment dropped\n")
            if (rep != src) ws.updateClass(type, rep)
        }
        // 3. AppErrorsExtImpl.notifyZygoteProcessAppCrashed
        val errType = "Lcom/android/server/am/AppErrorsExtImpl;"
        ws.readClass(errType)?.let { src ->
            val ls = src.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(ls) {
                it == ".method private notifyZygoteProcessAppCrashed(Landroid/content/Context;Lcom/android/server/am/ProcessRecord;)V"
            }
            if (bounds != null) {
                val at = SmaliEdit.firstCodeIndex(ls, bounds.first, bounds.second)
                ls.addAll(at, listOf("    # OneOS: no zygote_ocomp in container", "    return-void", ""))
                ws.updateClass(errType, ls.joinToString("\n"))
            }
        }
        // 4. getTpInfo ctl.start gettpinfo
        for (type in listOf(
            "Lcom/android/server/input/KeyGestureControllerExtlmpl;",
            "Lcom/android/server/policy/PhoneWindowManagerExtImpl;",
            "Lcom/android/server/policy/StrategyBlackscreenshot;",
        )) {
            val src = ws.readClass(type) ?: continue
            val ls = src.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(ls) {
                it.endsWith(" getTpInfo(Ljava/lang/String;Ljava/lang/String;)V")
            } ?: continue
            var dirty = false
            for (k in bounds.first..bounds.second) {
                if (ls[k].trim() == "invoke-static {p1, p2}, Landroid/os/SystemProperties;->set(Ljava/lang/String;Ljava/lang/String;)V") {
                    ls[k] = "    # OneOS: ctl.start gettpinfo dropped"
                    dirty = true
                }
            }
            if (dirty) ws.updateClass(type, ls.joinToString("\n"))
        }
    }

    /** `miui_guards.py`: HyperOS `miui-services.jar` and `apprecovery.proinstaller.jar` host-safety guards. */
    fun applyMiuiGuards(ws: DexJarWorkspace, proinstallerOnly: Boolean) {
        fun stubReturn(lines: MutableList<String>, header: String, kind: String): Boolean {
            val bounds = SmaliEdit.findMethodBounds(lines) { it == header } ?: return false
            val (s, e) = bounds
            val need = when (kind) {
                "V" -> 0
                "Z", "I" -> 1
                else -> 2
            }
            if (need > 0) SmaliEdit.ensureMinLocals(lines, s, e, need)
            val at = SmaliEdit.firstCodeIndex(lines, s, e)
            val code = when (kind) {
                "V" -> listOf("    # oneos: returns at entry (miui_guards)", "    return-void", "")
                "Z", "I" -> listOf("    const/4 v0, 0x0", "    return v0", "")
                "J" -> listOf("    const-wide/16 v0, 0x0", "    return-wide v0", "")
                "throw" -> listOf(
                    "    new-instance v0, Landroid/os/RemoteException;",
                    "    const-string v1, \"OneOS: not sent to the phone's netd\"",
                    "    invoke-direct {v0, v1}, Landroid/os/RemoteException;-><init>(Ljava/lang/String;)V",
                    "    throw v0",
                    "",
                )
                else -> throw PatchRefusedException("Unknown return kind $kind")
            }
            lines.addAll(at, code)
            return true
        }

        if (proinstallerOnly) {
            val type = "Lcom/miui/me/server/auto_install/InstallService;"
            val ls = ws.requireClass(type).split("\n").toMutableList()
            if (!stubReturn(ls, ".method public onStart()V", "V") || !stubReturn(ls, ".method private installApks()V", "V")) {
                throw PatchRefusedException("InstallService: missing onStart or installApks")
            }
            ws.updateClass(type, ls.joinToString("\n"))
            return
        }

        val entryTargets = listOf(
            Triple("Lcom/android/server/SystemServerImpl;", ".method private static rebootIntoRecovery()V", "V"),
            Triple("Lcom/android/server/BcbUtil;", ".method private static setupOrClearBcb(ZLjava/lang/String;)Z", "Z"),
            Triple("Lcom/android/server/RescuePartyXM;", ".method private static executeFactoryReset(Landroid/content/Context;ILjava/lang/String;)V", "V"),
            Triple("Lcom/android/server/RescuePartyXM\$2;", ".method public run()V", "V"),
            Triple("Lcom/miui/server/MiuiInitServer;", ".method public doFactoryReset(Z)V", "V"),
            Triple("Lcom/miui/server/MiuiInitServer;", ".method private deletePackagesByRegion()V", "V"),
            Triple("Lcom/android/server/LiteFactoryResetImpl;", ".method public startLiteFactoryReset()V", "V"),
            Triple("Lcom/android/server/pm/PreinstallApp;", ".method public static copyPreinstallApps(Lcom/android/server/pm/PackageManagerService;Lcom/android/server/pm/Settings;)V", "V"),
            Triple("Lcom/android/server/pm/PreinstallApp;", ".method public static installCustApps(Landroid/content/Context;)V", "V"),
            Triple("Lcom/android/server/pm/PreinstallApp;", ".method public static installVanwardCustApps(Landroid/content/Context;)V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method public performLegacyCopyPreinstall()V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method public installCustApps()V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method public installVanwardApps()V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method public onStartJob(Lcom/android/server/pm/BackgroundPreinstalloptService;Landroid/app/job/JobParameters;)Z", "Z"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method private batchInstallApps(Ljava/util/List;)V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method private copyLegacyPreisntallApp(Ljava/lang/String;Lcom/android/server/pm/pkg/PackageStateInternal;Landroid/content/pm/parsing/PackageLite;)V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method private copyMiuiPreinstallApp(Ljava/lang/String;Lcom/android/server/pm/pkg/PackageStateInternal;Lcom/android/internal/pm/parsing/pkg/ParsedPackage;)V", "V"),
            Triple("Lcom/android/server/pm/MiuiPreinstallHelper;", ".method public deleteArtifactsForPreinstall(Lcom/android/server/pm/PackageSetting;ZI)V", "V"),
            Triple("Lcom/android/server/ExtendMImpl;", ".method private startExtM()V", "V"),
        )
        for ((type, hdr, kind) in entryTargets) {
            val text = ws.readClass(type) ?: continue
            val ls = text.split("\n").toMutableList()
            if (stubReturn(ls, hdr, kind)) ws.updateClass(type, ls.joinToString("\n"))
        }

        // RescuePartyImpl sys.powerctl
        ws.readClass("Lcom/android/server/RescuePartyImpl;")?.let { src ->
            ws.updateClass("Lcom/android/server/RescuePartyImpl;", src.replace("\"sys.powerctl\"", "\"oneos.guest.powerctl\""))
        }
        // MiuiGcImproveImpl IVold.setDiscardIoAwareGran
        ws.readClass("Lcom/android/server/MiuiGcImproveImpl;")?.let { src ->
            val rep = Regex("""^\s*invoke-interface \{v\d+(?:, [vp]\d+)?\}, Landroid/os/IVold;->setDiscardIoAwareGran\((?:I)?\)V\s*$""", RegexOption.MULTILINE)
                .replace(src, "    # OneOS: IVold.setDiscardIoAwareGran dropped\n    nop")
            ws.updateClass("Lcom/android/server/MiuiGcImproveImpl;", rep)
        }
        // MiuiNetworkManagementService + IOemNetd$Stub$Proxy
        ws.readClass("Lcom/android/internal/net/IOemNetd\$Stub\$Proxy;")?.let { src ->
            val ls = src.split("\n").toMutableList()
            val keep = listOf("<init>(", "asBinder(", "getInterfaceDescriptor(", "isAlive(")
            val hdrs = ls.filter { it.startsWith(".method ") && keep.none { k -> it.contains(k) } }
            for (h in hdrs) stubReturn(ls, h, "throw")
            ws.updateClass("Lcom/android/internal/net/IOemNetd\$Stub\$Proxy;", ls.joinToString("\n"))
        }
        // ShutdownThreadImpl ctl.start bootanim
        ws.readClass("Lcom/android/server/power/ShutdownThreadImpl;")?.let { src ->
            val bootAnimRe = Regex(
                """^\s*const-string(?:/jumbo)? (v\d+), "service\.bootanim\.exit"\n\n?\s*const-string (v\d+), "0"\n\n?\s*invoke-static \{\1, \2\}, Landroid/os/SystemProperties;->set\(Ljava/lang/String;Ljava/lang/String;\)V\n\n?(?:\s*\.line \d+\n)?\s*const-string(?:/jumbo)? (v\d+), "ctl\.start"\n\n?\s*const-string (v\d+), "bootanim"\n\n?\s*invoke-static \{\3, \4\}, Landroid/os/SystemProperties;->set\(Ljava/lang/String;Ljava/lang/String;\)V""",
                RegexOption.MULTILINE,
            )
            ws.updateClass("Lcom/android/server/power/ShutdownThreadImpl;", bootAnimRe.replace(src, "    # OneOS: ctl.start bootanim dropped"))
        }
    }

    /** `vivo_guards.py` core guards for `vivo-services.jar`, `services.jar`, and `framework.jar`. */
    fun applyVivoServicesGuards(ws: DexJarWorkspace) {
        // Block vivo IOemNetd$Stub$Proxy transactions from hitting One UI's netd
        val proxyType = "Lcom/android/internal/net/IOemNetd\$Stub\$Proxy;"
        ws.readClass(proxyType)?.let { src ->
            val ls = src.split("\n").toMutableList()
            val keep = listOf("<init>(", "asBinder(", "getInterfaceDescriptor(")
            val hdrs = ls.filter { it.startsWith(".method ") && !it.contains(" static ") && keep.none { k -> it.contains(k) } }
            for (h in hdrs) {
                val bounds = SmaliEdit.findMethodBounds(ls) { it == h } ?: continue
                SmaliEdit.ensureMinLocals(ls, bounds.first, bounds.second, 2)
                val at = SmaliEdit.firstCodeIndex(ls, bounds.first, bounds.second)
                ls.addAll(
                    at,
                    listOf(
                        "    new-instance v0, Landroid/os/RemoteException;",
                        "    const-string v1, \"OneOS: vivo IOemNetd not sent to host netd\"",
                        "    invoke-direct {v0, v1}, Landroid/os/RemoteException;-><init>(Ljava/lang/String;)V",
                        "    throw v0",
                        "",
                    ),
                )
            }
            ws.updateClass(proxyType, ls.joinToString("\n"))
        }
        applyVivoHalExtensionGuard(ws, "OneOSVivoExtSvc")
    }

    fun applyVivoMainServicesHooks(ws: DexJarWorkspace) {
        // MediaTek RTC alarm manager -> false so AOSP AlarmManagerService runs
        val ssType = "Lcom/android/server/SystemServer;"
        ws.readClass(ssType)?.let { src ->
            val alarmRe = Regex("""^(    invoke-virtual \{(v\d+)\}, Lcom/vivo/server/adapter/AbsSystemServerAdapter;->startMtkAlarmManagerService\(\)Z\n(?:\n|    \.line \d+\n)*    move-result \2\n)""", RegexOption.MULTILINE)
            if (alarmRe.containsMatchIn(src)) {
                ws.updateClass(ssType, alarmRe.replace(src) { mr -> "    const/4 ${mr.groupValues[2]}, 0x0\n" })
            }
        }
        applyVivoHalExtensionGuard(ws, "OneOSVivoExtSys")
    }

    fun applyVivoFrameworkHooks(ws: DexJarWorkspace) {
        val jsonOp = "Landroid/hardware/camera2/vivo_ext/VivoJavaJsonOperate;"
        ws.readClass(jsonOp)?.let { src ->
            val ls = src.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(ls) { it.startsWith(".method public static ") && it.endsWith("parseAllJsonConfigToCache()I") }
            if (bounds != null) {
                SmaliEdit.ensureMinLocals(ls, bounds.first, bounds.second, 1)
                val at = SmaliEdit.firstCodeIndex(ls, bounds.first, bounds.second)
                ls.addAll(at, listOf("    const/4 v0, 0x0", "    return v0", ""))
                ws.updateClass(jsonOp, ls.joinToString("\n"))
            }
        }
        val mwType = "Landroid/util/VivoMwUtils;"
        ws.readClass(mwType)?.let { src ->
            val mwRe = Regex("""(    const-string(?:/jumbo)? (v\d+), "vivo\.software\.multiwindow\.newadvanced"\n(?:\n|    \.line \d+\n)*    invoke-static \{\2\}, Landroid/util/FtFeature;->isFeatureSupport\(Ljava/lang/String;\)Z\n(?:\n|    \.line \d+\n)*)    move-result (v\d+)\n""")
            if (mwRe.containsMatchIn(src)) {
                ws.updateClass(mwType, mwRe.replaceFirstMatch(src) { mr -> "${mr.groupValues[1]}    const/4 ${mr.groupValues[3]}, 0x1\n" })
            }
        }
    }

    private fun applyVivoHalExtensionGuard(ws: DexJarWorkspace, helperName: String) {
        val helperType = "Loneos/vivo/$helperName;"
        val extRe = Regex("""^(    invoke-interface \{(v\d+)\}, Landroid/os/IBinder;->getExtension\(\)Landroid/os/IBinder;\n(?:\n|    \.line \d+\n)*    move-result-object \2\n)""", RegexOption.MULTILINE)
        var any = false
        for (type in ws.selectClasses(methodOwners = setOf("Landroid/os/IBinder;"))) {
            if (type == helperType) continue
            val src = ws.requireClass(type)
            if (!src.contains("->getExtension()Landroid/os/IBinder;")) continue
            val rep = extRe.replace(src) { mr ->
                "${mr.groupValues[1]}    invoke-static/range {${mr.groupValues[2]} .. ${mr.groupValues[2]}}, $helperType->onlyVivo(Landroid/os/IBinder;)Landroid/os/IBinder;\n    move-result-object ${mr.groupValues[2]}\n"
            }
            if (rep != src) {
                ws.updateClass(type, rep)
                any = true
            }
        }
        if (any && !ws.hasClass(helperType)) {
            ws.addClass(
                helperType,
                """.class public final $helperType
.super Ljava/lang/Object;
.method public static onlyVivo(Landroid/os/IBinder;)Landroid/os/IBinder;
    .locals 3
    const/4 v0, 0x0
    if-nez p0, :check
    return-object v0
    :check
    :try_start_0
    invoke-interface {p0}, Landroid/os/IBinder;->getInterfaceDescriptor()Ljava/lang/String;
    move-result-object v1
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :failed
    if-eqz v1, :refuse
    const-string v2, "vendor.vivo."
    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v2
    if-eqz v2, :refuse
    return-object p0
    :refuse
    return-object v0
    :failed
    return-object v0
.end method
""",
            )
        }
    }

    // =========================================================================
    // framework.jar patches (Camera ABI, Samsung VoLTE stand-ins, Looper, PolicyMetadata)
    // =========================================================================

    /**
     * `pixel_camera_abi.py`: renumbers guest `framework.jar` camera AIDL proxies & callback switches
     * to match One UI's `cameraserver` (`host_camera*.txt`).
     */
    fun applyCameraAbi(
        ws: DexJarWorkspace,
        hostTableResource: String,
        keepCompat6thField: Boolean,
        compatAsInt: Boolean,
    ): Boolean {
        val callbackIfaces = setOf(
            "android.hardware.ICameraServiceListener",
            "android.hardware.camera2.ICameraDeviceCallbacks",
        )
        val unusedCode = 200
        val notToHost = if (keepCompat6thField) emptySet() else setOf("notifyPkgListParamChange")
        val cci = "Landroid/content/res/CameraCompatibilityInfo;"

        // Parse host_camera*.txt: <iface> <method> <code> <sig>
        val host = linkedMapOf<String, LinkedHashMap<String, Pair<Int, String>>>()
        for (raw in PatchResources.text(hostTableResource).lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 4)
            if (parts.size != 4) throw PatchRefusedException("$hostTableResource: malformed line '$line'")
            host.getOrPut(parts[0]) { linkedMapOf() }[parts[1]] = parts[2].toInt() to parts[3]
        }

        val txFieldRe = Regex("""^\.field static final (?:[a-z-]+ )*TRANSACTION_(\w+):I = (0x[0-9a-f]+|\d+)\s*$""", RegexOption.MULTILINE)
        val sigRe = Regex(""" ([A-Za-z_$][A-Za-z0-9_$]*)(\([^)]*\)\S+)$""")
        val constRe = Regex("""^(\s*)const(/4|/16|)\s+([vp]\d+),\s*(-?0x[0-9a-f]+|-?\d+)\s*$""")
        val transactCall = "Landroid/os/IBinder;->transact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"

        var anyChanged = false

        for ((iface, hMethods) in host) {
            val baseDesc = "L" + iface.replace('.', '/')
            val stubType = "$baseDesc\$Stub;"
            val proxyType = "$baseDesc\$Stub\$Proxy;"
            val stubText = ws.requireClass(stubType)
            val proxyText = ws.requireClass(proxyType)

            val codes = txFieldRe.findAll(stubText).associate {
                val v = it.groupValues[2]
                it.groupValues[1] to (if (v.startsWith("0x")) v.drop(2).toInt(16) else v.toInt())
            }
            val sigs = mutableMapOf<String, String>()
            for (m in Regex("""^\.method .*$""", RegexOption.MULTILINE).findAll(proxyText)) {
                val sm = sigRe.find(m.value) ?: continue
                if (sm.groupValues[1] in codes) sigs[sm.groupValues[1]] = sm.groupValues[2]
            }
            val guest = codes.keys.associateWith { n ->
                val s = sigs[n] ?: throw PatchRefusedException("$proxyType lacks method $n declared in Stub")
                codes.getValue(n) to s
            }

            if (iface !in callbackIfaces) {
                var pLines = proxyText.split("\n").toMutableList()
                var proxyDirty = false
                var needsOverrideHelper = false
                var idx = 0
                while (idx < pLines.size) {
                    if (!pLines[idx].startsWith(".method ")) {
                        idx++
                        continue
                    }
                    val sm = sigRe.find(pLines[idx])
                    var end = (idx + 1 until pLines.size).first { pLines[it].trim() == ".end method" }
                    val mName = sm?.groupValues?.get(1)
                    val bodyHasTx = (idx..end).any { pLines[it].contains(transactCall) }
                    if (mName == null || !bodyHasTx || mName !in guest) {
                        idx = end + 1
                        continue
                    }
                    val (gCode, gSig) = guest.getValue(mName)
                    val hEntry = if (mName in notToHost) null else hMethods[mName]
                    if (hEntry == null) {
                        if (!gSig.endsWith(")V")) {
                            SmaliEdit.ensureMinLocals(pLines, idx, end, 2)
                            val at = SmaliEdit.firstCodeIndex(pLines, idx, end)
                            val block = listOf(
                                "    new-instance v0, Landroid/os/RemoteException;",
                                "    const-string v1, \"OneOS: $iface.$mName is not on this phone\"",
                                "    invoke-direct {v0, v1}, Landroid/os/RemoteException;-><init>(Ljava/lang/String;)V",
                                "    throw v0",
                                "",
                            )
                            pLines.addAll(at, block)
                            end += block.size
                            proxyDirty = true
                            idx = end + 1
                            continue
                        }
                    }
                    val hCode = hEntry?.first ?: unusedCode
                    val hSig = hEntry?.second ?: gSig
                    var asInt = false
                    if (hSig != gSig) {
                        if (compatAsInt && gSig.contains(cci) && gSig.replace(cci, "I") == hSig) {
                            asInt = true
                        } else {
                            throw PatchRefusedException("$iface.$mName: signature mismatch (host $hSig vs guest $gSig)")
                        }
                    }
                    if (hCode != gCode || asInt) {
                        if (asInt) {
                            val pr = findCciParamRegister(gSig, cci)
                            val wtoRe = Regex("""^(\s*)invoke-virtual \{([vp]\d+), ${Regex.escape(pr)}, [vp]\d+\}, Landroid/os/Parcel;->writeTypedObject\(Landroid/os/Parcelable;I\)V$""")
                            val hits = (idx..end).filter { wtoRe.matches(pLines[it]) }
                            if (hits.size != 1) throw PatchRefusedException("$iface.$mName: expected 1 writeTypedObject($pr), found ${hits.size}")
                            val hm = wtoRe.matchEntire(pLines[hits[0]])!!
                            val ind = hm.groupValues[1]
                            val parcel = hm.groupValues[2]
                            val repl = listOf(
                                "${ind}invoke-static {$pr}, $proxyType->oneosRotationOverride($cci)I",
                                "${ind}move-result $pr",
                                "${ind}invoke-virtual {$parcel, $pr}, Landroid/os/Parcel;->writeInt(I)V",
                            )
                            pLines.removeAt(hits[0])
                            pLines.addAll(hits[0], repl)
                            end += repl.size - 1
                            needsOverrideHelper = true
                        }
                        if (hCode != gCode) {
                            val txHits = (idx..end).filter { pLines[it].contains(transactCall) }
                            if (txHits.size != 1) throw PatchRefusedException("$iface.$mName: expected 1 transact call")
                            val txLine = pLines[txHits[0]]
                            val regs = Regex("""invoke-interface \{([^}]*)\}""").find(txLine)!!.groupValues[1].split(",").map { it.trim() }
                            val codeReg = regs[1]
                            val ci = (txHits[0] - 1 downTo idx + 1).firstOrNull {
                                val cm = constRe.matchEntire(pLines[it])
                                cm != null && cm.groupValues[3] == codeReg
                            } ?: throw PatchRefusedException("$iface.$mName: no const for $codeReg before transact")
                            val cm = constRe.matchEntire(pLines[ci])!!
                            val width = if (hCode < 8 && (codeReg.startsWith("v") || cm.groupValues[2] == "/4")) "/4" else "/16"
                            pLines[ci] = "${cm.groupValues[1]}const$width $codeReg, 0x${hCode.toString(16)}"
                        }
                        proxyDirty = true
                    }
                    idx = end + 1
                }
                if (needsOverrideHelper && pLines.none { it.contains(".method public static oneosRotationOverride(") }) {
                    pLines += """
.method public static oneosRotationOverride(Landroid/content/res/CameraCompatibilityInfo;)I
    .registers 2
    if-eqz p0, :oneos_none
    invoke-static {p0}, Landroid/content/res/CameraCompatibilityInfo;->isCameraCompatModeActive(Landroid/content/res/CameraCompatibilityInfo;)Z
    move-result v0
    if-eqz v0, :oneos_none
    invoke-virtual {p0}, Landroid/content/res/CameraCompatibilityInfo;->shouldOverrideSensorOrientation()Z
    move-result v0
    if-eqz v0, :oneos_rotation_only
    const/4 v0, 0x1
    return v0
    :oneos_rotation_only
    const/4 v0, 0x2
    return v0
    :oneos_none
    const/4 v0, 0x0
    return v0
.end method""".split("\n")
                }
                if (proxyDirty) {
                    ws.updateClass(proxyType, pLines.joinToString("\n"))
                    anyChanged = true
                }
            } else {
                // Callback Stub.onTransact packed-switch remap/drop
                val byCodeHost = hMethods.entries.associate { (n, p) -> p.first to (n to p.second) }
                val byCodeGuest = guest.entries.associate { (n, p) -> p.first to (n to p.second) }
                val remap = mutableMapOf<Int, Pair<String, Int>>()
                val drop = mutableSetOf<Int>()
                for ((c, gp) in byCodeGuest) {
                    val gn = gp.first
                    if (c in byCodeHost) {
                        val (hn, hsig) = byCodeHost.getValue(c)
                        if (hn != gn) {
                            if (hn in guest && guest.getValue(hn).second == hsig) remap[c] = hn to guest.getValue(hn).first
                            else drop += c
                        }
                    } else if (gn in hMethods && hMethods.getValue(gn).first != c && hMethods.getValue(gn).second == gp.second) {
                        drop += c
                    }
                }
                if (drop.isNotEmpty() || remap.isNotEmpty()) {
                    val sLines = stubText.split("\n")
                    val (os, oe) = SmaliEdit.requireMethodBounds(sLines, "$stubType.onTransact") { it.contains(" onTransact(") }
                    var body = sLines.subList(os, oe + 1).joinToString("\n")
                    val psRe = Regex("""\.packed-switch (0x[0-9a-f]+|\d+)\n((?:\s*:pswitch_\d+\n)+)\s*\.end packed-switch""")
                    val pm = psRe.find(body) ?: throw PatchRefusedException("$stubType.onTransact: no packed-switch")
                    val firstStr = pm.groupValues[1]
                    val first = if (firstStr.startsWith("0x")) firstStr.drop(2).toInt(16) else firstStr.toInt()
                    val labels = pm.groupValues[2].trim().split(Regex("\\s+"))
                    val codeLabels = labels.mapIndexed { i, lab -> (first + i) to lab }.toMap()
                    val resolved = codeLabels.mapValues { (c, lab) ->
                        when {
                            c in remap -> codeLabels.getValue(remap.getValue(c).second)
                            c in drop -> ":oneos_ignored"
                            else -> lab
                        }
                    }
                    val keep = resolved.filterValues { it != ":oneos_ignored" }
                    val lastKept = keep.keys.maxOrNull() ?: first
                    val newLabels = (first..lastKept).map { resolved.getValue(it) }
                    val newTable = ".packed-switch $firstStr\n" + newLabels.joinToString("") { "        $it\n" } + "    .end packed-switch"
                    body = body.replaceRange(pm.range, newTable)
                    if (newTable.contains(":oneos_ignored")) {
                        val swInsnRe = Regex("""^(\s*)packed-switch p1, :pswitch_data_0\n""", RegexOption.MULTILINE)
                        val swm = swInsnRe.find(body) ?: throw PatchRefusedException("$stubType.onTransact: packed-switch instruction not found")
                        body = body.substring(0, swm.range.last + 1) + "${swm.groupValues[1]}:oneos_ignored\n" + body.substring(swm.range.last + 1)
                    }
                    val updated = (sLines.subList(0, os) + body.split("\n") + sLines.subList(oe + 1, sLines.size)).joinToString("\n")
                    ws.updateClass(stubType, updated)
                    anyChanged = true
                }
            }
        }

        // CameraCompatibilityInfo sixth field (mShouldOverrideLensFacingFrontToBack) removal when host reads 5 fields
        if (!compatAsInt && !keepCompat6thField) {
            val compatType = "Landroid/content/res/CameraCompatibilityInfo;"
            val cText = ws.readClass(compatType)
            if (cText != null && cText.contains("mShouldOverrideLensFacingFrontToBack")) {
                var next = cText
                val writeRe = Regex("""(?:    \.line \d+\n)?    iget-boolean [vp]\d+, p0, Landroid/content/res/CameraCompatibilityInfo;->mShouldOverrideLensFacingFrontToBack:Z\n\n    invoke-virtual \{p1, [vp]\d+\}, Landroid/os/Parcel;->writeBoolean\(Z\)V\n""")
                val readRe1 = Regex("""(?:    \.line \d+\n)?    invoke-virtual \{p1\}, Landroid/os/Parcel;->readByte\(\)B\n\n    move-result [vp]\d+\n\n    if-eqz [vp]\d+, :cond_(\d+)\n\n    goto :goto_(\d+)\n\n    :cond_\1\n    move v1, v2\n\n    :goto_\2\n    iput-boolean v1, p0, Landroid/content/res/CameraCompatibilityInfo;->mShouldOverrideLensFacingFrontToBack:Z\n""")
                val readReA18 = Regex("""(?:    \.line \d+\n)?    invoke-virtual \{p1\}, Landroid/os/Parcel;->readByte\(\)B\n\n    move-result [vp]\d+\n\n    if-nez [vp]\d+, :cond_(\d+)\n\n    move v1, v2\n\n    :cond_\1\n    iput-boolean v1, p0, Landroid/content/res/CameraCompatibilityInfo;->mShouldOverrideLensFacingFrontToBack:Z\n""")
                if (writeRe.findAll(next).count() == 1) {
                    next = writeRe.replaceFirst(next, "")
                    next = if (readRe1.containsMatchIn(next)) readRe1.replaceFirst(next, "") else readReA18.replaceFirst(next, "")
                    if (next != cText) {
                        ws.updateClass(compatType, next)
                        anyChanged = true
                    }
                }
            }
        }

        // Android 18 preview CameraStatus sixth field (clientUserId)
        val statusType = "Landroid/hardware/CameraStatus;"
        ws.readClass(statusType)?.let { st ->
            if (st.contains("clientUserId:I")) {
                val statusUserRe = Regex("""(?:    \.line \d+\n)?    invoke-virtual \{p1\}, Landroid/os/Parcel;->readInt\(\)I\n\n    move-result p1\n\n    iput p1, p0, Landroid/hardware/CameraStatus;->clientUserId:I\n""")
                if (statusUserRe.findAll(st).count() == 1) {
                    ws.updateClass(statusType, statusUserRe.replaceFirst(st, ""))
                    anyChanged = true
                }
            }
        }
        return anyChanged
    }

    private fun findCciParamRegister(sig: String, cci: String): String {
        val args = sig.substring(1, sig.indexOf(')'))
        var i = 0
        var reg = 1
        val found = mutableListOf<String>()
        while (i < args.length) {
            var j = i
            while (args[j] == '[') j++
            if (args[j] == 'L') j = args.indexOf(';', j)
            val t = args.substring(i, j + 1)
            if (t == cci) found += "p$reg"
            reg += if (t == "J" || t == "D") 2 else 1
            i = j + 1
        }
        if (found.size != 1) throw PatchRefusedException("Expected 1 CameraCompatibilityInfo arg in $sig, found $found")
        return found[0]
    }

    /** `guest_secims_members.py`: add 36 Samsung VoLTE `com.sec.imsservice` stand-in members to `framework.jar`. */
    fun applySecImsMembers(ws: DexJarWorkspace) {
        val tm = "Landroid/telephony/TelephonyManager;"
        val ss = "Landroid/telephony/ServiceState;"
        val sms = "Landroid/telephony/ims/stub/ImsSmsImplBase;"
        val nullObj = ".locals 1\n    const/4 v0, 0x0\n    return-object v0"
        val falseBody = ".locals 1\n    const/4 v0, 0x0\n    return v0"
        val zeroWide = ".locals 2\n    const-wide/16 v0, 0x0\n    return-wide v0"
        val voidBody = ".locals 0\n    return-void"

        fun perSub(call: String, obj: Boolean): String =
            ".locals 1\n    invoke-virtual {p0, p1}, $tm->createForSubscriptionId(I)$tm\n" +
                "    move-result-object v0\n    invoke-virtual {v0}, $tm->$call\n" +
                "    move-result${if (obj) "-object" else ""} v0\n    return${if (obj) "-object" else ""} v0"

        fun perSlot(call: String, obj: Boolean): String =
            ".locals 1\n    invoke-static {p1}, Landroid/telephony/SubscriptionManager;->getSubscriptionId(I)I\n" +
                "    move-result v0\n    invoke-virtual {p0, v0}, $tm->createForSubscriptionId(I)$tm\n" +
                "    move-result-object v0\n    invoke-virtual {v0}, $tm->$call\n" +
                "    move-result${if (obj) "-object" else ""} v0\n    return${if (obj) "-object" else ""} v0"

        fun gba(istLoad: String): String =
            ".locals 3\n    :try_start_gba\n$istLoad    move-result-object v0\n    if-eqz v0, :gba_no\n" +
                "    invoke-virtual {v0}, Ljava/lang/String;->length()I\n    move-result v1\n" +
                "    const/4 v2, 0x2\n    if-lt v1, v2, :gba_no\n    const/4 v1, 0x0\n" +
                "    invoke-virtual {v0, v1, v2}, Ljava/lang/String;->substring(II)Ljava/lang/String;\n" +
                "    move-result-object v0\n    const/16 v1, 0x10\n" +
                "    invoke-static {v0, v1}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;I)I\n" +
                "    move-result v0\n    and-int/lit8 v0, v0, 0x2\n    if-eqz v0, :gba_no\n" +
                "    const/4 v0, 0x1\n    return v0\n    :try_end_gba\n" +
                "    .catch Ljava/lang/Throwable; {:try_start_gba .. :try_end_gba} :gba_no\n" +
                "    :gba_no\n    const/4 v0, 0x0\n    return v0"

        val members = listOf<Triple<String, String, String?>>(
            Triple("Landroid/os/Build\$VERSION;", ".field public static final SEM_INT:I = 0xe75", null),
            Triple(tm, ".method public getGroupIdLevel2(I)Ljava/lang/String;", nullObj),
            Triple(tm, ".method public checkCallControl(Ljava/lang/String;)Ljava/lang/String;", ".locals 0\n    return-object p1"),
            Triple(tm, ".method public getAllCellInfoForPhone(I)Ljava/util/List;", ".locals 1\n    invoke-virtual {p0}, $tm->getAllCellInfo()Ljava/util/List;\n    move-result-object v0\n    return-object v0"),
            Triple(tm, ".method public getBtid()Ljava/lang/String;", nullObj),
            Triple(tm, ".method public getKeyLifetime()Ljava/lang/String;", nullObj),
            Triple(tm, ".method public getRand()[B", nullObj),
            Triple(tm, ".method public getNextRetryTime()J", zeroWide),
            Triple(tm, ".method public getSubscriberIdForUiccAppType(II)Ljava/lang/String;", perSub("getSubscriberId()Ljava/lang/String;", true)),
            Triple(tm, ".method public hasCall(Ljava/lang/String;)Z", falseBody),
            Triple(tm, ".method public invokeOemRilRequestRawForPhone(I[B[B)I", ".locals 1\n    const/4 v0, -0x1\n    return v0"),
            Triple(tm, ".method public isGbaSupported()Z", gba("    invoke-virtual {p0}, $tm->getIsimIst()Ljava/lang/String;\n")),
            Triple(tm, ".method public isGbaSupported(I)Z", gba("    invoke-virtual {p0, p1}, $tm->createForSubscriptionId(I)$tm\n    move-result-object v0\n    invoke-virtual {v0}, $tm->getIsimIst()Ljava/lang/String;\n")),
            Triple(tm, ".method public semGetDataServiceState(I)I", ".locals 1\n    invoke-virtual {p0, p1}, $tm->createForSubscriptionId(I)$tm\n    move-result-object v0\n    invoke-virtual {v0}, $tm->getServiceState()$ss\n    move-result-object v0\n    if-eqz v0, :oneos_no_state\n    invoke-virtual {v0}, $ss->getDataRegistrationState()I\n    move-result v0\n    return v0\n    :oneos_no_state\n    const/4 v0, 0x1\n    return v0"),
            Triple(tm, ".method public semGetDataState(I)I", perSlot("getDataState()I", false)),
            Triple(tm, ".method public semGetNrMode(I)I", falseBody),
            Triple(tm, ".method public semGetServiceState(I)Landroid/telephony/ServiceState;", perSlot("getServiceState()$ss", true)),
            Triple(tm, ".method public static semGetTelephonyProperty(ILjava/lang/String;Ljava/lang/String;)Ljava/lang/String;", ".locals 1\n    invoke-static {p1, p2}, Landroid/os/SystemProperties;->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;\n    move-result-object v0\n    return-object v0"),
            Triple(tm, ".method public semIsVoNrEnabled()Z", falseBody),
            Triple(tm, ".method public semSetNrMode(IIZ)Z", falseBody),
            Triple(tm, ".method public semSetVoNrEnabled(Z)I", falseBody),
            Triple(tm, ".method public setGbaBootstrappingParams([BLjava/lang/String;Ljava/lang/String;)V", voidBody),
            Triple(ss, ".method public getSnapshotStatus()I", falseBody),
            Triple(ss, ".method public isPsOnlyReg()Z", ".locals 1\n    invoke-virtual {p0}, $ss->getState()I\n    move-result v0\n    if-eqz v0, :oneos_not_ps_only\n    invoke-virtual {p0}, $ss->getDataRegistrationState()I\n    move-result v0\n    if-nez v0, :oneos_not_ps_only\n    const/4 v0, 0x1\n    return v0\n    :oneos_not_ps_only\n    const/4 v0, 0x0\n    return v0"),
            Triple("Landroid/os/INetworkManagementService;", ".method public getNetworkStatsVideoCall(Ljava/lang/String;II)J", zeroWide),
            Triple("Landroid/os/INetworkManagementService;", ".method public startNetworkStatsOnPorts(Ljava/lang/String;II)V", voidBody),
            Triple("Landroid/os/INetworkManagementService;", ".method public stopNetworkStatsOnPorts(Ljava/lang/String;II)V", voidBody),
            Triple("Landroid/telephony/ims/aidl/IImsCallSessionListener;", ".method public callSessionCancelTransferFailed(Landroid/telephony/ims/ImsReasonInfo;)V", voidBody),
            Triple("Landroid/telephony/ims/aidl/IImsCallSessionListener;", ".method public callSessionCancelTransferred()V", voidBody),
            Triple("Landroid/telephony/ims/aidl/IImsCallSessionListener;", ".method public callSessionImsCallEvent(Ljava/lang/String;Landroid/os/Bundle;)V", voidBody),
            Triple(sms, ".method public onSendSmsResultError(IIIIIIII)V", ".locals 0\n    invoke-virtual/range {p0 .. p5}, $sms->onSendSmsResultError(IIIII)V\n    return-void"),
            Triple(sms, ".method public onSendSmsResultIncludeErrClass(IIIIIIIII)V", ".locals 0\n    invoke-virtual/range {p0 .. p5}, $sms->onSendSmsResultError(IIIII)V\n    return-void"),
            Triple(sms, ".method public onReceiveSmsDeliveryReportAck(II)V", voidBody),
            Triple("Landroid/telephony/ims/ImsCallProfile;", ".method public setCallExtraStringArray(Ljava/lang/String;[Ljava/lang/String;)V", ".locals 1\n    invoke-virtual {p0}, Landroid/telephony/ims/ImsCallProfile;->getCallExtras()Landroid/os/Bundle;\n    move-result-object v0\n    invoke-virtual {v0, p1, p2}, Landroid/os/Bundle;->putStringArray(Ljava/lang/String;[Ljava/lang/String;)V\n    return-void"),
            Triple("Landroid/telephony/ims/ImsSsInfo\$Builder;", ".method public setServiceClass(I)Landroid/telephony/ims/ImsSsInfo\$Builder;", ".locals 0\n    return-object p0"),
            Triple("Lcom/android/internal/telephony/uicc/IccUtils;", ".method public static getIccType(I)I", falseBody),
        )

        val cache = linkedMapOf<String, String>()
        for ((cls, header, body) in members) {
            val cur = cache[cls] ?: ws.readClass(cls) ?: continue
            val lines = cur.split("\n")
            if (body == null) {
                val fieldName = header.substringBefore(':').substringAfterLast(' ')
                if (lines.any { it.startsWith(".field ") && it.contains(" $fieldName:") }) continue
                val idx = cur.indexOf("\n.method ").let { if (it >= 0) it else cur.length }
                cache[cls] = cur.substring(0, idx) + "\n\n$header\n" + cur.substring(idx)
            } else {
                val sig = header.substringAfterLast(' ')
                if (lines.any { it.startsWith(".method ") && it.endsWith(" $sig") }) continue
                cache[cls] = cur.trimEnd('\n') + "\n\n$header\n    $body\n.end method\n"
            }
        }
        // Widen MmTelFeature.mContext from private to protected if declared private
        val mmtel = "Landroid/telephony/ims/feature/MmTelFeature;"
        val mmText = cache[mmtel] ?: ws.readClass(mmtel)
        if (mmText != null) {
            val mmLines = mmText.split("\n").toMutableList()
            for (i in mmLines.indices) {
                if (mmLines[i].startsWith(".field ") && mmLines[i].contains(" mContext:") && mmLines[i].contains(" private ")) {
                    mmLines[i] = mmLines[i].replaceFirst(" private ", " protected ")
                    cache[mmtel] = mmLines.joinToString("\n")
                }
            }
        }
        for ((cls, text) in cache) ws.updateClass(cls, text)
    }

    /** `guest_secims_ready.py`: notify Samsung IMS `notifyReadyToHandleImsCallbacks` when telephony attaches listener. */
    fun applySecImsReady(ws: DexJarWorkspace) {
        val stubType = "Lcom/android/ims/internal/IImsCallSession\$Stub;"
        val t = ws.readClass(stubType) ?: return
        if (t.contains("oneos_secims_ready")) return
        val mRe = Regex("""^\.method ([^\n]*) onTransact\(ILandroid/os/Parcel;Landroid/os/Parcel;I\)Z\n([\s\S]*?)^\.end method""", RegexOption.MULTILINE)
        val m = mRe.find(t) ?: return
        val body = m.groupValues[2]
        val locM = Regex("""^\s*\.locals (\d+)$""", RegexOption.MULTILINE).find(body) ?: return
        val nloc = locM.groupValues[1].toInt()
        if (nloc < 4 && nloc + 3 + 5 > 16) return
        val regs = if (nloc >= 4) Triple("v1", "v2", "v3") else Triple("v$nloc", "v${nloc + 1}", "v${nloc + 2}")
        val callRe = Regex(
            """^(\s*)invoke-virtual \{p0, (\w+)\}, Lcom/android/ims/internal/IImsCallSession\${'$'}Stub;->setListener\(Landroid/telephony/ims/aidl/IImsCallSessionListener;\)V\n((?:\s*\.line \d+\n|\s*\n)*)(\s*invoke-virtual \{(\w+)\}, Landroid/os/Parcel;->writeNoException\(\)V\n(?:\s*\.line \d+\n|\s*\n)*\s*goto(?:/16|/32)? :(\w+)\n)""",
            RegexOption.MULTILINE,
        )
        val c = callRe.find(body) ?: return
        val scratchSet = setOf(regs.first, regs.second, regs.third)
        if (c.groupValues[5] in scratchSet) return
        val ind = c.groupValues[1]
        val (r1, r2, r3) = regs
        val hook = "${ind}:oneos_secims_ready_start\n" +
            "${ind}invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;\n" +
            "${ind}move-result-object $r1\n" +
            "${ind}const-string $r2, \"notifyReadyToHandleImsCallbacks\"\n" +
            "${ind}const/4 $r3, 0x0\n" +
            "${ind}new-array $r3, $r3, [Ljava/lang/Class;\n" +
            "${ind}invoke-virtual {$r1, $r2, $r3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;\n" +
            "${ind}move-result-object $r1\n" +
            "${ind}const/4 $r3, 0x0\n" +
            "${ind}new-array $r3, $r3, [Ljava/lang/Object;\n" +
            "${ind}invoke-virtual {$r1, p0, $r3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;\n" +
            "${ind}:oneos_secims_ready_end\n" +
            "${ind}.catch Ljava/lang/Throwable; {:oneos_secims_ready_start .. :oneos_secims_ready_end} :oneos_secims_ready_after\n" +
            "${ind}:oneos_secims_ready_after\n"
        val pos = c.groups[4]!!.range.first
        var body2 = body.substring(0, pos) + hook + body.substring(pos)
        if (nloc < 4) body2 = body2.replaceFirst(".locals $nloc", ".locals ${nloc + 3}")
        ws.updateClass(stubType, t.substring(0, m.groups[2]!!.range.first) + body2 + t.substring(m.groups[2]!!.range.last + 1))
    }

    /** `samsung_highspeed_surfaces.py`: allow up to 4 surfaces in Samsung Camera's slow-motion high-speed sessions. */
    fun applySamsungHighspeedSurfaces(ws: DexJarWorkspace) {
        val type = "Landroid/hardware/camera2/utils/SurfaceUtils;"
        val s = ws.readClass(type) ?: return
        val pat = Regex("""(invoke-interface \{p0\}, Ljava/util/Collection;->size\(\)I\n\s*move-result (v\d+)\n\s*const/4 (v\d+), )0x2(\n\s*if-gt \2, \3, :cond_\w+)""")
        val rep = pat.replaceFirstMatch(s) { mr -> "${mr.groupValues[1]}0x4${mr.groupValues[4]}" }
        if (rep != s) ws.updateClass(type, rep)
    }

    /** `camera_public_ids.py` / `camera_aux_id_filter.py` (PixelOS & AOSP shape): hide Samsung vendor aux camera IDs (23, etc.) from regular apps & torch. */
    fun applyCameraPublicIds(ws: DexJarWorkspace) {
        val type = "Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal;"
        val text = ws.readClass(type) ?: return
        if (text.contains("oneos_public_id") || text.contains("oneos_camera_aux_allowed")) return

        // Shape 1: shouldHideAuxCamera(String)Z helper (PixelOS / LineageOS QPR)
        val helperM = Regex("""^\.method private static (?:\w+ )*shouldHideAuxCamera\(Ljava/lang/String;\)Z\n[\s\S]*?^\.end method""", RegexOption.MULTILINE).find(text)
        if (helperM != null && helperM.value.contains("Camera;->shouldExposeAuxCamera()Z")) {
            val exposeRe = Regex("""^(\s*)invoke-static \{\}, Landroid/hardware/Camera;->shouldExposeAuxCamera\(\)Z\n((?:\s*\.line \d+\n|\s*\n)*)\s*move-result (v\d+)\n""", RegexOption.MULTILINE)
            val em = exposeRe.find(helperM.value)
            if (em != null) {
                val hPatched = helperM.value.replaceRange(em.range, "    # OneOS: hide vendor aux camera IDs\n    const/4 ${em.groupValues[3]}, 0x0\n")
                ws.updateClass(type, text.replaceRange(helperM.range, hPatched))
                return
            }
        }

        // Shape 1b: Evolution X (shouldExposeAuxCamera + Math.min)
        val exposeMinRe = Regex(
            """^    invoke-static \{\}, Landroid/hardware/Camera;->shouldExposeAuxCamera\(\)Z\n\n    move-result (v\d+)\n(?=.*?    invoke-static \{v\d+, v\d+\}, Ljava/lang/Math;->min\(II\)I\n)""",
            setOf(RegexOption.MULTILINE, RegexOption.DOT_MATCHES_ALL),
        )
        val emMin = exposeMinRe.find(text)
        if (emMin != null && text.contains("extractCameraIdListLocked(II)[Ljava/lang/String;")) {
            val start = text.indexOf("extractCameraIdListLocked(II)[Ljava/lang/String;")
            val end = text.indexOf(".end method", start)
            var body = text.substring(start, end)
            val mLocal = exposeMinRe.find(body)
            val key = "    check-cast v6, Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;\n"
            if (mLocal != null && body.contains("    .locals 8\n") && body.contains(key)) {
                val pReg = mLocal.groupValues[1]
                body = body.replaceRange(
                    mLocal.range,
                    "    invoke-static {}, Landroid/hardware/Camera;->shouldExposeAuxCamera()Z\n\n    const/4 $pReg, 0x1\n",
                )
                val filter = "\n    # OneOS: filter hidden auxiliary cameras by numeric ID, not map position.\n" +
                    "    invoke-static {v6}, Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;->-\$\$Nest\$fgetmCameraId(Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;)Ljava/lang/String;\n\n" +
                    "    move-result-object v8\n\n" +
                    "    const-string v9, \"0\"\n\n" +
                    "    invoke-virtual {v9, v8}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n\n" +
                    "    move-result v9\n\n" +
                    "    if-nez v9, :oneos_camera_aux_allowed\n\n" +
                    "    const-string v9, \"1\"\n\n" +
                    "    invoke-virtual {v9, v8}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n\n" +
                    "    move-result v9\n\n" +
                    "    if-eqz v9, :goto_2\n\n" +
                    "    :oneos_camera_aux_allowed\n"
                body = body.replaceFirst(key, key + filter).replaceFirst("    .locals 8\n", "    .locals 10\n")
                ws.updateClass(type, text.substring(0, start) + body + text.substring(end))
                return
            }
        }

        // Shape 1c: Infinity-X (.locals 7 with shouldExposeAuxCamera -> loop limit 2)
        if (text.contains("shouldExposeAuxCamera()Z") && !text.contains("Math;->min(II)I") &&
            !text.contains("CameraExtStub;->isAuxCameraClient")
        ) {
            val start = text.indexOf("extractCameraIdListLocked(II)[Ljava/lang/String;")
            if (start >= 0) {
                val end = text.indexOf(".end method", start)
                var body = text.substring(start, end)
                val locM = Regex("""^    \.locals 7$""", RegexOption.MULTILINE).find(body)
                val limitRe = Regex(
                    """(    invoke-static \{\}, Landroid/hardware/Camera;->shouldExposeAuxCamera\(\)Z\n+    move-result )v1(\n.*?    const/4 v2, 0x2\n+)    if-eqz v1, :cond_0\n+(    iget-object v1, p0, Landroid/hardware/camera2/CameraManager\${'$'}CameraManagerGlobal;->mDeviceStatus:Landroid/util/ArrayMap;\n+    invoke-virtual \{v1\}, Landroid/util/ArrayMap;->size\(\)I\n+    move-result v1\n)\n    goto :goto_0\n+    :cond_0\n    move v1, v2\n(\n.*?    :goto_0\n)""",
                    RegexOption.DOT_MATCHES_ALL,
                )
                val key = "    check-cast v6, Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;\n"
                val lm = limitRe.find(body)
                if (locM != null && lm != null && body.contains(key)) {
                    body = body.replaceRange(
                        lm.range,
                        "${lm.groupValues[1]}v7\n\n    const/4 v7, 0x0\n\n${lm.groupValues[2]}${lm.groupValues[3]}${lm.groupValues[4]}",
                    )
                    val filter = "\n    # OneOS: filter hidden auxiliary cameras by numeric ID, not map position.\n" +
                        "    if-nez v7, :oneos_camera_aux_allowed\n\n" +
                        "    invoke-static {v6}, Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;->-\$\$Nest\$fgetmCameraId(Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal\$DeviceCameraInfo;)Ljava/lang/String;\n\n" +
                        "    move-result-object v8\n\n" +
                        "    const-string v9, \"0\"\n\n" +
                        "    invoke-virtual {v9, v8}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n\n" +
                        "    move-result v9\n\n" +
                        "    if-nez v9, :oneos_camera_aux_allowed\n\n" +
                        "    const-string v9, \"1\"\n\n" +
                        "    invoke-virtual {v9, v8}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n\n" +
                        "    move-result v9\n\n" +
                        "    if-eqz v9, :goto_2\n\n" +
                        "    :oneos_camera_aux_allowed\n"
                    body = body.replaceFirst(key, key + filter).replaceFirst("    .locals 7\n", "    .locals 10\n")
                    ws.updateClass(type, text.substring(0, start) + body + text.substring(end))
                    return
                }
            }
        }

        // Shape 2: plain AOSP extractCameraIdListLocked(II) without shouldExposeAuxCamera
        if (!text.contains("shouldExposeAuxCamera()Z") && !text.contains("CameraExtStub;->isAuxCameraClient")) {
            val start = text.indexOf("extractCameraIdListLocked(II)[Ljava/lang/String;")
            if (start >= 0) {
                val end = text.indexOf(".end method", start)
                val body = text.substring(start, end)
                val global = "Landroid/hardware/camera2/CameraManager\$CameraManagerGlobal"
                val addRe = Regex(
                    """(    invoke-static \{(v\d+)\}, ${Regex.escape(global)}\${'$'}DeviceCameraInfo;->-\${'$'}\${'$'}Nest\${'$'}fgetmCameraId\(${Regex.escape(global)}\${'$'}DeviceCameraInfo;\)Ljava/lang/String;\n\n    move-result-object (v\d+)\n\n)(    invoke-interface \{v\d+, \3\}, Ljava/util/List;->add\(Ljava/lang/Object;\)Z\n)(\n(?:    \.(?:line|local|end local|restart local) [^\n]*\n)*    :(cond_\d+)\n)""",
                )
                val m = addRe.find(body)
                val locM = Regex("""\.locals (\d+)""").find(body)
                if (m != null && locM != null) {
                    val reg = m.groupValues[3]
                    val skip = m.groupValues[6]
                    val scratchIdx = locM.groupValues[1].toInt() - 1
                    if (scratchIdx >= 0 && "v$scratchIdx" != reg) {
                        val s = "v$scratchIdx"
                        val guard = "    const-string $s, \"0\"\n    invoke-virtual {$s, $reg}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n    move-result $s\n    if-nez $s, :oneos_public_id\n" +
                            "    const-string $s, \"1\"\n    invoke-virtual {$s, $reg}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z\n    move-result $s\n    if-eqz $s, :$skip\n    :oneos_public_id\n"
                        val body2 = body.substring(0, m.groups[4]!!.range.first) + guard + body.substring(m.groups[4]!!.range.first)
                        ws.updateClass(type, text.substring(0, start) + body2 + text.substring(end))
                    }
                }
            }
        }
    }

    /** `policy_metadata_init.py`: initialize `GeneratedPolicyMetadata` policy groups when running without the image's boot.art. */
    fun applyPolicyMetadataInit(ws: DexJarWorkspace) {
        val metaType = "Landroid/app/admin/metadata/GeneratedPolicyMetadata;"
        val metaText = ws.readClass(metaType) ?: return
        if (metaText.contains("OneOS: policy groups")) return

        val groups = ws.selectClasses(methodOwners = setOf(metaType))
            .filter { it != metaType }
            .filter { type ->
                val t = ws.requireClass(type)
                t.contains("$metaType->addPolicySupplier(Ljava/util/function/Supplier;)V")
            }
            .map { it.removePrefix("L").removeSuffix(";").replace('/', '.') }
            .sorted()
        if (groups.isEmpty()) return

        val hdrRe = Regex("""^\.method (?:private )?static (?:[a-z-]+ )*ensureInitialized\(\)V\n    \.locals (\d+)\n""", RegexOption.MULTILINE)
        val hm = hdrRe.find(metaText) ?: return
        if (hm.groupValues[1].toInt() < 1) return
        val add = buildString {
            append("\n    # OneOS: policy groups initialized here (no boot image for framework_patched.jar)\n")
            for (g in groups) {
                append("    const-string v0, \"$g\"\n    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;\n")
            }
        }
        ws.updateClass(metaType, metaText.substring(0, hm.range.last + 1) + add + metaText.substring(hm.range.last + 1))
    }

    /** `looper_thread_group_guard.py`: return -1 from `Looper.getThreadGroup()` when `Process.getProcessGroup` throws. */
    fun applyLooperThreadGroupGuard(ws: DexJarWorkspace) {
        val type = "Landroid/os/Looper;"
        val s = ws.readClass(type) ?: return
        val methodRe = Regex("""^\.method ([a-z ]*)getThreadGroup\(\)I\n([\s\S]*?)^\.end method""", RegexOption.MULTILINE)
        val m = methodRe.find(s) ?: return
        val mods = m.groupValues[1]
        val body = m.groupValues[2]
        if (body.contains("catch_oneos_tg") || !mods.split(' ').contains("static")) return
        if (!body.contains("invoke-static {v1}, Landroid/os/Process;->getProcessGroup(I)I") || body.contains(".catch")) return
        val guarded = """.method ${mods}getThreadGroup()I
    .locals 2
    const/4 v0, -0x1
    invoke-static {}, Landroid/os/Process;->isIsolated()Z
    move-result v1
    if-nez v1, :oneos_tg_ret
    :try_start_oneos_tg
    invoke-static {}, Landroid/os/Process;->myTid()I
    move-result v1
    invoke-static {v1}, Landroid/os/Process;->getProcessGroup(I)I
    move-result v0
    :try_end_oneos_tg
    .catch Ljava/lang/RuntimeException; {:try_start_oneos_tg .. :try_end_oneos_tg} :catch_oneos_tg
    :oneos_tg_ret
    return v0
    :catch_oneos_tg
    move-exception v1
    const/4 v0, -0x1
    return v0
.end method"""
        ws.updateClass(type, s.replaceRange(m.range, guarded))
    }

    // =========================================================================
    // telephony-common.jar, ims-ext-common.jar, nt-telephony-common.jar, oneos-telephony.jar
    // =========================================================================

    /** `guest_smsc_international.py`: parse Samsung RIL's `"972...",145` SMSC AT response into `+972...`. */
    fun applySmscInternational(ws: DexJarWorkspace) {
        val type = "Lcom/android/internal/telephony/IccSmsInterfaceManager;"
        val text = ws.requireClass(type)
        if (text.contains("oneosSmscAddress")) return
        val lines = text.split("\n").toMutableList()
        val hdrRe = Regex("""^\.method public (?:\S+ )?getSmscAddressFromIccEf\(Ljava/lang/String;\)Ljava/lang/String;$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "IccSmsInterfaceManager.getSmscAddressFromIccEf") { hdrRe.matches(it) }

        val hits = mutableListOf<Pair<Int, String>>()
        for (k in s + 1 until e) {
            val rm = Regex("""^\s*return-object (\w+)$""").matchEntire(lines[k]) ?: continue
            val r = rm.groupValues[1]
            var j = k - 1
            while (lines[j].trim().isEmpty() || lines[j].trim().startsWith(".line")) j--
            if (lines[j].trim() == "check-cast $r, Ljava/lang/String;") {
                hits += k to r
            } else if (lines[j].trim().startsWith(":goto_")) {
                var c = j - 1
                while (lines[c].trim().isEmpty() || lines[c].trim().startsWith(".line")) c--
                if (lines[c].trim() == "check-cast $r, Ljava/lang/String;") hits += (c + 1) to r
            }
        }
        if (hits.size != 1) throw PatchRefusedException("IccSmsInterfaceManager: expected 1 String return, found ${hits.size}")
        val (insAt, reg) = hits[0]
        lines.addAll(
            insAt,
            listOf(
                "    invoke-static {$reg}, $type->oneosSmscAddress(Ljava/lang/String;)Ljava/lang/String;",
                "    move-result-object $reg",
            ),
        )
        val helper = """
.method private static oneosSmscAddress(Ljava/lang/String;)Ljava/lang/String;
    .locals 4
    if-eqz p0, :oneos_as_is
    const-string v0, ","
    invoke-virtual {p0, v0}, Ljava/lang/String;->lastIndexOf(Ljava/lang/String;)I
    move-result v0
    if-ltz v0, :oneos_as_is
    add-int/lit8 v1, v0, 0x1
    invoke-virtual {p0, v1}, Ljava/lang/String;->substring(I)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/String;->trim()Ljava/lang/String;
    move-result-object v1
    const-string v2, "145"
    invoke-virtual {v2, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v2
    const/4 v3, 0x0
    invoke-virtual {p0, v3, v0}, Ljava/lang/String;->substring(II)Ljava/lang/String;
    move-result-object v1
    const-string v3, "\""
    const-string v0, ""
    invoke-virtual {v1, v3, v0}, Ljava/lang/String;->replace(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/String;->trim()Ljava/lang/String;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/String;->isEmpty()Z
    move-result v0
    if-nez v0, :oneos_as_is
    if-eqz v2, :oneos_plain
    const-string v3, "+"
    invoke-virtual {v1, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v0
    if-nez v0, :oneos_plain
    invoke-virtual {v3, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    :oneos_plain
    return-object v1
    :oneos_as_is
    return-object p0
.end method
"""
        ws.updateClass(type, lines.joinToString("\n").trimEnd() + "\n" + helper)
    }

    /** `guest_sms_invalid_response.py`: count Samsung RIL's `INVALID_RESPONSE` (66) on `SEND_SMS` as sent (0). */
    fun applySmsInvalidResponse(ws: DexJarWorkspace) {
        val type = "Lcom/android/internal/telephony/MessagingResponse;"
        val text = ws.requireClass(type)
        if (text.contains("oneos_sms_payload_ok")) return
        val lines = text.split("\n").toMutableList()
        val hdrRe = Regex("""^\.method private (?:\S+ )?responseSms\(Landroid/hardware/radio/RadioResponseInfo;Landroid/hardware/radio/messaging/SendSmsResult;\)V$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "MessagingResponse.responseSms") { hdrRe.matches(it) }
        SmaliEdit.ensureMinLocals(lines, s, e, 2)
        val at = SmaliEdit.firstCodeIndex(lines, s, e)
        lines.addAll(
            at,
            listOf(
                "    iget v0, p1, Landroid/hardware/radio/RadioResponseInfo;->error:I",
                "    const/16 v1, 0x42",
                "    if-ne v0, v1, :oneos_sms_payload_ok",
                "    const/4 v0, 0x0",
                "    iput v0, p1, Landroid/hardware/radio/RadioResponseInfo;->error:I",
                "    const-string v0, \"OneOS-SMS\"",
                "    const-string v1, \"SEND_SMS error 66 counted as sent\"",
                "    invoke-static {v0, v1}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I",
                "    :oneos_sms_payload_ok",
            ),
        )
        ws.updateClass(type, lines.joinToString("\n"))
    }

    /** `qti_ims_ext_backoff.py`: slow down `QtiImsExtConnector.bindQtiImsExtService` retry from 500 ms to 60 s. */
    fun applyQtiImsExtBackoff(ws: DexJarWorkspace) {
        val type = "Lorg/codeaurora/ims/QtiImsExtConnector;"
        val text = ws.readClass(type) ?: return
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) { it == ".method private bindQtiImsExtService()V" } ?: return
        val delayRe = Regex("""^    const-wide/16 (v\d+), 0x1f4$""")
        val hits = (bounds.first..bounds.second).filter { delayRe.matches(lines[it]) }
        if (hits.size == 1) {
            val reg = delayRe.matchEntire(lines[hits[0]])!!.groupValues[1]
            lines[hits[0]] = "    const-wide/32 $reg, 0xea60"
            ws.updateClass(type, lines.joinToString("\n"))
        }
    }

    /** `guest_signal_poll.py`: ColorOS `oplus-telephony-common.jar` 20-second signal strength polling. */
    fun applyOplusSignalPoll(ws: DexJarWorkspace) {
        val smoothType = "Lcom/oplus/internal/telephony/OplusSignalSmooth;"
        val helperType = "Lcom/oplus/internal/telephony/OneOSSignalPoll;"
        val text = ws.readClass(smoothType) ?: return
        if (text.contains("OneOSSignalPoll")) return
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) {
            it.startsWith(".method public constructor <init>(Lcom/android/internal/telephony/Phone;")
        } ?: return
        val retHits = (bounds.first..bounds.second).filter { lines[it].trim() == "return-void" }
        if (retHits.size != 1) return
        lines.add(
            retHits[0],
            "    invoke-static/range {p1 .. p1}, $helperType->attach(Lcom/android/internal/telephony/Phone;)V",
        )
        ws.updateClass(smoothType, lines.joinToString("\n"))
        if (!ws.hasClass(helperType)) {
            ws.addClass(helperType, PatchResources.text("OneOSSignalPoll.smali"), ws.findSectionOf(smoothType))
        }
    }

    /** Nothing OS `nt-telephony-common.jar` QTI dependency merge (`make-overlays.sh` lines 1075-1155). */
    fun buildMergedNtTelephonyJar(mntRoot: File, outFile: File): Boolean {
        fun findInImage(name: String): File? =
            listOf("system_ext/framework/$name", "system/system_ext/framework/$name")
                .map { File(mntRoot, it) }
                .firstOrNull { it.isFile }

        val base = findInImage("nt-telephony-common.jar") ?: return false
        val adds = listOf(
            "extphonelib.jar", "qcrilhook.jar", "qti-telephony-common.jar",
            "qti-telephony-utils.jar", "qti-telephony-hidl-wrapper.jar",
        ).mapNotNull { findInImage(it) }
        if (adds.isEmpty()) return false

        val extraDexes = mutableListOf<ByteArray>()
        for (a in adds) {
            ZipFile(a).use { za ->
                val e = za.getEntry("classes.dex") ?: return false
                extraDexes += za.getInputStream(e).use { it.readBytes() }
            }
        }
        ZipFile(base).use { zi ->
            if (zi.getEntry("classes.dex") == null || zi.getEntry("classes2.dex") != null) return false
            ZipOutputStream(FileOutputStream(outFile)).use { zo ->
                for (e in zi.entries()) {
                    val bytes = zi.getInputStream(e).use { it.readBytes() }
                    DexJarWorkspace.writeZipEntry(zo, e.name, bytes, stored = true)
                }
                extraDexes.forEachIndexed { i, dex ->
                    DexJarWorkspace.writeZipEntry(zo, "classes${i + 2}.dex", dex, stored = true)
                }
            }
        }
        return true
    }

    /**
     * Builds `oneos-telephony.jar` + `oneos-telephony.sha256` for AOSP-based guests (`OneOSPhoneInjection.apk`
     * companion) when `/system/framework/telephony-common.jar` and `/system/priv-app/TeleService/TeleService.apk`
     * exist and `telephony-common.jar` exposes the `TelephonyComponentFactory` + `SignalStrengthController` hooks.
     */
    fun buildAospSignalPollIfCompatible(mntRoot: File, outDir: File, tempDir: File): Boolean {
        if (File(mntRoot, "system/system_ext/framework/oplus-telephony-common.jar").isFile) return false
        val tcJar = File(mntRoot, "system/framework/telephony-common.jar")
        val tsApk = listOf(
            "system/priv-app/TeleService/TeleService.apk",
            "system/system_ext/priv-app/TeleService/TeleService.apk",
            "system_ext/priv-app/TeleService/TeleService.apk",
        ).map { File(mntRoot, it) }.firstOrNull { it.isFile } ?: return false
        if (!tcJar.isFile) return false

        // Verify TelephonyComponentFactory.makeSignalStrengthController(GsmCdmaPhone) exists in telephony-common.jar
        val ws = DexJarWorkspace.open(tcJar)
        val tcf = ws.readClass("Lcom/android/internal/telephony/TelephonyComponentFactory;") ?: return false
        val ssc = ws.readClass("Lcom/android/internal/telephony/SignalStrengthController;") ?: return false
        if (!tcf.contains("makeSignalStrengthController(Lcom/android/internal/telephony/GsmCdmaPhone;)Lcom/android/internal/telephony/SignalStrengthController;") ||
            !ssc.contains("Landroid/os/Handler;")
        ) {
            return false
        }

        val factorySmali = PatchResources.text("OneOSTelephonyComponentFactory.smali")
        val pollSmali = PatchResources.text("OneOSSignalPollAosp.smali")
        val f1 = File(tempDir, "OneOSTelephonyComponentFactory.smali").apply { writeText(factorySmali, Charsets.UTF_8) }
        val f2 = File(tempDir, "OneOSSignalPoll.smali").apply { writeText(pollSmali, Charsets.UTF_8) }
        val tmpDex = File(tempDir, "oneos_tel_classes.dex")
        tmpDex.delete()
        val opcodes = Opcodes.forDexVersion(39)
        try {
            val opts = SmaliOptions().apply {
                apiLevel = opcodes.api
                jobs = 1
                outputDexFile = tmpDex.absolutePath
            }
            if (!Smali.assemble(opts, listOf(f1.absolutePath, f2.absolutePath)) || !tmpDex.isFile) return false
            val dex = DexBackedDexFile(opcodes, tmpDex.readBytes())
            val pool = DexPool(opcodes)
            for (c in dex.classes) pool.internClass(c)
            val pooledDex = File(tempDir, "oneos_tel_pooled.dex")
            val store = FileDataStore(pooledDex)
            pool.writeTo(store)
            store.close()
            val outJar = File(outDir, "oneos-telephony.jar")
            ZipOutputStream(FileOutputStream(outJar)).use { zos ->
                DexJarWorkspace.writeZipEntry(zos, "classes.dex", pooledDex.readBytes(), stored = true)
            }
            pooledDex.delete()

            val tcSha = Hashes.sha256(tcJar)
            val tsSha = Hashes.sha256(tsApk)
            val tsRel = tsApk.relativeTo(mntRoot).path.replace('\\', '/')
            File(outDir, "oneos-telephony.sha256").writeText(
                "$tcSha system/framework/telephony-common.jar\n$tsSha $tsRel\n",
                Charsets.UTF_8,
            )
            return true
        } finally {
            f1.delete()
            f2.delete()
            tmpDex.delete()
        }
    }

    /**
     * `guest_radio_cap_nr.py`: OR `NETWORK_TYPE_BITMASK_NR` (`0x80000`) into non-zero converted
     * bitmasks returned by `RILUtils.convertHalRadioCapability` (both HIDL & AIDL overloads) so
     * Exynos `libsec-ril.so` does not mask 5G NR out of `mAllowedNetworkTypeValue`.
     */
    fun applyRadioCapNr(ws: DexJarWorkspace): Boolean {
        val type = "Lcom/android/internal/telephony/RILUtils;"
        val text = ws.readClass(type) ?: return false
        if (text.contains("oneos_rc_nr")) return true
        val lines = text.split("\n").toMutableList()
        val convCall = "    invoke-static {v0}, Lcom/android/internal/telephony/RILUtils;->convertHalNetworkTypeBitMask(I)I"
        val methods = listOf(
            Regex("""^\.method public static (?:\S+ )?convertHalRadioCapability\(Landroid/hardware/radio/V1_0/RadioCapability;Lcom/android/internal/telephony/RIL;\)Lcom/android/internal/telephony/RadioCapability;$"""),
            Regex("""^\.method public static (?:\S+ )?convertHalRadioCapability\(Landroid/hardware/radio/modem/RadioCapability;Lcom/android/internal/telephony/RIL;\)Lcom/android/internal/telephony/RadioCapability;$"""),
        )
        var patched = 0
        for ((tagId, re) in methods.withIndex()) {
            val bounds = SmaliEdit.findMethodBounds(lines) { re.matches(it) } ?: continue
            val hits = (bounds.first..bounds.second).filter { lines[it] == convCall }
            if (hits.size != 1) continue
            var k = hits[0] + 1
            while (k < bounds.second && (lines[k].trim().isEmpty() || lines[k].trim().startsWith("."))) k++
            val mr = Regex("""^\s*move-result ([vp]\d+)$""").matchEntire(lines[k]) ?: continue
            val ratReg = mr.groupValues[1]
            if (ratReg == "v0") continue
            val label = "oneos_rc_nr_$tagId"
            lines.addAll(
                k + 1,
                listOf(
                    "    # OneOS: Samsung Exynos rild omits NR from GET_RADIO_CAPABILITY (guest_radio_cap_nr.py).",
                    "    if-eqz $ratReg, :$label",
                    "    const/high16 v0, 0x80000",
                    "    or-int/2addr $ratReg, v0",
                    "    :$label",
                ),
            )
            patched++
        }
        if (patched == 0) return false
        ws.updateClass(type, lines.joinToString("\n"))
        return true
    }

    /** `guest_blur_no_thermal.py`: keep cross-window blur enabled when thermal status is SEVERE. */
    fun applyBlurNoThermal(ws: DexJarWorkspace): Boolean {
        val type = "Lcom/android/server/wm/BlurController;"
        val text = ws.readClass(type) ?: return false
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) {
            Regex("""^\.method (?:public |private |final )*updateBlurEnabled\(\)V$""").matches(it)
        } ?: return false
        val igetRe = Regex("""^\s*iget-boolean (v\d+|p\d+), p0, Lcom/android/server/wm/BlurController;->mDisabledByThermal:Z$""")
        val hits = mutableListOf<Pair<Int, Int>>()
        for (k in bounds.first..bounds.second) {
            val m = igetRe.matchEntire(lines[k]) ?: continue
            var j = k + 1
            while (j < bounds.second && lines[j].trim().isEmpty()) j++
            if (j < bounds.second && Regex("""^\s*if-nez ${Regex.escape(m.groupValues[1])}, :cond_\w+$""").matches(lines[j])) {
                hits += k to j
            }
        }
        if (hits.size != 1) return false
        val (k, j) = hits[0]
        lines.subList(k, j + 1).clear()
        ws.updateClass(type, lines.joinToString("\n"))
        return true
    }

    /** `comfort_view_bridge.py`: bridge Pixel/Infinity-X Comfort View via DisplayTransformManager level 175. */
    fun applyComfortViewBridge(ws: DexJarWorkspace): Boolean {
        val cls = "Lcom/android/server/display/color/ColorDisplayService;"
        val helper = "Lcom/android/server/display/color/OneOSComfortView;"
        val text = ws.readClass(cls) ?: return false
        if (text.contains(helper)) return true
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) {
            Regex("""^\.method (?:public |private |protected )?(?:final )?setUp\(\)V$""").matches(it)
        } ?: return false
        if (lines.subList(bounds.first, bounds.second).none { it.contains("\"setUp: currentUser=\"") }) return false
        SmaliEdit.ensureMinLocals(lines, bounds.first, bounds.second, 1)
        val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
        lines.addAll(
            bounds.second,
            listOf(
                "    :oneos_cv_catch",
                "    move-exception v0",
                "    goto :oneos_cv_done",
            ),
        )
        lines.addAll(
            at,
            listOf(
                "    :oneos_cv_try_start",
                "    invoke-static/range {p0 .. p0}, $helper->start($cls)V",
                "    :oneos_cv_try_end",
                "    .catch Ljava/lang/Throwable; {:oneos_cv_try_start .. :oneos_cv_try_end} :oneos_cv_catch",
                "    :oneos_cv_done",
            ),
        )
        ws.updateClass(cls, lines.joinToString("\n"))
        if (!ws.hasClass(helper)) {
            ws.addClass(helper, PatchResources.text("OneOSComfortView.smali"), ws.findSectionOf(cls))
        }
        return true
    }

    /** `guest_prox_hover.py`: call proximity from Samsung's touch-panel `hover_proximity` sensor. */
    fun applyProxHover(ws: DexJarWorkspace): Boolean {
        val ctrlType = "Lcom/android/server/display/DisplayPowerProximityStateController;"
        val listType = "Lcom/android/server/display/DisplayPowerProximityStateController\$1;"
        val helper = "Lcom/android/server/display/OneOSProx;"
        val listText = ws.readClass(listType) ?: return false
        val ctrlText = ws.readClass(ctrlType) ?: return false
        if (listText.contains(helper)) return true

        val lLines = listText.split("\n").toMutableList()
        val lBounds = SmaliEdit.findMethodBounds(lLines) { it.startsWith(".method") && it.contains(" onSensorChanged(Landroid/hardware/SensorEvent;)V") } ?: return false
        val i0 = (lBounds.first..lBounds.second).firstOrNull { lLines[it].contains("Landroid/hardware/SensorEvent;->values:[F") } ?: return false
        val evM = Regex("""\s*iget-object [vp]\d+, ([vp]\d+), Landroid/hardware/SensorEvent;->values:\[F""").matchEntire(lLines[i0]) ?: return false
        val itIdx = (i0..lBounds.second).firstOrNull { lLines[it].contains("-$\$Nest\$fgetmProximityThreshold(") } ?: return false
        val getterM = Regex("""\s*invoke-static \{([vp]\d+)\}, (\S+)""").matchEntire(lLines[itIdx]) ?: return false
        val owner = (itIdx - 1 downTo i0 + 1).map { lLines[it].trim() }.firstOrNull { it.isNotEmpty() } ?: return false
        val ic = (itIdx..lBounds.second).firstOrNull { Regex("""\s*const/4 [vp]\d+, 0x1$""").matches(lLines[it]) } ?: return false
        val flag = lLines[ic].trim().split(Regex("\\s+"))[1].removeSuffix(",")
        val il = (ic..lBounds.second).firstOrNull { Regex("""\s*:cond_\d+$""").matches(lLines[it]) } ?: return false
        val reg = getterM.groupValues[1]
        val event = evM.groupValues[1]
        if (reg == event || reg == flag) return false

        lLines.subList(i0, il).clear()
        lLines.addAll(
            i0,
            listOf(
                "    $owner",
                "    invoke-static {$reg}, ${getterM.groupValues[2]}",
                "    move-result $reg",
                "    invoke-static {$event, $reg}, $helper->positive(Landroid/hardware/SensorEvent;F)Z",
                "    move-result $flag",
            ),
        )
        ws.updateClass(listType, lLines.joinToString("\n"))

        val cLines = ctrlText.split("\n").toMutableList()
        val lpBounds = SmaliEdit.findMethodBounds(cLines) { it.startsWith(".method") && it.contains(" loadProximitySensor()V") } ?: return false
        val fHits = (lpBounds.first..lpBounds.second).filter { cLines[it].contains("Lcom/android/server/display/utils/SensorUtils;->findSensor(") }
        val fIdx = fHits.singleOrNull() ?: return false
        val mrIdx = (fIdx + 1..lpBounds.second).firstOrNull { cLines[it].trim().isNotEmpty() } ?: return false
        val mrM = Regex("""\s*move-result-object ([vp]\d+)$""").matchEntire(cLines[mrIdx]) ?: return false
        val argsM = Regex("""\s*invoke-static \{([vp]\d+), ([vp]\d+), ([vp]\d+)\}""").find(cLines[fIdx]) ?: return false
        val foundReg = mrM.groupValues[1]
        val spare = listOf(argsM.groupValues[2], argsM.groupValues[3]).firstOrNull { it != foundReg } ?: return false
        cLines.addAll(
            mrIdx + 1,
            listOf(
                "    iget-object $spare, p0, $ctrlType->mSensorManager:Landroid/hardware/SensorManager;",
                "    invoke-static {$spare, $foundReg}, $helper->fallback(Landroid/hardware/SensorManager;Landroid/hardware/Sensor;)Landroid/hardware/Sensor;",
                "    move-result-object $foundReg",
            ),
        )
        val hpBounds = SmaliEdit.findMethodBounds(cLines) { it.startsWith(".method") && it.contains(" handleProximitySensorEvent(JZ)V") } ?: return false
        val dHits = (hpBounds.first..hpBounds.second).filter { Regex("""\s*const-wide/16 [vp]\d+, 0xfa$""").matches(cLines[it]) }
        if (dHits.size == 1) {
            val dReg = cLines[dHits[0]].trim().split(Regex("\\s+"))[1].removeSuffix(",")
            cLines.removeAt(dHits[0])
            cLines.addAll(
                dHits[0],
                listOf(
                    "    invoke-static {}, $helper->negativeDelay()J",
                    "    move-result-wide $dReg",
                ),
            )
        }
        ws.updateClass(ctrlType, cLines.joinToString("\n"))
        if (!ws.hasClass(helper)) {
            ws.addClass(helper, PatchResources.text("OneOSProx.smali"), ws.findSectionOf(ctrlType))
        }
        return true
    }

    /**
     * Enables software auto-brightness (`mAutoBrightnessAvailable`) on every GSI and tunes
     * `DisplayDeviceConfig` debounce & ramp speeds so brightness adjusts smoothly instead of
     * snapping in large delayed jumps (e.g. 0% -> 30% after a 4s stall).
     */
    fun applyAutoBrightnessAvailable(ws: DexJarWorkspace): Boolean {
        val type = "Lcom/android/server/display/DisplayDeviceConfig;"
        val text = ws.readClass(type) ?: return false
        val lines = text.split("\n").toMutableList()
        var changed = false

        fun forceReturn(sigRegex: Regex, body: List<String>, minLocals: Int) {
            val bounds = SmaliEdit.findMethodBounds(lines) { sigRegex.matches(it) } ?: return
            SmaliEdit.ensureMinLocals(lines, bounds.first, bounds.second, minLocals)
            val at = SmaliEdit.firstCodeIndex(lines, bounds.first, bounds.second)
            lines.addAll(at, body)
            changed = true
        }

        // Expose software auto-brightness availability in system_server.
        forceReturn(
            Regex("""^\.method (?:public |private |protected |final )*isAutoBrightnessAvailable\(\)Z$"""),
            listOf(
                "    # OneGSI: expose Adaptive brightness on all GSIs with a hardware light sensor.",
                "    const/4 v0, 0x1",
                "    return v0",
            ),
            minLocals = 1,
        )
        // Brightening debounce: 4000 ms -> 1000 ms for responsive reaction.
        forceReturn(
            Regex("""^\.method (?:public |private |protected |final )*getAutoBrightnessBrighteningLightDebounce\(\)J$"""),
            listOf(
                "    # OneGSI: faster brightening response (1000 ms).",
                "    const-wide/16 v0, 0x3e8",
                "    return-wide v0",
            ),
            minLocals = 2,
        )
        // Darkening debounce: 8000 ms -> 2000 ms.
        forceReturn(
            Regex("""^\.method (?:public |private |protected |final )*getAutoBrightnessDarkeningLightDebounce\(\)J$"""),
            listOf(
                "    # OneGSI: responsive darkening (2000 ms).",
                "    const-wide/16 v0, 0x7d0",
                "    return-wide v0",
            ),
            minLocals = 2,
        )
        // Smooth fast ramp increase/decrease (0.25f instead of snapping at 0.70f+).
        forceReturn(
            Regex("""^\.method (?:public |private |protected |final )*getBrightnessRampFastIncrease\(\)F$"""),
            listOf(
                "    # OneGSI: smooth brightening ramp.",
                "    const/high16 v0, 0x3e800000    # 0.25f",
                "    return v0",
            ),
            minLocals = 1,
        )
        forceReturn(
            Regex("""^\.method (?:public |private |protected |final )*getBrightnessRampFastDecrease\(\)F$"""),
            listOf(
                "    # OneGSI: smooth darkening ramp.",
                "    const/high16 v0, 0x3e800000    # 0.25f",
                "    return v0",
            ),
            minLocals = 1,
        )

        if (!changed) return false
        ws.updateClass(type, lines.joinToString("\n"))
        return true
    }
}
