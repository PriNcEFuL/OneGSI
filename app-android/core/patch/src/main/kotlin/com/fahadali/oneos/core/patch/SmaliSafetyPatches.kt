package com.fahadali.oneos.core.patch

/**
 * Loads bundled `.smali` helpers and `host_*.txt` ABI tables from `:core:patch` resources
 * (sourced directly from `switcher/patches/`).
 */
internal object PatchResources {
    fun text(name: String): String {
        val stream = PatchResources::class.java.classLoader.getResourceAsStream(name)
            ?: PatchResources::class.java.getResourceAsStream("/$name")
            ?: throw PatchRefusedException("Bundled patch resource '$name' is missing from :core:patch")
        return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }.replace("\r\n", "\n")
    }
}

/**
 * Helper utilities for clean, register-safe Smali line manipulation.
 */
internal object SmaliEdit {
    val LOCALS_RE = Regex("""^(\s*)\.locals (\d+)\s*$""")
    val REGISTERS_RE = Regex("""^(\s*)\.registers (\d+)\s*$""")

    fun findMethodBounds(lines: List<String>, predicate: (String) -> Boolean): Pair<Int, Int>? {
        val hits = mutableListOf<Pair<Int, Int>>()
        var i = 0
        while (i < lines.size) {
            if (lines[i].startsWith(".method ") && predicate(lines[i])) {
                val end = (i + 1 until lines.size).firstOrNull { lines[it].trim() == ".end method" }
                    ?: throw PatchRefusedException("Unterminated method: ${lines[i]}")
                hits += i to end
                i = end + 1
            } else {
                i++
            }
        }
        if (hits.isEmpty()) return null
        if (hits.size > 1) throw PatchRefusedException("Ambiguous method match (${hits.size} hits): ${lines[hits[0].first]}")
        return hits[0]
    }

    fun requireMethodBounds(lines: List<String>, label: String, predicate: (String) -> Boolean): Pair<Int, Int> =
        findMethodBounds(lines, predicate) ?: throw PatchRefusedException("Required method not found: $label")

    /**
     * Index of the first executable instruction or label inside `[start, end)` (after `.locals`,
     * `.registers`, `.param`..`.end param`, `.annotation`..`.end annotation`, `.prologue`).
     */
    fun firstCodeIndex(lines: List<String>, start: Int, end: Int): Int {
        var j = start + 1
        var inAnnotation = false
        var inParam = false
        while (j < end) {
            val s = lines[j].trim()
            when {
                inAnnotation -> if (s == ".end annotation") inAnnotation = false
                inParam -> if (s == ".end param") inParam = false
                s.startsWith(".annotation") -> inAnnotation = true
                s.startsWith(".param ") -> {
                    if (j + 1 < end && lines[j + 1].trim().startsWith(".annotation")) {
                        inParam = true
                    }
                }
                s.isEmpty() || s.startsWith(".locals ") || s.startsWith(".registers ") ||
                    s == ".end param" || s.startsWith(".prologue") -> Unit
                else -> return j
            }
            j++
        }
        throw PatchRefusedException("Method has no instructions: ${lines[start]}")
    }

    fun ensureMinLocals(lines: MutableList<String>, start: Int, end: Int, minLocals: Int) {
        for (k in start + 1 until end) {
            val m = LOCALS_RE.matchEntire(lines[k])
            if (m != null) {
                val cur = m.groupValues[2].toInt()
                if (cur < minLocals) {
                    lines[k] = "${m.groupValues[1]}.locals $minLocals"
                }
                return
            }
        }
        throw PatchRefusedException("Method has no .locals directive: ${lines[start]}")
    }

    fun getLocals(lines: List<String>, start: Int, end: Int): Pair<Int, Int> {
        for (k in start + 1 until end) {
            val m = LOCALS_RE.matchEntire(lines[k])
            if (m != null) return k to m.groupValues[2].toInt()
        }
        throw PatchRefusedException("Method has no .locals directive: ${lines[start]}")
    }
}

/**
 * Mandatory host-protection safety guards for `services.jar` (and OEM `*-services.jar`).
 * Every guard here protects One UI's `/data`, `vold`, `installd`, `keystore2`, `weaver`,
 * `gatekeeper`, `FRP` (`pdb`), `apexd`, biometric sensors, and power/recovery state.
 * All guards fail closed (`PatchRefusedException`) if an expected safety anchor is missing.
 */
object SmaliSafetyPatches {

    /** 1. `guest_no_vold_keys.py`: drop all user-key calls on shared `IVold`. */
    fun applyVoldKeys(ws: DexJarWorkspace) {
        val callRe = Regex(
            """^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/os/IVold;->(createUserStorageKeys|destroyUserStorageKeys|setCeStorageProtection|unlockCeStorage|lockCeStorage)\([^)]*\)V\s*$""",
        )
        val keepRe = Regex(
            """^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/os/IVold;->(lockKeepKeyStorage|setKeepKeyStorageProtection|unlockKeepKeyStorage)\([^)]*\)V\s*$""",
        )
        val candidates = ws.selectClasses(methodOwners = setOf("Landroid/os/IVold;"))
        var removed = 0
        for (type in candidates) {
            if (type.startsWith("Landroid/os/IVold")) continue
            val lines = ws.requireClass(type).split("\n")
            val out = ArrayList<String>(lines.size)
            var dirty = false
            for (line in lines) {
                val km = keepRe.matchEntire(line)
                if (km != null) {
                    out += "    # OneOS: IVold.${km.groupValues[1]} dropped (host vold holds One UI's keys)"
                    out += "    nop"
                    dirty = true
                    removed++
                    continue
                }
                val cm = callRe.matchEntire(line)
                if (cm != null) {
                    out += "    # OneOS: IVold.${cm.groupValues[1]} dropped (host vold holds One UI's keys)"
                    out += "    nop"
                    dirty = true
                    removed++
                } else {
                    out += line
                }
            }
            if (dirty) ws.updateClass(type, out.joinToString("\n"))
        }
        if (removed < 4) {
            throw PatchRefusedException("guest_no_vold_keys: expected IVold key calls in services.jar, found $removed")
        }
    }

    /** 2. `guest_storage_guards.py`: prevent data wipes/destroys via `IVold`, `IInstalld`, and `keystore2`. */
    fun applyStorageGuards(ws: DexJarWorkspace, isMainServicesJar: Boolean) {
        val voldNames = setOf(
            "destroyUserStorage", "prepareUserStorage", "format", "partition",
            "forgetPartition", "moveStorage", "onUserRemoved", "abortChanges",
            "startCheckpoint", "shutdown", "sdlockErase",
        )
        val installdNames = setOf(
            "destroyUserData", "destroyAppData", "clearAppData",
            "clearAppDataWithPreservedCacheEntries", "destroyAppDataSnapshot",
            "destroyCeSnapshotsNotSpecified", "destroyPccData", "rmPackageDir",
            "cleanupInvalidPackageDirs", "moveCompleteApp", "moveAppDataPath",
            "copyAppDataPath", "migrateAppData", "restoreAppDataSnapshot",
            "onPrivateVolumeRemoved", "freeCache", "reconcileSdkData",
        )
        val samsungVold = setOf(
            "destroyKeepData", "clearKeepData", "createKeepStorage", "destroyKeepStorage",
            "prepareKeepStorage", "lockKeepStorage", "unlockKeepStorage",
            "autoLockKeepStorageDestroy", "autoLockKeepStorageLockdown", "setDualDARPolicyCmd",
        )
        val samsungInstalld = setOf(
            "deleteKnoxFile", "copyKnoxAppData", "copyKnoxChunks",
            "setDualDARPolicyDir", "setDualDARPolicyDirRecursively", "setEviction",
        )
        val keystoreNames = setOf(
            "clearNamespace", "onUserRemoved", "onUserLskfRemoved", "onUserAdded",
            "migrateKeyNamespace", "initUserSuperKeys", "deleteAllKeys",
        )

        val voidCallRe = Regex("""^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/os/(IVold|IInstalld);->(\w+)\([^)]*\)V\s*$""")
        val samsungCallRe = Regex("""^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/os/(IVold|IInstalld);->(\w+)\([^)]*\)([VIZ])\s*$""")
        val ksCallRe = Regex("""^\s*invoke-static(?:/range)? \{[^}]*\}, Landroid/security/AndroidKeyStoreMaintenance;->(\w+)\([^)]*\)([IV])\s*$""")
        val moveResRe = Regex("""^move-result ([vp]\d+)$""")

        val preparerType = "Lcom/android/server/pm/UserDataPreparer;"
        val smsType = "Lcom/android/server/StorageManagerService;"
        val sssType = "Lcom/android/server/usage/StorageStatsService;"

        val candidates = (ws.selectClasses(
            methodOwners = setOf("Landroid/os/IVold;", "Landroid/os/IInstalld;", "Landroid/security/AndroidKeyStoreMaintenance;"),
        ) + listOfNotNull(
            preparerType.takeIf { ws.hasClass(it) },
            smsType.takeIf { ws.hasClass(it) },
            sssType.takeIf { ws.hasClass(it) },
        )).distinct()

        val counts = mutableMapOf<String, Int>()
        var preparerDone = false
        var ceDone = false
        var quotaDone = false

        fun zeroNextMoveResult(lines: MutableList<String>, i: Int, label: String) {
            for (j in i + 1 until lines.size) {
                val s = lines[j].trim()
                if (s.isEmpty() || s.startsWith(".")) continue
                val mr = moveResRe.matchEntire(s)
                if (mr != null) {
                    lines[j] = "    const/4 ${mr.groupValues[1]}, 0x0"
                } else if (s.startsWith("move-result")) {
                    throw PatchRefusedException("guest_storage_guards: unexpected '$s' after $label")
                }
                break
            }
        }

        for (type in candidates) {
            if (type.startsWith("Landroid/os/IVold") || type.startsWith("Landroid/os/IInstalld")) continue
            val lines = ws.requireClass(type).split("\n").toMutableList()
            var dirty = false

            for (i in lines.indices) {
                val line = lines[i]
                val vm = voidCallRe.matchEntire(line)
                val sm = samsungCallRe.matchEntire(line)
                val km = ksCallRe.matchEntire(line)
                if (vm != null && vm.groupValues[2] in (if (vm.groupValues[1] == "IVold") voldNames else installdNames)) {
                    lines[i] = "    # OneOS: ${vm.groupValues[1]}.${vm.groupValues[2]} dropped\n    nop"
                    val key = "${vm.groupValues[1]}.${vm.groupValues[2]}"
                    counts[key] = (counts[key] ?: 0) + 1
                    dirty = true
                } else if (sm != null && sm.groupValues[2] in (if (sm.groupValues[1] == "IVold") samsungVold else samsungInstalld)) {
                    lines[i] = "    # OneOS: ${sm.groupValues[1]}.${sm.groupValues[2]} dropped\n    nop"
                    if (sm.groupValues[3] != "V") zeroNextMoveResult(lines, i, "${sm.groupValues[1]}.${sm.groupValues[2]}")
                    val key = "${sm.groupValues[1]}.${sm.groupValues[2]}"
                    counts[key] = (counts[key] ?: 0) + 1
                    dirty = true
                } else if (km != null && km.groupValues[1] in keystoreNames) {
                    lines[i] = "    # OneOS: AndroidKeyStoreMaintenance.${km.groupValues[1]} dropped\n    nop"
                    if (km.groupValues[2] == "I") zeroNextMoveResult(lines, i, "AndroidKeyStoreMaintenance.${km.groupValues[1]}")
                    val key = "AndroidKeyStoreMaintenance.${km.groupValues[1]}"
                    counts[key] = (counts[key] ?: 0) + 1
                    dirty = true
                }
            }

            if (isMainServicesJar && type == preparerType) {
                val destroyRe = Regex("""^\.method (?:public |private |final )*destroyUserDataLI\((?:Ljava/lang/String;II|IILjava/lang/String;)\)V$""")
                val (s, e) = SmaliEdit.requireMethodBounds(lines, "UserDataPreparer.destroyUserDataLI") { destroyRe.matches(it) }
                val at = SmaliEdit.firstCodeIndex(lines, s, e)
                lines.addAll(at, listOf("    # OneOS: never destroy user data from the container.", "    return-void", ""))
                val wipeRe = Regex("""^(\s*)invoke-static \{([vp]\d+), ([vp]\d+)\}, Landroid/os/RecoverySystem;->rebootPromptAndWipeUserData\(Landroid/content/Context;Ljava/lang/String;\)V\s*$""")
                var wipes = 0
                for (i in lines.indices) {
                    val wm = wipeRe.matchEntire(lines[i]) ?: continue
                    val ind = wm.groupValues[1]
                    val ctxReg = wm.groupValues[2]
                    val msgReg = wm.groupValues[3]
                    lines[i] = "${ind}const-string $ctxReg, \"OneOS\"\n\n${ind}invoke-static {$ctxReg, $msgReg}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I"
                    wipes++
                }
                if (wipes != 1) throw PatchRefusedException("UserDataPreparer: expected 1 rebootPromptAndWipeUserData call, found $wipes")
                preparerDone = true
                dirty = true
            }

            if (isMainServicesJar && type == smsType) {
                val (s, e) = SmaliEdit.requireMethodBounds(lines, "StorageManagerService.isCeStorageUnlocked") {
                    it == ".method public isCeStorageUnlocked(I)Z" || it == ".method public final isCeStorageUnlocked(I)Z"
                }
                SmaliEdit.ensureMinLocals(lines, s, e, 1)
                val at = SmaliEdit.firstCodeIndex(lines, s, e)
                lines.addAll(at, listOf("    # OneOS: staged user data has no encryption to unlock.", "    const/4 v0, 0x1", "    return v0", ""))
                ceDone = true
                dirty = true
            }

            if (isMainServicesJar && type == sssType) {
                val (s, e) = SmaliEdit.requireMethodBounds(lines, "StorageStatsService.isQuotaSupported") {
                    it == ".method public isQuotaSupported(Ljava/lang/String;Ljava/lang/String;)Z" ||
                        it == ".method public final isQuotaSupported(Ljava/lang/String;Ljava/lang/String;)Z"
                }
                SmaliEdit.ensureMinLocals(lines, s, e, 1)
                val at = SmaliEdit.firstCodeIndex(lines, s, e)
                lines.addAll(at, listOf("    # OneOS: no host installd quota stats in guest.", "    const/4 v0, 0x0", "    return v0", ""))
                quotaDone = true
                dirty = true
            }

            if (dirty) ws.updateClass(type, lines.joinToString("\n"))
        }

        if (isMainServicesJar) {
            if (!preparerDone || !ceDone || !quotaDone) {
                throw PatchRefusedException("guest_storage_guards: missing required classes (preparer=$preparerDone, ce=$ceDone, quota=$quotaDone)")
            }
            for (must in listOf("IInstalld.destroyUserData", "IVold.destroyUserStorage", "IVold.prepareUserStorage", "AndroidKeyStoreMaintenance.clearNamespace")) {
                if ((counts[must] ?: 0) == 0) {
                    throw PatchRefusedException("guest_storage_guards: expected $must in services.jar, found 0")
                }
            }
        }
    }

    /** 3. `guest_installd_abi.py`: runtime installd transaction remapping & method allow-list via `OneOSInstalldProxy`. */
    fun applyInstalldAbi(ws: DexJarWorkspace) {
        val allowed = setOf(
            "createUserData", "setFirstBoot", "createAppData", "createAppDataBatched",
            "restoreconAppData", "fixupAppData", "getAppSize", "getUserSize",
            "getExternalSize", "getAppCrates", "getUserCrates",
            "controlDexOptBlocking", "mergeProfiles", "dumpProfiles", "copySystemProfile",
            "createProfileSnapshot", "linkNativeLibraryDirectory", "createOatDirs",
            "linkFile", "hashSecondaryDexFile", "invalidateMounts", "isQuotaSupported",
            "prepareAppProfile", "tryMountDataMirror", "getOdexVisibility",
            "createFsveritySetupAuthToken", "enableFsverity",
        )
        val stubType = "Landroid/os/IInstalld\$Stub;"
        val proxyType = "Landroid/os/IInstalld\$Stub\$Proxy;"
        val ownType = "Lcom/android/server/pm/OneOSInstalldProxy;"
        val codesType = "Lcom/android/server/pm/OneOSInstalldCodes;"
        val installerType = "Lcom/android/server/pm/Installer;"

        val stubText = ws.requireClass(stubType)
        val txFieldRe = Regex("""^\.field static final (?:[a-z-]+ )*TRANSACTION_(\w+):I = 0x([0-9a-f]+)""", RegexOption.MULTILINE)
        val guestCodes = txFieldRe.findAll(stubText).associate { it.groupValues[1] to it.groupValues[2].toInt(16) }
        if (guestCodes.isEmpty()) throw PatchRefusedException("IInstalld\$Stub has no TRANSACTION_ fields")

        val lines = ws.requireClass(proxyType).split("\n").toMutableList()
        val transactRe = Regex("""^\s*invoke-interface \{([vp]\d+), ([vp]\d+), ([vp]\d+), ([vp]\d+), ([vp]\d+)\}, Landroid/os/IBinder;->transact\(ILandroid/os/Parcel;Landroid/os/Parcel;I\)Z\s*$""")
        val methodHdrRe = Regex("""^\.method public (?:final )?(\w+)(\([^)]*\)\S+)$""")

        val rows = mutableListOf<String>()
        val seenMethods = mutableSetOf<String>()
        var i = 0
        while (i < lines.size) {
            val m = methodHdrRe.matchEntire(lines[i])
            if (m == null || m.groupValues[1] !in guestCodes) {
                i++
                continue
            }
            val name = m.groupValues[1]
            val sig = m.groupValues[2]
            seenMethods += name
            var end = (i + 1 until lines.size).first { lines[it].trim() == ".end method" }
            if (name in allowed) {
                val txHits = (i..end).filter { transactRe.matches(lines[it]) }
                if (txHits.size != 1) throw PatchRefusedException("IInstalld.$name: expected 1 transact call, found ${txHits.size}")
                val txIdx = txHits[0]
                val reg = transactRe.matchEntire(lines[txIdx])!!.groupValues[2]
                val constRe = Regex("""^\s*const(?:/4|/16)? ${Regex.escape(reg)}, """)
                val cs = (txIdx - 1 downTo i + 1).firstOrNull { constRe.containsMatchIn(lines[it]) }
                    ?: throw PatchRefusedException("IInstalld.$name: no constant loads $reg before transact")
                val regUsedBetween = (cs + 1 until txIdx).any { Regex("""\b${Regex.escape(reg)}\b""").containsMatchIn(lines[it]) }
                if (regUsedBetween) throw PatchRefusedException("IInstalld.$name: $reg modified between const and transact")
                val row = rows.size
                val replacement = listOf(
                    "    const/16 $reg, 0x${row.toString(16)}",
                    "    invoke-static/range {$reg .. $reg}, $codesType->code(I)I",
                    "    move-result $reg",
                )
                lines.removeAt(cs)
                lines.addAll(cs, replacement)
                end += replacement.size - 1
                rows += "$name $sig"
            } else {
                SmaliEdit.ensureMinLocals(lines, i, end, 2)
                val at = SmaliEdit.firstCodeIndex(lines, i, end)
                val block = listOf(
                    "    # OneOS: installd.$name blocked in container",
                    "    new-instance v0, Landroid/os/RemoteException;",
                    "    const-string v1, \"OneOS: installd.$name blocked in the container\"",
                    "    invoke-direct {v0, v1}, Landroid/os/RemoteException;-><init>(Ljava/lang/String;)V",
                    "    throw v0",
                    "",
                )
                lines.addAll(at, block)
                end += block.size
            }
            i = end + 1
        }

        val missing = guestCodes.keys - seenMethods
        if (missing.isNotEmpty()) throw PatchRefusedException("IInstalld proxy missing methods: $missing")
        if ("destroyUserData" in rows.map { it.substringBefore(' ') } || "createAppData" !in rows.map { it.substringBefore(' ') }) {
            throw PatchRefusedException("IInstalld unexpected method classification")
        }

        var proxyBody = lines.joinToString("\n")
        proxyBody = Regex("""^\.annotation system Ldalvik/annotation/(?:EnclosingClass|InnerClass);\n[\s\S]*?^\.end annotation\n""", RegexOption.MULTILINE)
            .replace(proxyBody, "")
        val firstLine = proxyBody.lineSequence().first()
        proxyBody = proxyBody.replaceFirst(firstLine, ".class public final $ownType")
        proxyBody = proxyBody.replace(proxyType, ownType)
        if (!proxyBody.contains("constructor <init>(Landroid/os/IBinder;)V")) {
            proxyBody = proxyBody.trimEnd() + """

.method public constructor <init>(Landroid/os/IBinder;)V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    iput-object p1, p0, $ownType->mRemote:Landroid/os/IBinder;
    return-void
.end method
"""
        }
        proxyBody = proxyBody.trimEnd() + """

.method public static asInterface(Landroid/os/IBinder;)Landroid/os/IInstalld;
    .locals 1
    if-nez p0, :oneos_binder
    const/4 v0, 0x0
    return-object v0
    :oneos_binder
    new-instance v0, $ownType
    invoke-direct {v0, p0}, $ownType-><init>(Landroid/os/IBinder;)V
    return-object v0
.end method
"""

        val codesTemplate = PatchResources.text("OneOSInstalldCodes.smali")
        val codesSmali = codesTemplate.replace("\"@@ONEOS_INSTALLD_TABLE@@\"", "\"" + rows.joinToString("\\n") + "\"")
        val preferredSection = ws.findSectionOf(installerType)
        ws.addClass(ownType, proxyBody, preferredSection)
        ws.addClass(codesType, codesSmali, preferredSection)

        val redirected = applyInstalldCallersOnly(ws)
        if (redirected == 0 || !ws.requireClass(installerType).contains("$ownType->asInterface")) {
            throw PatchRefusedException("Installer: IInstalld.Stub.asInterface call was not redirected")
        }
    }

    /** Redirects `IInstalld$Stub;->asInterface` to `OneOSInstalldProxy;->asInterface` in any JAR. */
    fun applyInstalldCallersOnly(ws: DexJarWorkspace): Int {
        val stubType = "Landroid/os/IInstalld\$Stub;"
        val ownType = "Lcom/android/server/pm/OneOSInstalldProxy;"
        val stubCallRe = Regex("""^(\s*invoke-static(?:/range)? \{[^}]*\}, )Landroid/os/IInstalld\${'$'}Stub;->asInterface\(Landroid/os/IBinder;\)Landroid/os/IInstalld;\s*$""")
        val candidates = ws.selectClasses(methodOwners = setOf(stubType))
        var total = 0
        for (type in candidates) {
            if (type.startsWith("Landroid/os/IInstalld") || type == ownType) continue
            val lines = ws.requireClass(type).split("\n").toMutableList()
            var hits = 0
            for (i in lines.indices) {
                val m = stubCallRe.matchEntire(lines[i])
                if (m != null) {
                    lines[i] = m.groupValues[1] + "$ownType->asInterface(Landroid/os/IBinder;)Landroid/os/IInstalld;"
                    hits++
                }
            }
            val joined = lines.joinToString("\n")
            if (joined.contains("Landroid/os/IInstalld\$Stub;->asInterface") ||
                joined.contains("Landroid/os/IInstalld\$Stub\$Proxy;-><init>")
            ) {
                throw PatchRefusedException("$type: unredirected IInstalld proxy reference remains")
            }
            if (hits > 0) {
                ws.updateClass(type, joined)
                total += hits
            }
        }
        return total
    }

    /** 4. `guest_oemnetd_abi.py`: Samsung `IOemNetd` runtime transaction code mapping on One UI guests. */
    fun applyOemNetdAbi(ws: DexJarWorkspace) {
        val proxyType = "Lcom/android/internal/net/IOemNetd\$Stub\$Proxy;"
        val codesType = "Lcom/android/server/OneOSOemNetdCodes;"
        val text = ws.readClass(proxyType) ?: return
        if (text.contains(codesType)) return
        // Only Samsung's IOemNetd (200+ methods, knoxVpn*); Xiaomi/vivo handle IOemNetd in their own OEM guards.
        if (!text.contains("knoxVpn")) return

        fun loadTable(resName: String): Map<String, Int> {
            val map = mutableMapOf<String, Int>()
            for (raw in PatchResources.text(resName).lineSequence()) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) continue
                val parts = line.split(Regex("\\s+"), limit = 2)
                if (parts.size == 2) map[parts[1]] = parts[0].toInt()
            }
            return map
        }

        val versions = listOf("90000", "90500")
        val tables = listOf(loadTable("host_oemnetd.txt"), loadTable("host_oemnetd_95.txt"))
        val transactRe = Regex("""^\s*invoke-interface \{[vp]\d+, ([vp]\d+), [vp]\d+, [vp]\d+, [vp]\d+\}, Landroid/os/IBinder;->transact\(ILandroid/os/Parcel;Landroid/os/Parcel;I\)Z\s*$""")

        val lines = text.split("\n").toMutableList()
        val rows = mutableListOf<String>()
        var i = 0
        while (i < lines.size) {
            if (!lines[i].startsWith(".method ")) {
                i++
                continue
            }
            val sig = lines[i].substringAfterLast(' ')
            var end = (i + 1 until lines.size).first { lines[it].trim() == ".end method" }
            val txHits = (i + 1 until end).filter { transactRe.matches(lines[it]) }
            if (txHits.isEmpty()) {
                i = end + 1
                continue
            }
            if (txHits.size != 1) throw PatchRefusedException("IOemNetd.$sig: ${txHits.size} transact calls")
            val txIdx = txHits[0]
            val reg = transactRe.matchEntire(lines[txIdx])!!.groupValues[1]
            val constRe = Regex("""^(\s*)const(?:/4|/16|/high16)? ${Regex.escape(reg)}, (-?0x[0-9a-f]+|-?\d+)\s*$""")
            val cs = (txIdx - 1 downTo i + 1).firstOrNull { constRe.matches(lines[it]) }
                ?: throw PatchRefusedException("IOemNetd.$sig: no constant feeds transact code")
            val modifiedBetween = (cs + 1 until txIdx).any { Regex("""\b${Regex.escape(reg)}\b""").containsMatchIn(lines[it]) }
            if (modifiedBetween) throw PatchRefusedException("IOemNetd.$sig: code register overwritten before transact")
            val ind = constRe.matchEntire(lines[cs])!!.groupValues[1]
            val rowIdx = rows.size
            val repl = listOf(
                "${ind}const/16 $reg, 0x${rowIdx.toString(16)}",
                "${ind}invoke-static/range {$reg .. $reg}, $codesType->code(I)I",
                "${ind}move-result $reg",
            )
            lines.removeAt(cs)
            lines.addAll(cs, repl)
            end += repl.size - 1
            rows += tables.joinToString(" ") { (it[sig] ?: 0).toString() }
            i = end + 1
        }
        if (rows.isEmpty()) throw PatchRefusedException("IOemNetd: 0 transacting methods found")
        ws.updateClass(proxyType, lines.joinToString("\n"))
        val helper = PatchResources.text("OneOSOemNetdCodes.smali")
            .replace("\"@@ONEOS_OEMNETD_TABLE@@\"", "\"" + (listOf(versions.joinToString(" ")) + rows).joinToString("\\n") + "\"")
        ws.addClass(codesType, helper, ws.findSectionOf(proxyType))
    }

    /** 5. `guest_power_guards.py`: prevent host reboots, shutdowns, and BCB recovery arming. */
    fun applyPowerGuards(ws: DexJarWorkspace) {
        // 5a. ActivityManagerService: drop IStorageManager.commitChanges()V
        val amsType = "Lcom/android/server/am/ActivityManagerService;"
        val amsText = ws.requireClass(amsType)
        val commitRe = Regex("""^\s*invoke-interface \{[vp]\d+\}, Landroid/os/storage/IStorageManager;->commitChanges\(\)V\s*$""", RegexOption.MULTILINE)
        val commitHits = commitRe.findAll(amsText).count()
        if (commitHits != 1) throw PatchRefusedException("ActivityManagerService: expected 1 commitChanges() call, found $commitHits")
        ws.updateClass(amsType, commitRe.replace(amsText, "    # OneOS: IStorageManager.commitChanges() dropped\n    nop"))

        // 5b. ShutdownThread: guard all reboot/shutdown static entry points
        val stType = "Lcom/android/server/power/ShutdownThread;"
        val stLines = ws.requireClass(stType).split("\n").toMutableList()
        val entryGroups = listOf(
            listOf("reboot(Landroid/content/Context;Ljava/lang/String;Z)V"),
            listOf(
                "rebootOrShutdown(Landroid/content/Context;ZLjava/lang/String;)V",
                "rebootOrShutdown(Landroid/content/Context;Ljava/lang/String;Z)V",
            ),
            listOf(
                "rebootSafeMode(Landroid/content/Context;Z)V",
                "rebootSafeMode(Landroid/content/Context;)V",
            ),
            listOf("shutdown(Landroid/content/Context;Ljava/lang/String;Z)V"),
        )
        val optionalEntries = listOf(
            "systemShutdown(Landroid/content/Context;Ljava/lang/String;)V",
            "shutdownInner(Landroid/content/Context;)V",
            "rebootCustom(Landroid/content/Context;Ljava/lang/String;Z)V",
            "shutdownInner(Landroid/content/Context;Z)V",
            "beginShutdownSequence(Landroid/content/Context;)V",
        )
        val toGuard = mutableListOf<String>()
        for (alts in entryGroups) {
            val found = alts.filter { sig -> stLines.any { it == ".method public static $sig" } }
            if (found.size != 1) throw PatchRefusedException("ShutdownThread: expected one of $alts, found $found")
            toGuard += found[0]
        }
        for (opt in optionalEntries) {
            if (stLines.any { it == ".method public static $opt" }) toGuard += opt
        }
        for (sig in toGuard) {
            val (s, e) = SmaliEdit.requireMethodBounds(stLines, "ShutdownThread.$sig") { it == ".method public static $sig" }
            SmaliEdit.ensureMinLocals(stLines, s, e, 2)
            val at = SmaliEdit.firstCodeIndex(stLines, s, e)
            val name = sig.substringBefore('(')
            stLines.addAll(
                at,
                listOf(
                    "    # OneOS: guest ShutdownThread.$name redirected to oneos.guest.powerctl",
                    "    const-string v0, \"oneos.guest.powerctl\"",
                    "    const-string v1, \"$name\"",
                    "    invoke-static {v0, v1}, Landroid/os/SystemProperties;->set(Ljava/lang/String;Ljava/lang/String;)V",
                    "    const-string v0, \"OneOS\"",
                    "    const-string v1, \"guest ShutdownThread.$name blocked\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    return-void",
                    "",
                ),
            )
        }
        ws.updateClass(stType, stLines.joinToString("\n"))

        // 5c. Rewrite every "sys.powerctl" constant in services.jar (PowerManagerService + any Samsung/OEM writer)
        val powerCtlClasses = ws.selectClasses(constStrings = setOf("sys.powerctl"))
        val powerCtlRe = Regex("""(const-string(?:/jumbo)?\s+[vp]\d+,\s*)"sys\.powerctl"""")
        var pmsPatched = false
        for (type in powerCtlClasses) {
            val src = ws.requireClass(type)
            val replaced = powerCtlRe.replace(src, """$1"oneos.guest.powerctl"""")
            if (replaced != src) {
                ws.updateClass(type, replaced)
                if (type == "Lcom/android/server/power/PowerManagerService;") pmsPatched = true
            }
        }
        if (!pmsPatched) throw PatchRefusedException("PowerManagerService: expected sys.powerctl writes, found none")

        // 5d. RecoverySystemService: setupOrClearBcb & uncrypt return false at entry
        val rssType = "Lcom/android/server/recoverysystem/RecoverySystemService;"
        val rssLines = ws.requireClass(rssType).split("\n").toMutableList()
        val recGroups = listOf(
            listOf("setupOrClearBcb(ZLjava/lang/String;)Z", "setupOrClearBcb(Ljava/lang/String;Z)Z"),
            listOf("uncrypt(Ljava/lang/String;Landroid/os/IRecoverySystemProgressListener;)Z"),
        )
        for (alts in recGroups) {
            val found = alts.filter { sig -> rssLines.any { it.startsWith(".method ") && it.endsWith(" $sig") } }
            if (found.size != 1) throw PatchRefusedException("RecoverySystemService: expected $alts, found $found")
            val sig = found[0]
            val (s, e) = SmaliEdit.requireMethodBounds(rssLines, "RecoverySystemService.$sig") {
                it.startsWith(".method ") && it.endsWith(" $sig")
            }
            SmaliEdit.ensureMinLocals(rssLines, s, e, 2)
            val at = SmaliEdit.firstCodeIndex(rssLines, s, e)
            val name = sig.substringBefore('(')
            rssLines.addAll(
                at,
                listOf(
                    "    # OneOS: never arm host bootloader control block from guest",
                    "    const-string v0, \"OneOS\"",
                    "    const-string v1, \"guest RecoverySystemService.$name blocked\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    const/4 v0, 0x0",
                    "    return v0",
                    "",
                ),
            )
        }
        ws.updateClass(rssType, rssLines.joinToString("\n"))
    }

    /** 6. `guest_no_sysrq_crash.py`: prevent Watchdog `doSysRq('c')` kernel panic. */
    fun applyNoSysRqCrash(ws: DexJarWorkspace, required: Boolean) {
        val hdrRe = Regex("""^\.method (?:private |public |final |static )*doSysRq\(C\)V$""")
        val candidates = ws.selectClasses(definesMethodName = setOf("doSysRq"))
        var patched = 0
        for (type in candidates) {
            val lines = ws.requireClass(type).split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(lines) { hdrRe.matches(it) } ?: continue
            val (s, e) = bounds
            val isStatic = lines[s].contains(" static ")
            val charReg = if (isStatic) "p0" else "p1"
            SmaliEdit.ensureMinLocals(lines, s, e, 1)
            val at = SmaliEdit.firstCodeIndex(lines, s, e)
            lines.addAll(
                at,
                listOf(
                    "    # OneOS: no kernel crash ('c') from guest watchdog",
                    "    const/16 v0, 0x63",
                    "    if-ne $charReg, v0, :oneos_not_crash",
                    "    return-void",
                    "    :oneos_not_crash",
                    "",
                ),
            )
            ws.updateClass(type, lines.joinToString("\n"))
            patched++
        }
        if (required && patched == 0) {
            throw PatchRefusedException("guest_no_sysrq_crash: no doSysRq(C)V found in services.jar")
        }
    }

    /** 7. `guest_no_weaver.py`: prevent SyntheticPasswordManager from overwriting One UI's Weaver slots. */
    fun applyNoWeaver(ws: DexJarWorkspace) {
        val spmType = "Lcom/android/server/locksettings/SyntheticPasswordManager;"
        val lines = ws.requireClass(spmType).split("\n").toMutableList()
        val hdrLocked = Regex("""^\.method (?:private |public |final )*getWeaverServiceLocked\(\)Landroid/hardware/weaver/IWeaver;$""")
        val hdr16 = Regex("""^\.method (?:private |public |final |declared-synchronized )*getWeaverService\(\)Landroid/hardware/weaver/IWeaver;$""")
        val hdrConn = Regex("""^\.method (?:private |public |final |declared-synchronized )*getWeaverService\(\)Lcom/android/server/security/weaver/WeaverConnection;$""")

        val bounds = SmaliEdit.findMethodBounds(lines) { hdrLocked.matches(it) }
            ?: SmaliEdit.findMethodBounds(lines) { hdrConn.matches(it) }
            ?: SmaliEdit.findMethodBounds(lines) { hdr16.matches(it) }
            ?: throw PatchRefusedException("SyntheticPasswordManager: weaver lookup method not found")

        val (s, e) = bounds
        SmaliEdit.ensureMinLocals(lines, s, e, 2)
        val at = SmaliEdit.firstCodeIndex(lines, s, e)
        lines.addAll(
            at,
            listOf(
                "    # OneOS: weaver slots belong to One UI; guest uses software protectors",
                "    const-string v0, \"SyntheticPasswordManager\"",
                "    const-string v1, \"OneOS: weaver is the host's; the guest keeps software protectors\"",
                "    invoke-static {v0, v1}, Landroid/util/Slog;->i(Ljava/lang/String;Ljava/lang/String;)I",
                "    const/4 v0, 0x0",
                "    return-object v0",
                "",
            ),
        )
        ws.updateClass(spmType, lines.joinToString("\n"))

        // One UI 9.5: LockSettingsService.isSupportWeaver() -> false
        val lssType = "Lcom/android/server/locksettings/LockSettingsService;"
        val lssText = ws.readClass(lssType)
        if (lssText != null && lssText.contains("HermesService/IHermesService;->")) {
            val lssLines = lssText.split("\n").toMutableList()
            val supRe = Regex("""^\.method (?:private |public |final )*isSupportWeaver\(\)Z$""")
            val supBounds = SmaliEdit.findMethodBounds(lssLines) { supRe.matches(it) }
            if (supBounds != null) {
                val (ls, le) = supBounds
                SmaliEdit.ensureMinLocals(lssLines, ls, le, 1)
                val lat = SmaliEdit.firstCodeIndex(lssLines, ls, le)
                lssLines.addAll(lat, listOf("    const/4 v0, 0x0", "    return v0", ""))
                ws.updateClass(lssType, lssLines.joinToString("\n"))
            }
        }
    }

    /** 8. `guest_no_biometric_cleanup.py`: keep One UI's fingerprint & face HAL templates intact. */
    fun applyNoBiometricCleanup(ws: DexJarWorkspace) {
        val iccType = "Lcom/android/server/biometrics/sensors/InternalCleanupClient;"
        val baseType = "Lcom/android/server/biometrics/sensors/BaseClientMonitor;"
        val cbType = "Lcom/android/server/biometrics/sensors/ClientMonitorCallback;"
        val lines = ws.requireClass(iccType).split("\n").toMutableList()

        val familyText = ws.classesWithPrefix("Lcom/android/server/biometrics/sensors/InternalCleanupClient")
            .joinToString("\n") { ws.requireClass(it) }
        if (!familyText.contains("$iccType->mUnknownHALTemplates:Ljava/util/ArrayList;")) {
            throw PatchRefusedException("InternalCleanupClient: mUnknownHALTemplates field not found")
        }
        val owner = listOf(baseType, iccType).firstOrNull { familyText.contains("$it->mCallback:$cbType") }
            ?: throw PatchRefusedException("InternalCleanupClient: mCallback field not found")

        val hdrRe = Regex("""^\.method (?:private |public |final )*startCleanupUnknownHalTemplates\(\)V$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "InternalCleanupClient.startCleanupUnknownHalTemplates") { hdrRe.matches(it) }
        SmaliEdit.ensureMinLocals(lines, s, e, 2)
        val at = SmaliEdit.firstCodeIndex(lines, s, e)
        lines.addAll(
            at,
            listOf(
                "    # OneOS: unknown HAL templates belong to One UI; clear list without removing from sensor",
                "    iget-object v0, p0, $iccType->mUnknownHALTemplates:Ljava/util/ArrayList;",
                "    invoke-virtual {v0}, Ljava/util/ArrayList;->clear()V",
                "    const-string v0, \"InternalCleanupClient\"",
                "    const-string v1, \"OneOS: unknown HAL templates are the phone's (One UI's); none removed\"",
                "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                "    iget-object v0, p0, $owner->mCallback:$cbType",
                "    const/4 v1, 0x1",
                "    invoke-interface {v0, p0, v1}, $cbType->onClientFinished(${baseType}Z)V",
                "    return-void",
                "",
            ),
        )
        ws.updateClass(iccType, lines.joinToString("\n"))
    }

    /** 9. `guest_no_gatekeeper.py`: prevent enrolling or clearing One UI's shared gatekeeper SIDs. */
    fun applyNoGatekeeper(ws: DexJarWorkspace) {
        val gk = "Landroid/service/gatekeeper/IGateKeeperService;"
        val lssType = "Lcom/android/server/locksettings/LockSettingsService;"
        val slciRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*setLockCredentialInternal\(Lcom/android/internal/widget/LockscreenCredential;Lcom/android/internal/widget/LockscreenCredential;IZ(?:ZI)?\)Z$""")
        val slcwRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*setLockCredentialWithTokenInternalLocked\(Lcom/android/internal/widget/LockscreenCredential;J\[BI\)Z$""")
        val enrollRe = Regex("""^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/service/gatekeeper/IGateKeeperService;->enroll\(I\[B\[B\[B\)Landroid/service/gatekeeper/GateKeeperResponse;\s*$""")
        val clearRe = Regex("""^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/service/gatekeeper/IGateKeeperService;->clearSecureUserId\(I\)V\s*$""")
        val reportRe = Regex("""^\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/service/gatekeeper/IGateKeeperService;->reportDeviceSetupComplete\(\)V\s*$""")
        val moveObjRe = Regex("""^move-result-object ([vp]\d+)$""")

        val pkgClasses = ws.classesWithPrefix("Lcom/android/server/locksettings/")
        if (pkgClasses.isEmpty()) throw PatchRefusedException("com/android/server/locksettings package not found")

        var enrollN = 0
        var clearN = 0
        var reportN = 0
        var lssPatched = false

        for (type in pkgClasses) {
            val lines = ws.requireClass(type).split("\n").toMutableList()
            var dirty = false

            if (type == lssType) {
                for ((name, re) in listOf("setLockCredentialInternal" to slciRe, "setLockCredentialWithTokenInternalLocked" to slcwRe)) {
                    val (s, e) = SmaliEdit.requireMethodBounds(lines, "LockSettingsService.$name") { re.matches(it) }
                    SmaliEdit.ensureMinLocals(lines, s, e, 2)
                    val at = SmaliEdit.firstCodeIndex(lines, s, e)
                    lines.addAll(
                        at,
                        listOf(
                            "    # OneOS: never alter host gatekeeper screen lock from guest",
                            "    const-string v0, \"LockSettingsService\"",
                            "    const-string v1, \"OneOS: the screen lock is the phone's gatekeeper; not set in the guest\"",
                            "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                            "    const/4 v0, 0x0",
                            "    return v0",
                            "",
                        ),
                    )
                }
                lssPatched = true
                dirty = true
            }

            for (i in lines.indices) {
                val line = lines[i]
                when {
                    enrollRe.matches(line) -> {
                        lines[i] = "    # OneOS: $gk->enroll dropped\n    nop"
                        var j = i + 1
                        while (j < lines.size && (lines[j].trim().isEmpty() || lines[j].trim().startsWith("."))) j++
                        val m = if (j < lines.size) moveObjRe.matchEntire(lines[j].trim()) else null
                        if (m == null) throw PatchRefusedException("$type: gatekeeper enroll not followed by move-result-object")
                        lines[j] = "    const/4 ${m.groupValues[1]}, 0x0"
                        enrollN++
                        dirty = true
                    }
                    clearRe.matches(line) -> {
                        lines[i] = "    # OneOS: $gk->clearSecureUserId dropped\n    nop"
                        clearN++
                        dirty = true
                    }
                    reportRe.matches(line) -> {
                        lines[i] = "    # OneOS: $gk->reportDeviceSetupComplete dropped\n    nop"
                        reportN++
                        dirty = true
                    }
                }
            }
            if (dirty) ws.updateClass(type, lines.joinToString("\n"))
        }

        if (!lssPatched || enrollN == 0 || clearN == 0 || reportN == 0) {
            throw PatchRefusedException("guest_no_gatekeeper: incomplete guard (lss=$lssPatched, enroll=$enrollN, clear=$clearN, report=$reportN)")
        }
    }

    /**
     * 10. `guest_pdb_readonly.py` + `guest_pdb_frp_writes_fail.py` + `guest_pdb_init_survives.py`:
     * redirect FRP block writes to `/dev/null`, refuse `wipe()`, relax FRP check before `/dev/null`
     * write-open, and catch `RuntimeException` around `automaticallyDeactivateFrpIfPossible()`.
     */
    fun applyPdbGuards(ws: DexJarWorkspace) {
        val svcType = "Lcom/android/server/pdb/PersistentDataBlockService;"
        val stubType = "Lcom/android/server/pdb/PersistentDataBlockService\$1;"
        val pdbClasses = ws.classesWithPrefix("Lcom/android/server/pdb/PersistentDataBlockService")
        if (svcType !in pdbClasses || stubType !in pdbClasses) {
            throw PatchRefusedException("PersistentDataBlockService or its Stub \$1 not found")
        }

        // Check nativeWipe is only reached through wipe().
        val directWipeRe = Regex("""^\s*invoke-\w+(?:/range)? \{[^}]*\}, L[\w/$]+;->nativeWipe\(""")
        val nestWipeRe = Regex("""^\s*invoke-\w+(?:/range)? \{[^}]*\}, L[\w/$]+;->-\${'$'}\${'$'}Nest\${'$'}mnativeWipe\(""")
        for (type in pdbClasses) {
            var curMethod = ""
            for (line in ws.requireClass(type).split("\n")) {
                if (line.startsWith(".method ")) curMethod = line.substringBefore('(').substringAfterLast(' ')
                if (directWipeRe.containsMatchIn(line) && curMethod != "-\$\$Nest\$mnativeWipe" && curMethod != "wipe") {
                    throw PatchRefusedException("$type: nativeWipe called from $curMethod")
                }
                if (nestWipeRe.containsMatchIn(line) && curMethod != "wipe") {
                    throw PatchRefusedException("$type: -\$\$Nest\$mnativeWipe called from $curMethod")
                }
            }
        }

        // 10a. Redirect write opens to /dev/null
        val channelHdrRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*getBlockOutputChannelIgnoringFrp\(\)Ljava/nio/channels/FileChannel;$""")
        val rafInitRe = Regex("""^\s*invoke-direct \{([vp]\d+), ([vp]\d+), ([vp]\d+)\}, Ljava/io/RandomAccessFile;-><init>\(Ljava/lang/String;Ljava/lang/String;\)V\s*$""")
        val rwModeRe = Regex("""^\s*const-string(?:/jumbo)? ([vp]\d+), "(rw[sd]?)"\s*$""")

        val svcLines = ws.requireClass(svcType).split("\n").toMutableList()
        val channelBounds = SmaliEdit.findMethodBounds(svcLines) { channelHdrRe.matches(it) }
        if (channelBounds != null) {
            val (s, e) = channelBounds
            val inits = (s..e).filter { rafInitRe.matches(svcLines[it]) }
            if (inits.size != 1) throw PatchRefusedException("PDB: expected 1 RandomAccessFile.<init>, found ${inits.size}")
            val initMatch = rafInitRe.matchEntire(svcLines[inits[0]])!!
            val pathReg = initMatch.groupValues[2]
            val modeReg = initMatch.groupValues[3]
            val modes = (s..e).mapNotNull { rwModeRe.matchEntire(svcLines[it]) }.filter { it.groupValues[1] == modeReg }
            if (modes.size != 1) throw PatchRefusedException("PDB: mode register $modeReg is not a single rw mode")
            val fieldRe = Regex("""^\s*iget-object ${Regex.escape(pathReg)}, p0, L[\w/$]+;->mDataBlockFile:Ljava/lang/String;\s*$""")
            val loads = (s..e).filter { fieldRe.matches(svcLines[it]) }
            if (loads.size != 1) throw PatchRefusedException("PDB: expected 1 mDataBlockFile load into $pathReg")
            svcLines[loads[0]] = "    # OneOS: the FRP partition is One UI's; the guest opens /dev/null instead.\n    const-string $pathReg, \"/dev/null\""
            SmaliEdit.ensureMinLocals(svcLines, s, e, 2)
            val at = SmaliEdit.firstCodeIndex(svcLines, s, e)
            svcLines.addAll(
                at,
                listOf(
                    "    const-string v0, \"PersistentDataBlockService\"",
                    "    const-string v1, \"OneOS: FRP partition write discarded\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "",
                ),
            )
            ws.updateClass(svcType, svcLines.joinToString("\n"))
        } else {
            // One UI 9.5 inlined shape: redirect every "rw" RandomAccessFile open of mDataBlockFile across PersistentDataBlockService*
            val loadRe = Regex("""^(\s*)iget-object ([vp]\d+), ([vp]\d+), L[\w/$]+;->mDataBlockFile:Ljava/lang/String;\s*$""")
            var totalWriteOpens = 0
            var totalRaf = 0
            for (type in pdbClasses) {
                val ls = ws.requireClass(type).split("\n").toMutableList()
                totalRaf += ls.count { it.contains("Ljava/io/RandomAccessFile;-><init>") }
                var dirty = false
                for (i in ls.indices) {
                    val m = loadRe.matchEntire(ls[i]) ?: continue
                    val ind = m.groupValues[1]
                    val pathReg = m.groupValues[2]
                    val nxt = ls.subList(i + 1, minOf(ls.size, i + 12)).map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(".line") }
                    if (nxt.size >= 2 && Regex("""^const-string(?:/jumbo)? [vp]\d+, "rw[sd]?"$""").matches(nxt[0])) {
                        val modeReg = nxt[0].split(Regex("\\s+"))[1].trimEnd(',')
                        val r = rafInitRe.matchEntire("    " + nxt[1])
                        if (r != null && r.groupValues[2] == pathReg && r.groupValues[3] == modeReg) {
                            ls[i] = "$ind# OneOS: the FRP partition is One UI's; the guest opens /dev/null instead.\n${ind}const-string $pathReg, \"/dev/null\""
                            totalWriteOpens++
                            dirty = true
                        }
                    }
                }
                if (dirty) ws.updateClass(type, ls.joinToString("\n"))
            }
            if (totalWriteOpens == 0 || totalWriteOpens != totalRaf) {
                throw PatchRefusedException("PDB (inlined): expected all RandomAccessFile opens to be redirected ($totalWriteOpens / $totalRaf)")
            }
        }

        // 10b. Stub$1.wipe()V returns at entry
        val stubLines = ws.requireClass(stubType).split("\n").toMutableList()
        val wipeHdrRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*wipe\(\)V$""")
        val (wsStart, wsEnd) = SmaliEdit.requireMethodBounds(stubLines, "PersistentDataBlockService\$1.wipe") { wipeHdrRe.matches(it) }
        SmaliEdit.ensureMinLocals(stubLines, wsStart, wsEnd, 2)
        val wipeAt = SmaliEdit.firstCodeIndex(stubLines, wsStart, wsEnd)
        stubLines.addAll(
            wipeAt,
            listOf(
                "    # OneOS: never wipe host FRP partition",
                "    const-string v0, \"PersistentDataBlockService\"",
                "    const-string v1, \"OneOS: FRP partition wipe refused (host partition)\"",
                "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                "    return-void",
                "",
            ),
        )
        ws.updateClass(stubType, stubLines.joinToString("\n"))

        // 10c. guest_pdb_frp_writes_fail.py: drop enforceFactoryResetProtectionInactive directly before getBlockOutputChannelIgnoringFrp or /dev/null RAF
        val pairRe = Regex(
            """^(\s*)invoke-(?:direct|virtual) \{(p0|v\d+)\}, Lcom/android/server/pdb/PersistentDataBlockService;->enforceFactoryResetProtectionInactive\(\)V\n((?:\s*\.line \d+\n|\s*\n)*\s*invoke-(?:direct|virtual) \{\2\}, Lcom/android/server/pdb/PersistentDataBlockService;->getBlockOutputChannelIgnoringFrp\(\)Ljava/nio/channels/FileChannel;\n)""",
            RegexOption.MULTILINE,
        )
        val inlinedPairRe = Regex(
            """^(\s*)invoke-virtual \{([vp]\d+)\}, Lcom/android/server/pdb/PersistentDataBlockService;->enforceFactoryResetProtectionInactive\(\)V\n((?:\s*\.line \d+\n|[ \t]*\n)*\s*new-instance [vp]\d+, Ljava/io/RandomAccessFile;\n(?:[ \t]*\n)*[ \t]*# OneOS: the FRP partition is One UI's; the guest opens /dev/null instead\.\n[ \t]*const-string [vp]\d+, "/dev/null"\n)""",
            RegexOption.MULTILINE,
        )
        for (type in pdbClasses) {
            val cur = ws.requireClass(type)
            var next = pairRe.replace(cur) { mr -> "${mr.groupValues[1]}# OneOS: guest_pdb_frp_writes_fail\n${mr.groupValues[3]}" }
            next = inlinedPairRe.replace(next) { mr -> "${mr.groupValues[1]}# OneOS: guest_pdb_frp_writes_fail\n${mr.groupValues[3]}" }
            if (next != cur) ws.updateClass(type, next)
        }

        // 10d. guest_pdb_init_survives.py: wrap automaticallyDeactivateFrpIfPossible()Z in start task with try/catch RuntimeException
        val deactivateCallRe = Regex(
            """^(\s*)invoke-(?:virtual|direct) \{(p\d+|v\d+)\}, Lcom/android/server/pdb/PersistentDataBlockService;->automaticallyDeactivateFrpIfPossible\(\)Z\n(?:\s*\.line \d+\n|\s*\n)*(\s*move-result \w+\n)?""",
            RegexOption.MULTILINE,
        )
        var startPatched = false
        for (type in pdbClasses) {
            val text = ws.requireClass(type)
            val methodRe = Regex("""^\.method ([^\n]*)\n([\s\S]*?)^\.end method""", RegexOption.MULTILINE)
            for (mm in methodRe.findAll(text)) {
                val body = mm.groupValues[2]
                if (!body.contains("->automaticallyDeactivateFrpIfPossible()Z") || !body.contains("->signalInitDone()V")) continue
                val calls = deactivateCallRe.findAll(body).toList()
                if (calls.size != 1) throw PatchRefusedException("PDB start task: expected 1 automaticallyDeactivateFrpIfPossible call, found ${calls.size}")
                val locMatch = Regex("""^(\s*)\.locals (\d+)$""", RegexOption.MULTILINE).find(body)
                    ?: throw PatchRefusedException("PDB start task: no .locals")
                val n = locMatch.groupValues[2].toInt()
                val tagReg = "v$n"
                val excReg = "v${n + 1}"
                val c = calls[0]
                val ind = c.groupValues[1]
                val wrapped = "${ind}:oneos_pdb_frp_try_start\n" +
                    c.value.trimEnd('\n') + "\n" +
                    "${ind}:oneos_pdb_frp_try_end\n" +
                    "${ind}.catch Ljava/lang/RuntimeException; {:oneos_pdb_frp_try_start .. :oneos_pdb_frp_try_end} :oneos_pdb_frp_catch\n" +
                    "${ind}:oneos_pdb_frp_after\n"
                var body2 = body.substring(0, c.range.first) + wrapped + body.substring(c.range.last + 1)
                body2 = body2.replaceFirst(locMatch.value, "${locMatch.groupValues[1]}.locals ${n + 2}")
                val handler = "\n${ind}:oneos_pdb_frp_catch\n" +
                    "${ind}move-exception $excReg\n" +
                    "${ind}const-string $tagReg, \"OneOS-PDB\"\n" +
                    "${ind}invoke-static/range {$tagReg .. $excReg}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/Throwable;)I\n" +
                    "${ind}goto :oneos_pdb_frp_after\n"
                body2 = body2.trimEnd('\n') + "\n" + handler
                val updated = text.substring(0, mm.groups[2]!!.range.first) + body2 + text.substring(mm.groups[2]!!.range.last + 1)
                ws.updateClass(type, updated)
                startPatched = true
                break
            }
            if (startPatched) break
        }
        if (!startPatched) throw PatchRefusedException("guest_pdb_init_survives: PDB start task not found")
    }

    /** 11. `guest_sp_migration_tolerant.py`: catch Keystore key-import refusal during SP migration. */
    fun applySpMigrationTolerant(ws: DexJarWorkspace) {
        val lssType = "Lcom/android/server/locksettings/LockSettingsService;"
        val smali = ws.readClass(lssType) ?: return
        val sig = ".method public final migrateUserToSpWithBoundKeysLocked(I)V"
        val start = smali.indexOf(sig)
        if (start < 0) return
        val end = smali.indexOf(".end method", start)
        if (end < 0) return
        val body = smali.substring(start, end)
        val callRe = Regex(
            """^(    invoke-virtual \{(p0|v\d+), (p1|v\d+)\}, Lcom/android/server/locksettings/LockSettingsService;->initializeSyntheticPassword\(I\)Lcom/android/server/locksettings/(?:SyntheticPasswordManager\$)?SyntheticPassword;\n)(\n)?(    return-void\n)""",
            RegexOption.MULTILINE,
        )
        val hits = callRe.findAll(body).toList()
        if (hits.size != 1) return
        val locM = Regex("""^    \.locals (\d+)$""", RegexOption.MULTILINE).find(body) ?: return
        if (locM.groupValues[1].toInt() < 3) return
        val patchedBody = callRe.replaceFirstMatch(body) { mr ->
            "    :oneos_sp_try_start\n" +
                mr.groupValues[1] +
                "    :oneos_sp_try_end\n" +
                "    .catch Ljava/lang/RuntimeException; {:oneos_sp_try_start .. :oneos_sp_try_end} :oneos_sp_catch\n\n" +
                mr.groupValues[5] +
                "\n    :oneos_sp_catch\n" +
                "    move-exception v0\n" +
                "    const-string v1, \"LockSettingsService\"\n" +
                "    const-string v2, \"OneOS: no synthetic password for unsecured guest user; continuing\"\n" +
                "    invoke-static {v1, v2, v0}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I\n" +
                "    return-void\n"
        }
        ws.updateClass(lssType, smali.substring(0, start) + patchedBody + smali.substring(end))
    }

    /** 12. `guest_no_apex_installs.py`: block all state-changing `IApexService` operations on host `apexd`. */
    fun applyNoApexInstalls(ws: DexJarWorkspace) {
        val implType = "Lcom/android/server/pm/ApexManager\$ApexManagerImpl;"
        val apexd = "Landroid/apex/IApexService;"
        val pme = "Lcom/android/server/pm/PackageManagerException;"
        val returnVoid = setOf(
            "markStagedSessionReady(I)V",
            "markStagedSessionSuccessful(I)V",
            "markBootCompleted()V",
            "reserveSpaceForCompressedApex(Landroid/apex/CompressedApexInfoList;)V",
        )
        val returnFalse = setOf(
            "abortStagedSession(I)Z",
            "revertActiveSessions()Z",
            "snapshotCeData(IILjava/lang/String;)Z",
            "restoreCeData(IILjava/lang/String;)Z",
            "destroyDeSnapshots(I)Z",
            "destroyCeSnapshots(II)Z",
            "destroyCeSnapshotsNotSpecified(I[I)Z",
            "uninstallApex(Ljava/lang/String;)Z",
        )
        val throwMap = mapOf(
            "submitStagedSession(Landroid/apex/ApexSessionParams;)Landroid/apex/ApexInfoList;" to "-0x16",
            "installPackage(Ljava/io/File;Z)Landroid/apex/ApexInfo;" to "-0x6e",
        )
        val unsupported = "isApexSupported()Z"
        val allTargets = setOf(unsupported) + returnVoid + returnFalse + throwMap.keys
        val reads = setOf(
            "getActivePackages", "getAllPackages", "getActivePackage", "getSessions",
            "getStagedSessionInfo", "getStagedApexInfos", "calculateSizeForCompressedApex",
        )

        val implLines = ws.requireClass(implType).split("\n").toMutableList()
        var guardedCount = 0
        for (sig in allTargets) {
            val bounds = SmaliEdit.findMethodBounds(implLines) { it.startsWith(".method ") && it.endsWith(" $sig") } ?: continue
            val (s, e) = bounds
            val name = sig.substringBefore('(')
            val (needLocals, code) = when {
                sig == unsupported -> 1 to listOf(
                    "    # OneOS: no APEX sessions in the guest",
                    "    const/4 v0, 0x0",
                    "    return v0",
                    "",
                )
                sig in returnVoid -> 2 to listOf(
                    "    const-string v0, \"ApexManager\"",
                    "    const-string v1, \"OneOS: $name() skipped (host apexd)\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    return-void",
                    "",
                )
                sig in returnFalse -> 2 to listOf(
                    "    const-string v0, \"ApexManager\"",
                    "    const-string v1, \"OneOS: $name() skipped (host apexd)\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    const/4 v0, 0x0",
                    "    return v0",
                    "",
                )
                else -> 3 to listOf(
                    "    const-string v0, \"ApexManager\"",
                    "    const-string v1, \"OneOS: $name() refused (host apexd)\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    new-instance v0, $pme",
                    "    const/16 v1, ${throwMap.getValue(sig)}",
                    "    const-string v2, \"OneOS: APEX changes are the phone's; not from the guest\"",
                    "    invoke-direct {v0, v1, v2}, $pme-><init>(ILjava/lang/String;)V",
                    "    throw v0",
                    "",
                )
            }
            SmaliEdit.ensureMinLocals(implLines, s, e, needLocals)
            val at = SmaliEdit.firstCodeIndex(implLines, s, e)
            implLines.addAll(at, code)
            guardedCount++
        }
        if (guardedCount < 4) throw PatchRefusedException("ApexManagerImpl: expected state-changing methods, guarded $guardedCount")
        ws.updateClass(implType, implLines.joinToString("\n"))

        // Sweep any R8-inlined state-changing IApexService calls outside ApexManagerImpl (e.g. One UI 9.5)
        val apexCallRe = Regex("""^(\s*)invoke-interface(?:/range)? \{([^}]*)\}, Landroid/apex/IApexService;->(\w+)\(([^)]*)\)(\S+)\s*$""")
        for (type in ws.selectClasses(methodOwners = setOf(apexd))) {
            if (type == implType || type.startsWith("Landroid/apex/")) continue
            val ls = ws.requireClass(type).split("\n").toMutableList()
            var dirty = false
            for (i in ls.indices) {
                val m = apexCallRe.matchEntire(ls[i]) ?: continue
                val mName = m.groupValues[3]
                if (mName in reads) continue
                val ind = m.groupValues[1]
                val ret = m.groupValues[5]
                if (ret == "V") {
                    ls[i] = "$ind# OneOS: inlined IApexService.$mName dropped\n${ind}nop"
                    dirty = true
                } else if (mName == "installAndActivatePackage") {
                    val regs = m.groupValues[2].split(",").map { it.trim() }
                    if (regs.size < 2) throw PatchRefusedException("$type: unexpected installAndActivatePackage registers")
                    val j = (i + 1 until ls.size).first { ls[it].trim().isNotEmpty() }
                    ls[j] = "${ind}nop"
                    ls[i] = "${ind}new-instance ${regs[0]}, Ljava/lang/Exception;\n" +
                        "${ind}const-string ${regs[1]}, \"OneOS: APEX changes are the phone's; not from the guest\"\n" +
                        "${ind}invoke-direct {${regs[0]}, ${regs[1]}}, Ljava/lang/Exception;-><init>(Ljava/lang/String;)V\n" +
                        "${ind}throw ${regs[0]}"
                    dirty = true
                } else {
                    throw PatchRefusedException("$type: unguarded state-changing IApexService.$mName outside ApexManagerImpl")
                }
            }
            if (dirty) ws.updateClass(type, ls.joinToString("\n"))
        }
    }

    /**
     * 13. `guest_app_id_offset.py` + `guest_ksu_manager_appid.py`:
     * start guest app UIDs at 15000 (protecting One UI's keystore2 UIDs 10000..14999) while
     * preserving One UI's KernelSU manager UID (`oneos.ksu.mgr_pkg` / `oneos.ksu.mgr_appid`).
     */
    fun applyAppIdOffsetAndKsuManager(ws: DexJarWorkspace) {
        val cls = "Lcom/android/server/pm/AppIdSettingMap;"
        val wal = "Lcom/android/server/utils/WatchedArrayList;"
        val al = "Ljava/util/ArrayList;"
        val ps = "Lcom/android/server/pm/PackageSetting;"
        val sb = "Lcom/android/server/pm/SettingBase;"
        val sp = "Landroid/os/SystemProperties;"

        val lines = ws.requireClass(cls).split("\n").toMutableList()
        val hdrRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*acquireAndRegisterNewAppId\(Lcom/android/server/pm/SettingBase;\)I$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "AppIdSettingMap.acquireAndRegisterNewAppId") { hdrRe.matches(it) }
        val bodyText = lines.subList(s, e + 1).joinToString("\n")

        val isOneUiStorage = bodyText.contains("$wal->mStorage:$al")
        val isVivo = bodyText.contains("->restoreAppIds(") && bodyText.contains("->mFirstBoot:Z")

        if (isVivo) {
            // Adjust vivo's 3 extra paths (restoreAppIds >= 15000, mFirstBoot = 0, rescan from 0x1388)
            var idx = s + 1
            while (idx < e) {
                val st = lines[idx].trim()
                if (st.startsWith("if-lez ") && lines.getOrNull(idx + 2)?.contains("0x4e1f") == true) {
                    val ra = st.split(Regex("[ ,]+"))[1]
                    val nores = st.substringAfterLast(' ')
                    val rb = lines[idx + 2].trim().split(Regex("[ ,]+"))[1]
                    lines[idx] = "    const/16 $rb, 0x3a97\n    if-le $ra, $rb, $nores"
                } else if (st.contains("->mFirstBoot:Z") && st.startsWith("iget-boolean ")) {
                    val fb = st.split(Regex("[ ,]+"))[1]
                    lines[idx] = "    const/4 $fb, 0x0"
                } else if (st.startsWith("const/4 ") && st.endsWith(", 0x0") &&
                    lines.subList(maxOf(s, idx - 4), idx).any { it.contains("0x270f") }
                ) {
                    val reg = st.split(Regex("[ ,]+"))[1]
                    lines[idx] = "    const/16 $reg, 0x1388"
                }
                idx++
            }
        } else if (isOneUiStorage) {
            // One UI 9.5 rescan from 0 -> 0x1388 after 0x270f bound check
            for (idx in s + 1 until e) {
                val st = lines[idx].trim()
                if (st.startsWith("const/4 ") && st.endsWith(", 0x0") &&
                    lines.subList(maxOf(s, idx - 4), idx).any { it.contains("0x270f") }
                ) {
                    val reg = st.split(Regex("[ ,]+"))[1]
                    lines[idx] = "    const/16 $reg, 0x1388"
                }
            }
        }

        val (_, endNow) = SmaliEdit.requireMethodBounds(lines, "AppIdSettingMap.acquireAndRegisterNewAppId") { hdrRe.matches(it) }
        SmaliEdit.ensureMinLocals(lines, s, endNow, 3)
        val at = SmaliEdit.firstCodeIndex(lines, s, endNow)

        val hasRegisterExisting = lines.any {
            Regex("""^\.method (?:public |final )*registerExistingAppId\(ILcom/android/server/pm/SettingBase;Ljava/lang/Object;\)Z$""").matches(it)
        }
        val ksuBlock = if (hasRegisterExisting) {
            listOf(
                "    # OneOS: KernelSU manager keeps One UI's app id (oneos.ksu.mgr_pkg / oneos.ksu.mgr_appid)",
                "    const-string v0, \"oneos.ksu.mgr_pkg\"",
                "    invoke-static {v0}, $sp->get(Ljava/lang/String;)Ljava/lang/String;",
                "    move-result-object v0",
                "    invoke-virtual {v0}, Ljava/lang/String;->isEmpty()Z",
                "    move-result v1",
                "    if-nez v1, :oneos_ksu_mgr_done",
                "    instance-of v1, p1, $ps",
                "    if-eqz v1, :oneos_ksu_mgr_done",
                "    move-object v1, p1",
                "    check-cast v1, $ps",
                "    invoke-virtual {v1}, $ps->getPackageName()Ljava/lang/String;",
                "    move-result-object v1",
                "    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z",
                "    move-result v0",
                "    if-eqz v0, :oneos_ksu_mgr_done",
                "    const-string v0, \"oneos.ksu.mgr_appid\"",
                "    const/4 v2, 0x0",
                "    invoke-static {v0, v2}, $sp->getInt(Ljava/lang/String;I)I",
                "    move-result v0",
                "    const/16 v2, 0x2710",
                "    if-lt v0, v2, :oneos_ksu_mgr_done",
                "    const/16 v2, 0x3a98",
                "    if-ge v0, v2, :oneos_ksu_mgr_done",
                "    invoke-virtual {p0, v0, p1, v1}, $cls->registerExistingAppId(I${sb}Ljava/lang/Object;)Z",
                "    move-result v2",
                "    if-eqz v2, :oneos_ksu_mgr_done",
                "    const-string v1, \"PackageManager\"",
                "    const-string v2, \"OneOS: KernelSU manager keeps One UI's app id\"",
                "    invoke-static {v1, v2}, Landroid/util/Slog;->i(Ljava/lang/String;Ljava/lang/String;)I",
                "    return v0",
                "    :oneos_ksu_mgr_done",
            )
        } else {
            emptyList()
        }

        val offsetPrologue = if (isOneUiStorage) {
            listOf(
                "    # OneOS: guest app ids start at 15000 (index 5000)",
                "    iget v0, p0, $cls->mFirstAvailableAppId:I",
                "    const/16 v1, 0x3a98",
                "    if-ge v0, v1, :oneos_appid_first_ok",
                "    iput v1, p0, $cls->mFirstAvailableAppId:I",
                "    :oneos_appid_first_ok",
                "    iget-object v0, p0, $cls->mNonSystemSettings:$wal",
                "    iget-object v1, v0, $wal->mStorage:$al",
                "    invoke-virtual {v1}, $al->size()I",
                "    move-result v2",
                "    add-int/lit16 v2, v2, -0x1388",
                "    if-gez v2, :oneos_appid_padded",
                "    :oneos_appid_pad",
                "    iget-object v0, p0, $cls->mNonSystemSettings:$wal",
                "    iget-object v1, v0, $wal->mStorage:$al",
                "    invoke-virtual {v1}, $al->size()I",
                "    move-result v2",
                "    add-int/lit16 v2, v2, -0x1388",
                "    if-gez v2, :oneos_appid_padded",
                "    const/4 v2, 0x0",
                "    invoke-virtual {v1, v2}, $al->add(Ljava/lang/Object;)Z",
                "    invoke-virtual {v0, v2}, $wal->registerChild(Ljava/lang/Object;)V",
                "    invoke-virtual {v0, v0}, Lcom/android/server/utils/WatchableImpl;->dispatchChange(Lcom/android/server/utils/Watchable;)V",
                "    goto :oneos_appid_pad",
                "    :oneos_appid_padded",
            )
        } else {
            listOf(
                "    # OneOS: guest app ids start at 15000 (index 5000)",
                "    iget v0, p0, $cls->mFirstAvailableAppId:I",
                "    const/16 v1, 0x3a98",
                "    if-ge v0, v1, :oneos_appid_first_ok",
                "    iput v1, p0, $cls->mFirstAvailableAppId:I",
                "    :oneos_appid_first_ok",
                "    iget-object v0, p0, $cls->mNonSystemSettings:$wal",
                "    invoke-virtual {v0}, $wal->size()I",
                "    move-result v1",
                "    add-int/lit16 v1, v1, -0x1388",
                "    if-gez v1, :oneos_appid_padded",
                "    :oneos_appid_pad",
                "    iget-object v0, p0, $cls->mNonSystemSettings:$wal",
                "    invoke-virtual {v0}, $wal->size()I",
                "    move-result v1",
                "    add-int/lit16 v1, v1, -0x1388",
                "    if-gez v1, :oneos_appid_padded",
                "    const/4 v1, 0x0",
                "    invoke-virtual {v0, v1}, $wal->add(Ljava/lang/Object;)Z",
                "    goto :oneos_appid_pad",
                "    :oneos_appid_padded",
            )
        }

        lines.addAll(at, ksuBlock + offsetPrologue)
        ws.updateClass(cls, lines.joinToString("\n"))
    }

    /** 14. `guest_no_new_users.py`: block secondary users, work profiles, and Private Space (keystore2 alias safety). */
    fun applyNoNewUsers(ws: DexJarWorkspace) {
        val umsType = "Lcom/android/server/pm/UserManagerService;"
        val exc = "Landroid/os/UserManager\$CheckedUserOperationException;"
        val lines = ws.requireClass(umsType).split("\n").toMutableList()
        val hdrRe = Regex("""^\.method (?:private |public |protected |final |static |synchronized )*createUserInternalUncheckedNoTracing\(Ljava/lang/String;Ljava/lang/String;IIZ?\[Ljava/lang/String;Lcom/android/server/utils/TimingsTraceAndSlog;Ljava/lang/Object;(?:\[Ljava/lang/String;)?\)Landroid/content/pm/UserInfo;$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "UserManagerService.createUserInternalUncheckedNoTracing") { hdrRe.matches(it) }
        SmaliEdit.ensureMinLocals(lines, s, e, 3)
        val at = SmaliEdit.firstCodeIndex(lines, s, e)
        lines.addAll(
            at,
            listOf(
                "    # OneOS: no secondary users or profiles in the guest (shared keystore2 aliases)",
                "    const-string v0, \"UserManagerService\"",
                "    move-object/from16 v1, p2",
                "    invoke-static {v1}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;",
                "    move-result-object v1",
                "    const-string v2, \"OneOS: no users or profiles in the guest; refused a user of type \"",
                "    invoke-virtual {v2, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;",
                "    move-result-object v1",
                "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                "    new-instance v0, $exc",
                "    const-string v1, \"OneOS: no users or profiles in the guest\"",
                "    const/4 v2, 0x1",
                "    invoke-direct {v0, v1, v2}, $exc-><init>(Ljava/lang/String;I)V",
                "    throw v0",
                "",
            ),
        )
        ws.updateClass(umsType, lines.joinToString("\n"))
    }

    /** 15. `guest_no_wipe_secrets.py`: block `ISecretkeeper.deleteAll()`, `sys.erase_secure_element`, and vold key wipes. */
    fun applyNoWipeSecrets(ws: DexJarWorkspace) {
        val targets = listOf(
            Triple("Lcom/android/server/recoverysystem/RecoverySystemService;", "deleteSecrets()V", "deleteSecrets"),
            Triple("Lcom/android/server/recoverysystem/ExtendedWipeWithoutReboot;", "run()V", "ExtendedWipeWithoutReboot.run"),
            Triple("Lcom/android/server/locksettings/DuressWipe;", "run(Landroid/content/Context;)V", "DuressWipe.run"),
        )
        for ((type, sig, label) in targets) {
            val text = ws.readClass(type) ?: continue
            val lines = text.split("\n").toMutableList()
            val bounds = SmaliEdit.findMethodBounds(lines) {
                it.startsWith(".method ") && it.contains(" static ") && it.endsWith(" $sig")
            } ?: continue
            val (s, e) = bounds
            SmaliEdit.ensureMinLocals(lines, s, e, 2)
            val at = SmaliEdit.firstCodeIndex(lines, s, e)
            lines.addAll(
                at,
                listOf(
                    "    # OneOS: never delete host Secretkeeper / secure element / vold keys",
                    "    const-string v0, \"OneOS\"",
                    "    const-string v1, \"OneOS: $label refused in the guest\"",
                    "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
                    "    return-void",
                    "",
                ),
            )
            ws.updateClass(type, lines.joinToString("\n"))
        }
    }

    /** 16. `guest_no_update_engine.py`: prevent `StorageManagerService` from constructing `UpdateEngine` (Nothing OS 5). */
    fun applyNoUpdateEngine(ws: DexJarWorkspace) {
        val smsType = "Lcom/android/server/StorageManagerService;"
        val text = ws.readClass(smsType) ?: return
        val ue = "Landroid/os/UpdateEngine;"
        val field = "$smsType->mUpdateEngine:$ue"
        if (!text.contains("mUpdateEngine:$ue") || text.contains("oneos_no_update_engine")) return

        val gap = """(?:[ \t]*(?:#[^\n]*|\.(?:line|local|end local|restart local|prologue)[^\n]*)?\n)*"""
        val makeRe = Regex(
            """([ \t]*)new-instance ([vp]\d+), Landroid/os/UpdateEngine;\n${gap}[ \t]*invoke-direct \{\2\}, Landroid/os/UpdateEngine;-><init>\(\)V\n${gap}([ \t]*)iput-object \2, p0, ${Regex.escape(field)}\n""",
        )
        val bindRe = Regex(
            """([ \t]*)iget-object ([vp]\d+), p0, ${Regex.escape(field)}\n([\s\S]*?[ \t]*invoke-virtual \{\2, [vp]\d+, [vp]\d+\}, Landroid/os/UpdateEngine;->bind\(Landroid/os/UpdateEngineCallback;Landroid/os/Handler;\)Z\n)""",
        )
        val makeHits = makeRe.findAll(text).toList()
        val bindHits = bindRe.findAll(text).toList()
        if (makeHits.size != 1 || bindHits.size != 1) {
            throw PatchRefusedException("guest_no_update_engine: unexpected mUpdateEngine usage (${makeHits.size}, ${bindHits.size})")
        }
        var out = makeRe.replaceFirstMatch(text) { mr ->
            "${mr.groupValues[1]}const/4 ${mr.groupValues[2]}, 0x0\n${mr.groupValues[3]}iput-object ${mr.groupValues[2]}, p0, $field\n"
        }
        out = bindRe.replaceFirstMatch(out) { mr ->
            val ind = mr.groupValues[1]
            val reg = mr.groupValues[2]
            "${ind}iget-object $reg, p0, $field\n${ind}if-eqz $reg, :oneos_no_update_engine\n${mr.groupValues[3]}${ind}:oneos_no_update_engine\n"
        }
        ws.updateClass(smsType, out)
    }

    /** 17. `skip_host_apex_services.py`: skip `/apex/com.samsung.*` services in `SystemServer.startApexServices`. */
    fun applySkipHostApexServices(ws: DexJarWorkspace) {
        val ssType = "Lcom/android/server/SystemServer;"
        val lines = ws.requireClass(ssType).split("\n").toMutableList()
        val hdrRe = Regex("""^\.method (?:private |public |final )*startApexServices\(Lcom/android/server/utils/TimingsTraceAndSlog;\)V$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "SystemServer.startApexServices") { hdrRe.matches(it) }
        val callRe = Regex("""^\s*invoke-virtual \{(v\d+), (v\d+), (v\d+)\}, Lcom/android/server/SystemServiceManager;->startServiceFromJar\(Ljava/lang/String;Ljava/lang/String;\)(?:Lcom/android/server/SystemService;|V)$""")
        val callHits = (s..e).filter { callRe.matches(lines[it]) }
        if (callHits.size != 1) throw PatchRefusedException("startApexServices: expected 1 startServiceFromJar call, found ${callHits.size}")
        val idx = callHits[0]
        val cm = callRe.matchEntire(lines[idx])!!
        val mgr = cm.groupValues[1]
        val jar = cm.groupValues[3]

        fun stepCode(from: Int, step: Int): Int {
            var k = from
            while (lines[k].trim().isEmpty() || lines[k].trim().startsWith(".line")) k += step
            return k
        }

        var labelIdx = stepCode(idx - 1, -1)
        if (lines[labelIdx].trim() == "iget-object $mgr, p0, Lcom/android/server/SystemServer;->mSystemServiceManager:Lcom/android/server/SystemServiceManager;") {
            labelIdx = stepCode(labelIdx - 1, -1)
        }
        val afterIdx = stepCode(idx + 1, 1)
        val label = lines[labelIdx].trim()
        val after = lines[afterIdx].trim()
        if (!label.startsWith(":cond_") || !after.startsWith(":goto_")) {
            throw PatchRefusedException("startApexServices: unexpected branch labels ($label / $after)")
        }
        val branchRe = Regex("""^\s*if-eqz (v\d+), ${Regex.escape(label)}$""")
        val branches = (s..e).mapNotNull { branchRe.matchEntire(lines[it])?.groupValues?.get(1) }
        if (branches.size != 1 || branches[0] == jar) {
            throw PatchRefusedException("startApexServices: could not determine scratch register")
        }
        val scratch = branches[0]
        lines.addAll(
            labelIdx + 1,
            listOf(
                "    # OneOS: skip host Samsung APEX system services",
                "    const-string $scratch, \"/apex/com.samsung.\"",
                "    invoke-virtual {$jar, $scratch}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z",
                "    move-result $scratch",
                "    if-nez $scratch, $after",
            ),
        )
        ws.updateClass(ssType, lines.joinToString("\n"))
    }

    /** 18. `guest_own_idmap.py`: drop `SystemService.start/stop("idmap2d")` so guest uses its own `idmap2d`. */
    fun applyOwnIdmap(ws: DexJarWorkspace) {
        val classes = ws.classesWithPrefix("Lcom/android/server/om/IdmapDaemon")
        if (classes.isEmpty()) throw PatchRefusedException("IdmapDaemon not found")
        val callRe = Regex("""^\s*invoke-static \{[vp]\d+\}, Landroid/os/SystemService;->(start|stop)\(Ljava/lang/String;\)V\s*$""")
        var dropped = 0
        for (type in classes) {
            val lines = ws.requireClass(type).split("\n").toMutableList()
            var dirty = false
            for (i in lines.indices) {
                val m = callRe.matchEntire(lines[i]) ?: continue
                lines[i] = "    # OneOS: SystemService.${m.groupValues[1]}(idmap2d) dropped\n    nop"
                dropped++
                dirty = true
            }
            if (dirty) ws.updateClass(type, lines.joinToString("\n"))
        }
        if (dropped != 2) throw PatchRefusedException("IdmapDaemon: expected 2 SystemService start/stop calls, found $dropped")
    }

    /** 19. `guest_webview_zygote_safe.py`: log & survive a failed WebView child-zygote start. */
    fun applyWebviewZygoteSafe(ws: DexJarWorkspace) {
        val sysImplType = "Lcom/android/server/webkit/SystemImpl;"
        val lambdaType = "Lcom/android/server/webkit/WebViewUpdateServiceImpl2\$\$ExternalSyntheticLambda0;"
        val calls = setOf(
            "invoke-static {}, Landroid/webkit/WebViewZygote;->getProcess()Landroid/os/ZygoteProcess;",
            "invoke-static {}, Landroid/webkit/WebViewZygote;->getProcess()Landroid/os/IZygoteProcess;",
        )

        val sysText = ws.readClass(sysImplType)
        if (sysText != null && sysText.contains(".method public ensureZygoteStarted()V")) {
            val lines = sysText.split("\n").toMutableList()
            val (s, e) = SmaliEdit.requireMethodBounds(lines, "SystemImpl.ensureZygoteStarted") {
                it == ".method public ensureZygoteStarted()V"
            }
            val codeLines = lines.subList(s + 1, e).map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith(".line") && !it.startsWith(".locals") }
            if (codeLines.size == 2 && codeLines[0] in calls && codeLines[1] == "return-void") {
                val call = codeLines[0]
                val replacement = listOf(
                    ".method public ensureZygoteStarted()V",
                    "    .locals 2",
                    "    :oneos_webview_try_start",
                    "    $call",
                    "    :oneos_webview_try_end",
                    "    .catch Ljava/lang/RuntimeException; {:oneos_webview_try_start .. :oneos_webview_try_end} :oneos_webview_catch",
                    "    return-void",
                    "    :oneos_webview_catch",
                    "    move-exception v0",
                    "    const-string v1, \"WebViewUpdateService\"",
                    "    const-string p0, \"OneOS: WebView zygote did not start; running without it\"",
                    "    invoke-static {v1, p0, v0}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I",
                    "    return-void",
                    ".end method",
                )
                val updated = lines.subList(0, s) + replacement + lines.subList(e + 1, lines.size)
                ws.updateClass(sysImplType, updated.joinToString("\n"))
                return
            }
        }

        val lamText = ws.readClass(lambdaType)
        if (lamText != null) {
            for (call in calls) {
                if (lamText.contains(call)) {
                    val patched = lamText
                        .replace("    .locals 0", "    .locals 2")
                        .replace(
                            "    $call\n\n    return-void",
                            "    :oneos_webview_try_start\n    $call\n    :oneos_webview_try_end\n" +
                                "    .catch Ljava/lang/RuntimeException; {:oneos_webview_try_start .. :oneos_webview_try_end} :oneos_webview_catch\n" +
                                "    return-void\n" +
                                "    :oneos_webview_catch\n    move-exception v0\n" +
                                "    const-string v1, \"WebViewUpdateService\"\n" +
                                "    const-string p0, \"OneOS: WebView zygote did not start; running without it\"\n" +
                                "    invoke-static {v1, p0, v0}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I\n" +
                                "    return-void",
                        )
                    if (patched != lamText) {
                        ws.updateClass(lambdaType, patched)
                        return
                    }
                }
            }
        }
    }

    /** 20. `guest_no_native_services.py`: refuse `mIsNativeIsolated` services so they never hang on One UI's `zygote_next`. */
    fun applyNoNativeServices(ws: DexJarWorkspace) {
        val srType = "Lcom/android/server/am/ServiceRecord;"
        val srText = ws.readClass(srType) ?: return
        val field = "$srType->mIsNativeIsolated:Z"
        if (!srText.contains("mIsNativeIsolated:Z")) return

        val asType = "Lcom/android/server/am/ActiveServices;"
        val lines = ws.requireClass(asType).split("\n").toMutableList()
        val hdrRe = Regex("""^\.method .*\bbringUpServiceInnerLocked\((?:Lcom/android/server/am/psc/ServiceStateUpdate;)?Lcom/android/server/am/ServiceRecord;[^)]*\)Ljava/lang/String;$""")
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "ActiveServices.bringUpServiceInnerLocked") { hdrRe.matches(it) }
        val startRe = Regex("""^\s*invoke-virtual(/range)? \{([^}]*)\}, Lcom/android/server/am/ActivityManagerService;->startProcessLocked\(Ljava/lang/String;Landroid/content/pm/ApplicationInfo;ZILcom/android/server/am/HostingRecord;[^)]*\)Lcom/android/server/am/ProcessRecord;\s*$""")
        val calls = (s..e).filter { startRe.matches(lines[it]) }
        if (calls.size != 1) throw PatchRefusedException("bringUpServiceInnerLocked: expected 1 startProcessLocked call, found ${calls.size}")
        val callIdx = calls[0]
        val nxt = (callIdx + 1..e).first { lines[it].trim().isNotEmpty() }
        val resMatch = Regex("""^\s*move-result-object ([vp]\d+)\s*$""").matchEntire(lines[nxt])
            ?: throw PatchRefusedException("startProcessLocked not followed by move-result-object")
        val resReg = resMatch.groupValues[1]
        val srReadRe = Regex("""^\s*iget(?:-[a-z]+)? [vp]\d+, ([vp]\d+), Lcom/android/server/am/ServiceRecord;->""")
        val reads = (s until callIdx).filter { srReadRe.containsMatchIn(lines[it]) }
        if (reads.isEmpty()) throw PatchRefusedException("bringUpServiceInnerLocked: no ServiceRecord field read before startProcessLocked")
        val srReg = srReadRe.find(lines[reads.last()])!!.groupValues[1]
        val zeroOp = if (resReg.startsWith("v") && resReg.drop(1).toInt() < 16) "const/4" else "const/16"

        lines.addAll(nxt + 1, listOf("    :oneos_native_refused"))
        lines.addAll(
            callIdx,
            listOf(
                "    invoke-static/range {$srReg .. $srReg}, $asType->oneosNativeRefused($srType)Z",
                "    move-result $resReg",
                "    if-eqz $resReg, :oneos_native_start",
                "    $zeroOp $resReg, 0x0",
                "    goto :oneos_native_refused",
                "    :oneos_native_start",
            ),
        )
        val helper = """
.method private static oneosNativeRefused($srType)Z
    .locals 2
    iget-boolean v0, p0, $field
    if-eqz v0, :oneos_not_native
    invoke-static {p0}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "OneOS: not starting native-only service (zygote_next is One UI's): "
    invoke-virtual {v1, v0}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v0
    const-string v1, "ActivityManager"
    invoke-static {v1, v0}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I
    const/4 v0, 0x1
    :oneos_not_native
    return v0
.end method
"""
        ws.updateClass(asType, lines.joinToString("\n").trimEnd() + "\n" + helper)
    }

    /** 21. `guest_sched_policy_root.py`: grant real-time audio priority (`SCHED_FIFO`) to root guest `audioserver`. */
    fun applySchedPolicyRoot(ws: DexJarWorkspace) {
        val spType = "Lcom/android/server/os/SchedulingPolicyService;"
        val source = ws.readClass(spType) ?: return
        val mark = "# OneOS: uid 0 (the guest audioserver)"
        if (source.contains(mark)) return

        val uidCheckRe = Regex(
            """(    invoke-static \{\}, Landroid/os/Binder;->getCallingUid\(\)I\n(?:\n|    \.line \d+\n)*    move-result ([vp]\d+)\n(?:\n|    \.line \d+\n)*)(    const/16 ([vp]\d+), 0x3e9\n(?:\n|    \.line \d+\n)*    if-eq \2, \4, (:\w+)\n)""",
        )
        val switchRe = Regex(
            """    invoke-static \{\}, Landroid/os/Binder;->getCallingUid\(\)I\n(?:\n|    \.line \d+\n)*    move-result ([vp]\d+)\n(?:\n|    \.line \d+\n)*(    sparse-switch \1, (:\w+)\n)""",
        )

        val uidMatch = uidCheckRe.find(source)
        if (uidMatch != null) {
            val reg = uidMatch.groupValues[2]
            val label = uidMatch.groupValues[5]
            val patched = source.substring(0, uidMatch.groups[3]!!.range.first) +
                "    $mark\n    if-eqz $reg, $label\n\n" +
                source.substring(uidMatch.groups[3]!!.range.first)
            ws.updateClass(spType, patched)
            return
        }

        val swMatch = switchRe.find(source)
        if (swMatch != null) {
            val dataLabel = swMatch.groupValues[3]
            val dataRe = Regex("""(?m)^    ${Regex.escape(dataLabel)}\n    \.sparse-switch\n((?:        .*\n)+?)    \.end sparse-switch\n""")
            val dataM = dataRe.find(source)
            val radioTarget = dataM?.let { Regex("""(?m)^        0x3e9 -> (:\w+)$""").find(it.groupValues[1]) }
            if (dataM != null && radioTarget != null && !dataM.groupValues[1].contains("0x0 -> ")) {
                var patched = source.substring(0, dataM.groups[1]!!.range.first) +
                    "        0x0 -> ${radioTarget.groupValues[1]}\n" +
                    source.substring(dataM.groups[1]!!.range.first)
                patched = patched.replaceFirst(swMatch.groupValues[2], "    $mark\n${swMatch.groupValues[2]}")
                ws.updateClass(spType, patched)
                return
            }
        }
    }

    /** 22. `guest_sec_ims_signature.py`: Samsung VoLTE `com.sec.imsservice` carve-out for staged read-only `/system_ext/priv-app/OneOSSecIms`. */
    fun applySecImsSignature(ws: DexJarWorkspace) {
        val type = "Lcom/android/server/pm/PackageManagerServiceUtils;"
        val lines = ws.requireClass(type).split("\n").toMutableList()
        val staged = "/system_ext/priv-app/OneOSSecIms"
        if (lines.any { it.contains(staged) }) return

        val header = ".method public static verifySignatures(" +
            "Lcom/android/server/pm/PackageSetting;" +
            "Lcom/android/server/pm/SharedUserSetting;" +
            "Lcom/android/server/pm/PackageSetting;" +
            "Landroid/content/pm/SigningDetails;ZZZ)Z"
        val (s, e) = SmaliEdit.requireMethodBounds(lines, "PackageManagerServiceUtils.verifySignatures") { it == header }
        val (locIdx, localsCount) = SmaliEdit.getLocals(lines, s, e)
        if (localsCount + 1 + 7 - 1 > 15) {
            throw PatchRefusedException("verifySignatures has .locals $localsCount; +1 pushes parameter past v15")
        }
        val flag = "v$localsCount"

        val getNameCall = "invoke-virtual {p0}, Lcom/android/server/pm/PackageSetting;->getPackageName()Ljava/lang/String;"
        val getNameFieldRe = Regex("""^\s*iget-object (v\d+), p0, Lcom/android/server/pm/PackageSetting;->mName:Ljava/lang/String;$""")
        val gpHits = (s + 1 until e).filter { lines[it].trim() == getNameCall }
        val (afterNameIdx, nameReg) = if (gpHits.size == 1) {
            var j = gpHits[0] + 1
            while (j < e && lines[j].trim().isEmpty()) j++
            val mr = Regex("""^\s*move-result-object (v\d+)\s*$""").matchEntire(lines[j])
                ?: throw PatchRefusedException("verifySignatures: getPackageName() result not captured")
            j to mr.groupValues[1]
        } else {
            val gfHits = (s + 1 until e).filter { getNameFieldRe.matches(lines[it]) }
            if (gfHits.size != 1) throw PatchRefusedException("verifySignatures: package name load not found")
            gfHits[0] to getNameFieldRe.matchEntire(lines[gfHits[0]])!!.groupValues[1]
        }

        val msg = " has no signatures that match those in shared user "
        val msgHits = (s + 1 until e).filter { lines[it].contains(msg) }
        if (msgHits.size != 1) throw PatchRefusedException("verifySignatures: shared-user signature message found ${msgHits.size} times")
        val pmeRe = Regex("""^\s*new-instance [vp]\d+, Lcom/android/server/pm/PackageManagerException;\s*$""")
        val throwIdx = (s + 1 until msgHits[0]).lastOrNull { pmeRe.matches(lines[it]) }
            ?: throw PatchRefusedException("verifySignatures: PackageManagerException before shared-user message not found")

        val scratch = (0 until localsCount).map { "v$it" }.filter { it != nameReg }.take(2)
        if (scratch.size < 2) throw PatchRefusedException("verifySignatures: too few scratch registers")
        val (a, b) = scratch

        val carve = listOf(
            "    if-eqz $flag, :cond_oneos_secims_throw",
            "    const/4 $flag, 0x0",
            "    return $flag",
            "    :cond_oneos_secims_throw",
        )
        val stashSet = listOf(
            "    # OneOS: Samsung VoLTE com.sec.imsservice carve-out from staged read-only system_ext",
            "    const/4 $flag, 0x0",
            "    const-string $a, \"com.sec.imsservice\"",
            "    invoke-virtual {$a, $nameReg}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z",
            "    move-result $a",
            "    if-eqz $a, :cond_oneos_secims_done",
            "    invoke-virtual {p0}, Lcom/android/server/pm/PackageSetting;->getPathString()Ljava/lang/String;",
            "    move-result-object $b",
            "    if-eqz $b, :cond_oneos_secims_done",
            "    const-string $a, \"$staged\"",
            "    invoke-virtual {$b, $a}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z",
            "    move-result $a",
            "    if-nez $a, :cond_oneos_secims_staged",
            "    const-string $a, \"/system$staged\"",
            "    invoke-virtual {$b, $a}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z",
            "    move-result $a",
            "    if-eqz $a, :cond_oneos_secims_done",
            "    :cond_oneos_secims_staged",
            "    const-string $a, \"OneOS\"",
            "    const-string $b, \"verifySignatures: com.sec.imsservice kept in android.uid.system\"",
            "    invoke-static {$a, $b}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
            "    const/4 $flag, 0x1",
            "    :cond_oneos_secims_done",
        )
        lines.addAll(throwIdx, carve)
        lines.addAll(afterNameIdx + 1, stashSet)
        lines[locIdx] = "    .locals ${localsCount + 1}"
        ws.updateClass(type, lines.joinToString("\n"))
    }

    /** 23. `battery_charge_power.py`: fast-charging detection from Samsung's `charging_type` sysfs node. */
    fun applyChargePower(ws: DexJarWorkspace) {
        val bsType = "Lcom/android/server/BatteryService;"
        val helperType = "Lcom/android/server/OneOSChargePower;"
        val text = ws.readClass(bsType) ?: return
        if (text.contains("OneOSChargePower")) return
        val lines = text.split("\n").toMutableList()
        val bounds = SmaliEdit.findMethodBounds(lines) {
            it == ".method public update(Landroid/hardware/health/HealthInfo;)V"
        } ?: return
        val (s, e) = bounds
        SmaliEdit.ensureMinLocals(lines, s, e, 1)
        val at = SmaliEdit.firstCodeIndex(lines, s, e)
        lines.addAll(
            e,
            listOf(
                "    :oneos_charge_catch",
                "    move-exception v0",
                "    goto :oneos_charge_done",
            ),
        )
        lines.addAll(
            at,
            listOf(
                "    :oneos_charge_try_start",
                "    invoke-static/range {p1 .. p1}, $helperType->fill(Landroid/hardware/health/HealthInfo;)V",
                "    :oneos_charge_try_end",
                "    .catch Ljava/lang/Throwable; {:oneos_charge_try_start .. :oneos_charge_try_end} :oneos_charge_catch",
                "    :oneos_charge_done",
            ),
        )
        ws.updateClass(bsType, lines.joinToString("\n"))
        if (!ws.hasClass(helperType)) {
            ws.addClass(helperType, PatchResources.text("OneOSChargePower.smali"))
        }
    }

    /** 24. `guest_own_vold.py`: rewrite ServiceManager `"vold"` lookups to `"gvld"` when `vold_patched` is active. */
    fun applyOwnVold(ws: DexJarWorkspace, checkNoWipeCall: Boolean = true) {
        val nameRe = Regex("""^(\s*const-string(?:/jumbo)? ([vp]\d+), )"vold"\s*$""")
        val lookupRe = Regex("""^\s*invoke-static \{([vp]\d+)\}, Landroid/os/ServiceManager;->(getService|getServiceOrThrow|checkService|waitForService)\(Ljava/lang/String;\)Landroid/os/IBinder;\s*$""")
        val wipeCall = "Landroid/os/RecoverySystem;->rebootPromptAndWipeUserData("

        val candidates = ws.selectClasses(
            constStrings = setOf("vold"),
            methodOwners = if (checkNoWipeCall) setOf("Landroid/os/RecoverySystem;") else emptySet(),
        )
        var rewritten = 0
        for (type in candidates) {
            val lines = ws.requireClass(type).split("\n").toMutableList()
            var dirty = false
            for (i in lines.indices) {
                val s = lines[i].trim()
                if (s.startsWith("#")) continue
                if (checkNoWipeCall && lines[i].contains(wipeCall)) {
                    throw PatchRefusedException("guest_own_vold: $type still calls rebootPromptAndWipeUserData")
                }
                val m = nameRe.matchEntire(lines[i]) ?: continue
                val reg = m.groupValues[2]
                val nxt = lines.subList(i + 1, minOf(lines.size, i + 8)).map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith(".line") }
                val lk = nxt.firstOrNull()?.let { lookupRe.matchEntire("    $it") }
                if (lk != null && lk.groupValues[1] == reg) {
                    lines[i] = "    # OneOS: guest vold registers as gvld\n${m.groupValues[1]}\"gvld\""
                    rewritten++
                    dirty = true
                }
            }
            if (dirty) ws.updateClass(type, lines.joinToString("\n"))
        }
        if (rewritten == 0) {
            throw PatchRefusedException("guest_own_vold: expected ServiceManager vold lookups in ${ws.sourceJar.name}, found 0")
        }
    }

    /**
     * Port of `switcher/patches/guest_local_lock.py`: installs the guest-only screen lock
     * (PIN/pattern/password kept in the guest's `/data/system/oneos_guest_lock`, PBKDF2-HMAC-SHA256)
     * in front of `guest_no_gatekeeper` so nothing touches One UI's gatekeeper, weaver, or keystore.
     * Returns `true` when applied, `false` when the framework shape does not match (skipped safely).
     */
    fun applyGuestLocalLock(ws: DexJarWorkspace): Boolean {
        val lssType = "Lcom/android/server/locksettings/LockSettingsService;"
        val authType = "Lcom/android/server/locksettings/LockSettingsStrongAuth;"
        val tmsType = "Lcom/android/server/trust/TrustManagerService;"
        val preType = "Lcom/android/server/biometrics/PreAuthInfo;"
        val helperType = "Lcom/android/server/locksettings/OneOSGuestLock;"
        val cred = "Lcom/android/internal/widget/LockscreenCredential;"
        val vcr = "Lcom/android/internal/widget/VerifyCredentialResponse;"
        val builder = "Lcom/android/internal/widget/VerifyCredentialResponse\$Builder;"
        val callback = "Lcom/android/internal/widget/ICheckCredentialProgressCallback;"
        val duration = "Ljava/time/Duration;"
        val slog = "Landroid/util/Slog;"

        val lssSec = ws.findSectionOf(lssType) ?: return false
        val authSec = ws.findSectionOf(authType) ?: return false
        if (lssSec != authSec) return false
        val lssText = ws.readClass(lssType) ?: return false
        val authText = ws.readClass(authType) ?: return false
        val tmsText = ws.readClass(tmsType) ?: return false
        val preText = ws.readClass(preType) ?: return false

        val alreadyLss = lssText.contains("oneosGuestLockVerify")
        val alreadyTms = tmsText.contains("OneOS: the guest lock state is not sent to the keystore of the phone")
        val alreadyHelper = ws.hasClass(helperType)
        if (alreadyLss && alreadyTms && alreadyHelper) return false
        if (alreadyLss || alreadyTms || alreadyHelper) return false

        val authUnlock = listOf("reportSuccessfulStrongAuthUnlock", "handleScheduleStrongAuthTimeout").firstOrNull { name ->
            val m = Regex("""^\.method (?:[a-z-]+ )*${Regex.escape(name)}\(I\)V$""", RegexOption.MULTILINE).find(authText)
            m != null && !m.value.contains(" private ") && !m.value.contains(" static ")
        } ?: return false

        val lssLines = lssText.split("\n").toMutableList()
        if (!lssLines.any { Regex("""^\.field (?:[a-z]+ )*mStrongAuth:${Regex.escape(authType)}$""").matches(it) }) {
            return false
        }

        fun findMethod(lines: List<String>, name: String, desc: String): Triple<Int, Int, Int>? {
            val head = Regex("""^\.method (?:[a-z-]+ )*${Regex.escape(name + desc)}$""")
            val hits = lines.indices.filter { head.matches(lines[it]) }
            if (hits.size != 1) return null
            val i = hits[0]
            if (lines[i].contains(" static ")) return null
            val end = (i until lines.size).firstOrNull { lines[it] == ".end method" } ?: return null
            val lm = Regex("""^\s*\.locals (\d+)$""").matchEntire(lines.getOrNull(i + 1).orEmpty()) ?: return null
            return Triple(i, end, lm.groupValues[1].toInt())
        }

        fun entryIndex(lines: List<String>, start: Int): Int {
            var j = start + 2
            while (j < lines.size) {
                val s = lines[j].trim()
                when {
                    s.startsWith(".param") -> j++
                    s.startsWith(".annotation") -> {
                        while (j < lines.size && lines[j].trim() != ".end annotation") j++
                        j++
                    }
                    s.isEmpty() || s == ".end param" -> j++
                    else -> return j
                }
            }
            return start + 2
        }

        fun codeLines(lines: List<String>, first: Int, last: Int): List<Pair<Int, String>> =
            (first + 1 until last).mapNotNull { k ->
                val s = lines[k].trim()
                if (s.isNotEmpty() && s[0] !in ".:#") k to s else null
            }

        fun invokeKind(header: String): String = if (header.contains(" private ")) "invoke-direct" else "invoke-virtual"

        val setM = findMethod(lssLines, "setLockCredentialInternal", "(${cred}${cred}IZ)Z")
            ?: findMethod(lssLines, "setLockCredentialInternal", "(${cred}${cred}IZZI)Z")
            ?: return false
        val verM = findMethod(lssLines, "doVerifyCredential", "(${cred}I${callback}I)${vcr}") ?: return false
        val typeM = findMethod(lssLines, "getCredentialType", "(I)I") ?: return false
        val gkM = findMethod(lssLines, "verifyGatekeeperPasswordHandle", "(JJI)${vcr}") ?: return false
        val frpM = findMethod(lssLines, "enforceFrpNotActive", "()V") ?: return false
        val invM = findMethod(lssLines, "invalidateCredentialTypeCaches", "(I)V") ?: return false
        val reqM = findMethod(lssLines, "requireStrongAuth", "(II)V") ?: return false
        if (lssLines[reqM.first].contains(" private ")) return false

        val lisM = findMethod(lssLines, "notifyLockSettingsStateListeners", "(ZI)V")
        val lisName: String
        val lisKind: String
        val addListenersCopy: Boolean
        if (lisM != null) {
            lisName = "notifyLockSettingsStateListeners"
            lisKind = invokeKind(lssLines[lisM.first])
            addListenersCopy = false
        } else {
            if (!lssText.contains("mLockSettingsStateListeners:Ljava/util/concurrent/CopyOnWriteArrayList;") ||
                !lssText.contains("LockSettingsStateListener;->onAuthenticationSucceeded(I)V")
            ) return false
            lisName = "oneosNotifyLockSettingsStateListeners"
            lisKind = "invoke-direct"
            addListenersCopy = true
        }

        // Verify the gatekeeper guard is right at the entry of setLockCredentialInternal.
        val setCode = codeLines(lssLines, setM.first, setM.second)
        if (setCode.size < 2 ||
            setCode[0].second != "const-string v0, \"LockSettingsService\"" ||
            !setCode[1].second.startsWith("const-string v1, \"OneOS: the screen lock is the phone")
        ) return false

        // Validate getCredentialType shape (supports AOSP, Infinity-X .locals 0 / p0, One UI 9.5).
        val tCode = codeLines(lssLines, typeM.first, typeM.second)
        val tCallRe = Regex("""invoke-(?:direct|virtual) \{p0, p1\}, ${Regex.escape(lssType)}->getCredentialTypeInternal\(I\)I""")
        if (tCode.size !in setOf(3, 4, 7) || !tCallRe.matches(tCode[tCode.size - 3].second)) return false
        val tMoveM = Regex("""move-result ([vp]\d+)""").matchEntire(tCode[tCode.size - 2].second) ?: return false
        val tReg = tMoveM.groupValues[1]
        if (tCode[tCode.size - 1].second != "return $tReg" || typeM.third > 8) return false
        if ((typeM.first until typeM.second).any { lssLines[it].contains(".catch") || lssLines[it].trim().startsWith(":") }) {
            return false
        }

        // Patch TrustManagerService.notifyKeystoreOfDeviceLockState.
        val tmsLines = tmsText.split("\n").toMutableList()
        val tmsM = findMethod(tmsLines, "notifyKeystoreOfDeviceLockState", "(IZ)V") ?: return false
        if (tmsM.third < 2) return false
        val reportsKeystore = (tmsM.first until tmsM.second).any {
            val l = tmsLines[it]
            l.contains("Landroid/security/KeyStoreAuthorization;->onDeviceLocked(") ||
                (l.contains("Landroid/security/authorization/IKeystoreAuthorization") && l.contains("->onDeviceLocked("))
        }
        if (!reportsKeystore) return false

        // Patch PreAuthInfo isDeviceSecure result.
        val preLines = preText.split("\n").toMutableList()
        val preCallRe = Regex("""\s*invoke-interface(?:/range)? \{[^}]*\}, Landroid/app/trust/ITrustManager;->isDeviceSecure\(II\)Z""")
        val preSites = preLines.indices.filter { preCallRe.matches(preLines[it]) }
        if (preSites.size != 1) return false
        var pj = preSites[0] + 1
        while (pj < preLines.size && (preLines[pj].isBlank() || preLines[pj].trim().startsWith(".line"))) pj++
        val preMoveM = Regex("""\s*move-result (v\d+)""").matchEntire(preLines.getOrNull(pj).orEmpty()) ?: return false

        // Reserve .locals 1 on Infinity-X style pass-through wrappers.
        if (setM.third < 1) lssLines[setM.first + 1] = "    .locals 1"
        if (verM.third < 1) lssLines[verM.first + 1] = "    .locals 1"

        val setHook = """
            # OneOS: the guest's own screen lock is asked first (guest_local_lock).
            invoke-direct/range {p0 .. p3}, ${lssType}->oneosGuestLockSet(${cred}${cred}I)I

            move-result v0

            if-ltz v0, :oneos_gl_guard

            if-eqz v0, :oneos_gl_refused

            const/4 v0, 0x1

            return v0

            :oneos_gl_refused
            const/4 v0, 0x0

            return v0

            :oneos_gl_guard
        """.trimIndent().split("\n").map { if (it.isBlank()) "" else "    $it" }

        val verifyHook = """
            # OneOS: with a guest screen lock set, the guest's own record answers.
            invoke-direct/range {p0 .. p3}, ${lssType}->oneosGuestLockVerify(${cred}I${callback})${vcr}

            move-result-object v0

            if-eqz v0, :oneos_gl_native

            return-object v0

            :oneos_gl_native
        """.trimIndent().split("\n").map { if (it.isBlank()) "" else "    $it" }

        val spare = "v${typeM.third}"
        val typeFront = listOf(
            "",
            "    :oneos_gl_type_start",
            "    invoke-static {p1, $tReg}, ${helperType}->credentialType(II)I",
            "    move-result $tReg",
            "    :oneos_gl_type_end",
            "    .catch Ljava/lang/Throwable; {:oneos_gl_type_start .. :oneos_gl_type_end} :oneos_gl_type_catch",
            "    :oneos_gl_type_done",
        )
        val typeBack = listOf(
            "",
            "    :oneos_gl_type_catch",
            "    move-exception $spare",
            "    goto :oneos_gl_type_done",
        )

        val frpHook = listOf(
            "    # OneOS: guest lock does not depend on host FRP secret.",
            "    return-void",
        )

        val gkHook = listOf(
            "    # OneOS: answer guest lock handle with enrollment token.",
            "    invoke-static {p1, p2, p5}, ${helperType}->hat(JI)[B",
            "    move-result-object v0",
            "    if-eqz v0, :oneos_gl_gk_native",
            "    new-instance v1, $builder",
            "    invoke-direct {v1}, ${builder}-><init>()V",
            "    invoke-virtual {v1, v0}, ${builder}->setGatekeeperHAT([B)$builder",
            "    move-result-object v1",
            "    invoke-virtual {v1}, ${builder}->build()$vcr",
            "    move-result-object v1",
            "    return-object v1",
            "    :oneos_gl_gk_native",
        )

        val invKind = invokeKind(lssLines[invM.first])
        val tail = buildList {
            add("")
            add(".method private oneosGuestLockSet(${cred}${cred}I)I")
            add("    .locals 8")
            add("    const/4 v7, -0x1")
            add("    if-nez p3, :oneos_gl_done")
            add("    if-eqz p1, :oneos_gl_done")
            add("    :oneos_gl_try_start")
            add("    const/4 v1, 0x0")
            add("    const/4 v2, 0x0")
            add("    invoke-virtual {p1}, ${cred}->isNone()Z")
            add("    move-result v0")
            add("    if-eqz v0, :oneos_gl_new")
            add("    const/4 v0, -0x1")
            add("    goto :oneos_gl_saved")
            add("    :oneos_gl_new")
            add("    invoke-virtual {p1}, ${cred}->getCredential()[B")
            add("    move-result-object v1")
            add("    invoke-virtual {p1}, ${cred}->getType()I")
            add("    move-result v0")
            add("    :oneos_gl_saved")
            add("    if-eqz p2, :oneos_gl_call")
            add("    invoke-virtual {p2}, ${cred}->isNone()Z")
            add("    move-result v3")
            add("    if-nez v3, :oneos_gl_call")
            add("    invoke-virtual {p2}, ${cred}->getCredential()[B")
            add("    move-result-object v2")
            add("    :oneos_gl_call")
            add("    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J")
            add("    move-result-wide v3")
            add("    invoke-static {}, Ljava/lang/System;->currentTimeMillis()J")
            add("    move-result-wide v5")
            add("    invoke-static/range {v0 .. v6}, ${helperType}->change(I[B[BJJ)I")
            add("    move-result v7")
            add("    :oneos_gl_try_end")
            add("    .catch Ljava/lang/Throwable; {:oneos_gl_try_start .. :oneos_gl_try_end} :oneos_gl_catch")
            add("    const/4 v0, 0x1")
            add("    if-ne v7, v0, :oneos_gl_done")
            add("    $invKind {p0, p3}, ${lssType}->invalidateCredentialTypeCaches(I)V")
            add("    const-string v0, \"LockSettingsService\"")
            add("    const-string v1, \"OneOS: guest screen lock set, changed or removed\"")
            add("    invoke-static {v0, v1}, ${slog}->i(Ljava/lang/String;Ljava/lang/String;)I")
            add("    :oneos_gl_done")
            add("    return v7")
            add("    :oneos_gl_catch")
            add("    move-exception v0")
            add("    const-string v1, \"LockSettingsService\"")
            add("    const-string v2, \"OneOS: the guest screen lock cannot be used\"")
            add("    invoke-static {v1, v2, v0}, ${slog}->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I")
            add("    const/4 v7, -0x1")
            add("    goto :oneos_gl_done")
            add(".end method")
            add("")
            add(".method private oneosGuestLockVerify(${cred}I${callback})$vcr")
            add("    .locals 8")
            add("    const/4 v7, 0x0")
            add("    if-nez p2, :oneos_gl_native")
            add("    if-eqz p1, :oneos_gl_native")
            add("    :oneos_gl_try_start")
            add("    invoke-virtual {p1}, ${cred}->isNone()Z")
            add("    move-result v0")
            add("    if-nez v0, :oneos_gl_native")
            add("    invoke-virtual {p1}, ${cred}->getCredential()[B")
            add("    move-result-object v0")
            add("    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J")
            add("    move-result-wide v1")
            add("    invoke-static {}, Ljava/lang/System;->currentTimeMillis()J")
            add("    move-result-wide v3")
            add("    invoke-static/range {v0 .. v4}, ${helperType}->verify([BJJ)J")
            add("    move-result-wide v0")
            add("    :oneos_gl_try_end")
            add("    .catch Ljava/lang/Throwable; {:oneos_gl_try_start .. :oneos_gl_try_end} :oneos_gl_catch")
            add("    const-wide/16 v2, -0x1")
            add("    cmp-long v4, v0, v2")
            add("    if-eqz v4, :oneos_gl_native")
            add("    const-wide/16 v2, 0x0")
            add("    cmp-long v4, v0, v2")
            add("    if-nez v4, :oneos_gl_failed")
            add("    if-eqz p3, :oneos_gl_matched")
            add("    :oneos_gl_cb_start")
            add("    invoke-interface {p3}, ${callback}->onCredentialVerified()V")
            add("    :oneos_gl_cb_end")
            add("    .catch Ljava/lang/Throwable; {:oneos_gl_cb_start .. :oneos_gl_cb_end} :oneos_gl_cb_catch")
            add("    :oneos_gl_matched")
            add("    iget-object v0, p0, ${lssType}->mStrongAuth:$authType")
            add("    invoke-virtual {v0, p2}, ${authType}->${authUnlock}(I)V")
            add("    const/4 v0, 0x1")
            add("    $lisKind {p0, v0, p2}, ${lssType}->${lisName}(ZI)V")
            add("    new-instance v7, $builder")
            add("    invoke-direct {v7}, ${builder}-><init>()V")
            add("    const-wide v0, 0x4f4e454f53L")
            add("    invoke-virtual {v7, v0, v1}, ${builder}->setGatekeeperPasswordHandle(J)$builder")
            add("    move-result-object v7")
            add("    invoke-virtual {v7}, ${builder}->build()$vcr")
            add("    move-result-object v7")
            add("    return-object v7")
            add("    :oneos_gl_failed")
            add("    if-lez v4, :oneos_gl_waiting")
            add("    const-wide/16 v2, 0x1")
            add("    sub-long/2addr v0, v2")
            add("    invoke-static {v0, v1}, ${duration}->ofMillis(J)$duration")
            add("    move-result-object v5")
            add("    invoke-static {v5}, ${vcr}->credIncorrect($duration)$vcr")
            add("    move-result-object v7")
            add("    goto :oneos_gl_reported")
            add("    :oneos_gl_waiting")
            add("    neg-long v0, v0")
            add("    const-wide/16 v2, 0x2")
            add("    sub-long/2addr v0, v2")
            add("    invoke-static {v0, v1}, ${duration}->ofMillis(J)$duration")
            add("    move-result-object v5")
            add("    invoke-static {v5}, ${vcr}->fromTimeout($duration)$vcr")
            add("    move-result-object v7")
            add("    :oneos_gl_reported")
            add("    const-wide/16 v2, 0x0")
            add("    cmp-long v4, v0, v2")
            add("    if-lez v4, :oneos_gl_listeners")
            add("    const/16 v4, 0x8")
            add("    invoke-virtual {p0, v4, p2}, ${lssType}->requireStrongAuth(II)V")
            add("    :oneos_gl_listeners")
            add("    const/4 v4, 0x0")
            add("    $lisKind {p0, v4, p2}, ${lssType}->${lisName}(ZI)V")
            add("    return-object v7")
            add("    :oneos_gl_native")
            add("    return-object v7")
            add("    :oneos_gl_catch")
            add("    move-exception v0")
            add("    const-string v1, \"LockSettingsService\"")
            add("    const-string v2, \"OneOS: the guest screen lock cannot be used\"")
            add("    invoke-static {v1, v2, v0}, ${slog}->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I")
            add("    goto :oneos_gl_native")
            add("    :oneos_gl_cb_catch")
            add("    move-exception v0")
            add("    goto :oneos_gl_matched")
            add(".end method")
            if (addListenersCopy) {
                add("")
                add(".method private oneosNotifyLockSettingsStateListeners(ZI)V")
                add("    .locals 2")
                add("    iget-object v0, p0, ${lssType}->mLockSettingsStateListeners:Ljava/util/concurrent/CopyOnWriteArrayList;")
                add("    invoke-virtual {v0}, Ljava/util/concurrent/CopyOnWriteArrayList;->iterator()Ljava/util/Iterator;")
                add("    move-result-object v0")
                add("    :oneos_nl_loop")
                add("    invoke-interface {v0}, Ljava/util/Iterator;->hasNext()Z")
                add("    move-result v1")
                add("    if-eqz v1, :oneos_nl_done")
                add("    invoke-interface {v0}, Ljava/util/Iterator;->next()Ljava/lang/Object;")
                add("    move-result-object v1")
                add("    check-cast v1, Lcom/android/server/locksettings/LockSettingsStateListener;")
                add("    if-eqz p1, :oneos_nl_failed")
                add("    invoke-interface {v1, p2}, Lcom/android/server/locksettings/LockSettingsStateListener;->onAuthenticationSucceeded(I)V")
                add("    goto :oneos_nl_loop")
                add("    :oneos_nl_failed")
                add("    invoke-interface {v1, p2}, Lcom/android/server/locksettings/LockSettingsStateListener;->onAuthenticationFailed(I)V")
                add("    goto :oneos_nl_loop")
                add("    :oneos_nl_done")
                add("    return-void")
                add(".end method")
            }
            add("")
        }

        // Apply LSS edits in reverse index order.
        val edits = listOf(
            Triple(entryIndex(lssLines, setM.first), entryIndex(lssLines, setM.first), setHook),
            Triple(entryIndex(lssLines, verM.first), entryIndex(lssLines, verM.first), verifyHook),
            Triple(typeM.first + 1, typeM.first + 2, listOf("    .locals ${typeM.third + 1}")),
            Triple(tCode[tCode.size - 2].first + 1, tCode[tCode.size - 2].first + 1, typeFront),
            Triple(tCode[tCode.size - 1].first + 1, tCode[tCode.size - 1].first + 1, typeBack),
            Triple(entryIndex(lssLines, frpM.first), entryIndex(lssLines, frpM.first), frpHook),
            Triple(gkM.first + 1, gkM.first + 2, listOf("    .locals ${maxOf(gkM.third, 2)}")),
            Triple(entryIndex(lssLines, gkM.first), entryIndex(lssLines, gkM.first), gkHook),
        ).sortedByDescending { it.first }
        for ((first, last, rep) in edits) {
            lssLines.subList(first, last).clear()
            lssLines.addAll(first, rep)
        }
        while (lssLines.isNotEmpty() && lssLines.last().isEmpty()) lssLines.removeAt(lssLines.lastIndex)
        lssLines.addAll(tail)

        // Apply TMS edit.
        val tmsAt = entryIndex(tmsLines, tmsM.first)
        tmsLines.addAll(
            tmsAt,
            listOf(
                "    if-eqz p2, :oneos_gl_unlocked",
                "    const-string v0, \"TrustManagerService\"",
                "    const-string v1, \"OneOS: the guest lock state is not sent to the keystore of the phone\"",
                "    invoke-static {v0, v1}, ${slog}->i(Ljava/lang/String;Ljava/lang/String;)I",
                "    return-void",
                "    :oneos_gl_unlocked",
            ),
        )

        // Apply PreAuthInfo edit.
        preLines.addAll(
            pj + 1,
            listOf(
                "",
                "    # OneOS: guest lock cannot provide a gatekeeper token for app DEVICE_CREDENTIAL prompts.",
                "    const/16 ${preMoveM.groupValues[1]}, 0x0",
            ),
        )

        val helperSmali = PatchResources.text("OneOSGuestLock.smali")
        ws.updateClass(lssType, lssLines.joinToString("\n"))
        ws.updateClass(tmsType, tmsLines.joinToString("\n"))
        ws.updateClass(preType, preLines.joinToString("\n"))
        ws.addClass(helperType, helperSmali, preferredSmaliDir = lssSec)
        return true
    }
}
