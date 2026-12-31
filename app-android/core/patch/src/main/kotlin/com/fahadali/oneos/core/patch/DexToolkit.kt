package com.fahadali.oneos.core.patch

import com.android.tools.smali.baksmali.Adaptors.ClassDefinition
import com.android.tools.smali.baksmali.BaksmaliOptions
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.ReferenceType
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import com.android.tools.smali.baksmali.formatter.BaksmaliWriter
import com.android.tools.smali.util.ExceptionWithContext
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.StringWriter
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Pure Kotlin/JVM selective DEX disassembler, Smali workspace, multi-dex overflow splitter,
 * DEX v041 container expander, and fail-closed DEX bytecode verifier.
 *
 * Verified against `com.android.tools.smali:{smali,smali-baksmali,smali-dexlib2,smali-util}:3.0.10`:
 * produces apktool-compatible Smali text (`localsDirective = true`, `sequentialLabels = true`,
 * `debugInfo = true`, `parameterRegisters = true`, `implicitReferences = false`,
 * `BaksmaliWriter(writer, null)`).
 */
class PatchRefusedException(message: String, cause: Throwable? = null) : IOException(message, cause)

class DexJarWorkspace private constructor(
    val sourceJar: File,
    private val sections: MutableList<DexSection>,
    private val wasDexContainer: Boolean,
) {
    class DexSection(
        val entryName: String,
        val smaliDirName: String,
        val opcodes: Opcodes,
        val originalBytes: ByteArray?,
        val originalClasses: LinkedHashMap<String, ClassDef>,
        val disassembled: LinkedHashMap<String, String> = linkedMapOf(),
        val modified: LinkedHashSet<String> = linkedSetOf(),
        val added: LinkedHashMap<String, String> = linkedMapOf(),
    ) {
        val isDirty: Boolean get() = modified.isNotEmpty() || added.isNotEmpty()
    }

    fun allClassTypes(): Set<String> {
        val out = linkedSetOf<String>()
        for (sec in sections) {
            out += sec.originalClasses.keys
            out += sec.added.keys
        }
        return out
    }

    fun hasClass(type: String): Boolean =
        sections.any { type in it.originalClasses || type in it.added }

    fun findSectionOf(type: String): String? =
        sections.firstOrNull { type in it.originalClasses || type in it.added }?.smaliDirName

    /** Returns the Smali text of [type] (e.g. `Lcom/android/server/SystemServer;`), disassembling on demand. */
    fun readClass(type: String): String? {
        for (sec in sections) {
            sec.added[type]?.let { return it }
            sec.disassembled[type]?.let { return it }
            val def = sec.originalClasses[type] ?: continue
            val text = disassemble(def, sec.opcodes)
            sec.disassembled[type] = text
            return text
        }
        return null
    }

    fun requireClass(type: String): String =
        readClass(type) ?: throw PatchRefusedException("Expected class $type not found in ${sourceJar.name}")

    /** Finds all classes whose descriptor starts with [prefix] (e.g. `Lcom/android/server/pdb/PersistentDataBlockService`). */
    fun classesWithPrefix(prefix: String): List<String> =
        sections.flatMap { sec ->
            (sec.originalClasses.keys + sec.added.keys).filter { it.startsWith(prefix) }
        }.distinct().sorted()

    /**
     * Fast DEX-level selector scan: returns descriptors of all classes across all DEX sections
     * whose methods/fields/annotations reference any string in [strings], method owner/name in
     * [methodOwners] / [methodNames], or field owner in [fieldOwners], without disassembling
     * the remaining 25,000+ classes.
     */
    fun selectClasses(
        typePrefixes: Set<String> = emptySet(),
        methodOwners: Set<String> = emptySet(),
        fieldOwners: Set<String> = emptySet(),
        constStrings: Set<String> = emptySet(),
        definesMethodName: Set<String> = emptySet(),
    ): List<String> {
        val matched = linkedSetOf<String>()
        for (sec in sections) {
            for ((type, def) in sec.originalClasses) {
                if (typePrefixes.any { type.startsWith(it) }) {
                    matched += type
                    continue
                }
                if (definesMethodName.isNotEmpty() && def.methods.any { it.name in definesMethodName }) {
                    matched += type
                    continue
                }
                if (methodOwners.isEmpty() && fieldOwners.isEmpty() && constStrings.isEmpty()) continue
                var hit = false
                for (m in def.methods) {
                    val impl = m.implementation ?: continue
                    for (insn in impl.instructions) {
                        val refInsn = insn as? ReferenceInstruction ?: continue
                        when (refInsn.referenceType) {
                            ReferenceType.METHOD -> {
                                val mr = refInsn.reference as MethodReference
                                if (mr.definingClass in methodOwners) {
                                    hit = true
                                    break
                                }
                            }
                            ReferenceType.FIELD -> {
                                val fr = refInsn.reference as FieldReference
                                if (fr.definingClass in fieldOwners) {
                                    hit = true
                                    break
                                }
                            }
                            ReferenceType.STRING -> {
                                val sr = refInsn.reference as StringReference
                                if (sr.string in constStrings) {
                                    hit = true
                                    break
                                }
                            }
                            ReferenceType.TYPE -> {
                                val tr = refInsn.reference as TypeReference
                                if (tr.type in methodOwners || tr.type in fieldOwners) {
                                    hit = true
                                    break
                                }
                            }
                        }
                    }
                    if (hit) break
                }
                if (hit) matched += type
            }
            for ((type, text) in sec.added) {
                if (typePrefixes.any { type.startsWith(it) } ||
                    methodOwners.any { text.contains(it) } ||
                    fieldOwners.any { text.contains(it) } ||
                    constStrings.any { text.contains("\"$it\"") }
                ) {
                    matched += type
                }
            }
        }
        return matched.toList()
    }

    /** Updates an existing class's Smali source. */
    fun updateClass(type: String, newSmali: String) {
        for (sec in sections) {
            if (type in sec.added) {
                sec.added[type] = newSmali
                return
            }
            if (type in sec.originalClasses) {
                sec.disassembled[type] = newSmali
                sec.modified += type
                return
            }
        }
        throw PatchRefusedException("Cannot update non-existent class $type in ${sourceJar.name}")
    }

    /**
     * Adds a new helper class (e.g. `Lcom/android/server/pm/OneOSInstalldProxy;`).
     * By default places it in the section with the fewest classes (or [preferredSmaliDir] if given);
     * if that section overflows 65,536 references at write time, [writePatchedJar] automatically
     * moves `OneOS*` helper classes into a dedicated trailing `classesN.dex`.
     */
    fun addClass(type: String, smaliText: String, preferredSmaliDir: String? = null) {
        if (hasClass(type)) {
            throw PatchRefusedException("Class $type already exists in ${sourceJar.name}")
        }
        val target = (preferredSmaliDir?.let { name -> sections.firstOrNull { it.smaliDirName == name } })
            ?: sections.minByOrNull { it.originalClasses.size + it.added.size }
            ?: throw PatchRefusedException("No DEX sections in ${sourceJar.name}")
        target.added[type] = smaliText
    }

    fun isDirty(): Boolean = sections.any { it.isDirty }

    /**
     * Reassembles modified/added classes, rewrites only dirty DEX sections (or all sections when
     * expanding a DEX v041 multi-section container, matching `scripts/dex-container-fix.py`),
     * verifies zero missing classes and runs [DexSafetyVerifier.verifyStructure] on every rebuilt DEX.
     */
    fun writePatchedJar(destJar: File, tempDir: File, checkForbiddenGuards: Boolean = false) {
        tempDir.mkdirs()
        // Assemble all modified + added classes per section, handling 65,536 ref overflow automatically.
        val rebuiltBytes = linkedMapOf<String, ByteArray>()

        var overflowSec: DexSection? = null
        fun getOrCreateOverflowSection(templateOpcodes: Opcodes): DexSection {
            overflowSec?.let { return it }
            val nextIdx = sections.size + 1
            val entryName = if (nextIdx == 1) "classes.dex" else "classes$nextIdx.dex"
            val smaliDir = if (nextIdx == 1) "smali" else "smali_classes$nextIdx"
            val created = DexSection(entryName, smaliDir, templateOpcodes, null, linkedMapOf())
            sections += created
            overflowSec = created
            return created
        }

        var idx = 0
        while (idx < sections.size) {
            val sec = sections[idx]
            if (!sec.isDirty && !wasDexContainer) {
                idx++
                continue
            }
            var tries = 0
            while (true) {
                tries++
                try {
                    val bytes = buildSectionBytes(sec, tempDir)
                    rebuiltBytes[sec.entryName] = bytes
                    break
                } catch (e: Exception) {
                    val isOverflow = isReferenceOverflow(e)
                    if (!isOverflow || tries > 8 || sec === overflowSec) {
                        throw PatchRefusedException(
                            "Failed assembling ${sourceJar.name}!${sec.entryName}: ${e.message}",
                            e,
                        )
                    }
                    val dest = getOrCreateOverflowSection(sec.opcodes)
                    if (sec.added.isNotEmpty()) {
                        // Move added OneOS* helper classes to the overflow dex first.
                        for ((k, v) in sec.added) dest.added[k] = v
                        sec.added.clear()
                    } else {
                        // Move an untouched package (2-3 levels deep, <= 1500 classes) to the overflow dex.
                        val moved = moveUntouchedPackage(sec, dest)
                        if (!moved) {
                            throw PatchRefusedException(
                                "${sourceJar.name}!${sec.entryName} exceeded 65,536 references and has no untouched package to split",
                                e,
                            )
                        }
                    }
                }
            }
            idx++
        }

        // Write output JAR with ZIP_STORED for all classes*.dex entries.
        val originalClassCount = sections.sumOf { it.originalClasses.size }
        ZipFile(sourceJar).use { srcZip ->
            ZipOutputStream(FileOutputStream(destJar)).use { zos ->
                for (entry in srcZip.entries()) {
                    val isDex = DEX_ENTRY_RE.matches(entry.name)
                    if (isDex && (wasDexContainer || entry.name in rebuiltBytes)) {
                        continue
                    }
                    val raw = srcZip.getInputStream(entry).use { it.readBytes() }
                    writeZipEntry(zos, entry.name, raw, stored = isDex || entry.method == ZipEntry.STORED)
                }
                if (wasDexContainer) {
                    for (sec in sections) {
                        val raw = rebuiltBytes[sec.entryName] ?: sec.originalBytes
                            ?: buildSectionBytes(sec, tempDir)
                        writeZipEntry(zos, sec.entryName, raw, stored = true)
                    }
                } else {
                    for ((entryName, raw) in rebuiltBytes) {
                        writeZipEntry(zos, entryName, raw, stored = true)
                    }
                }
            }
        }

        // Verify structural safety (0 empty try ranges, 0 orphan move-results, 0 missing classes, and guard checks).
        val verifiedClasses = DexSafetyVerifier.verifyJar(
            jarFile = destJar,
            rebuiltDexNames = if (wasDexContainer) sections.map { it.entryName }.toSet() else rebuiltBytes.keys,
            checkForbiddenGuards = checkForbiddenGuards,
        )
        if (verifiedClasses < originalClassCount) {
            throw PatchRefusedException(
                "${destJar.name}: class count dropped from $originalClassCount to $verifiedClasses",
            )
        }
    }

    private fun buildSectionBytes(sec: DexSection, tempDir: File): ByteArray {
        if (!sec.isDirty && sec.originalBytes != null) return sec.originalBytes
        val smaliSources = mutableListOf<Pair<String, String>>()
        for (type in sec.modified) {
            smaliSources += type to (sec.disassembled[type]
                ?: throw PatchRefusedException("Missing disassembled text for modified $type"))
        }
        for ((type, text) in sec.added) {
            smaliSources += type to text
        }

        val assembledDefs = linkedMapOf<String, ClassDef>()
        if (smaliSources.isNotEmpty()) {
            val smaliFiles = smaliSources.mapIndexed { i, (_, src) ->
                File(tempDir, "${sec.smaliDirName}_$i.smali").apply { writeText(src, Charsets.UTF_8) }
            }
            val tmpAssembledDex = File(tempDir, "${sec.smaliDirName}_patch.dex")
            tmpAssembledDex.delete()
            val opts = SmaliOptions().apply {
                apiLevel = sec.opcodes.api
                jobs = 1
                outputDexFile = tmpAssembledDex.absolutePath
            }
            try {
                val ok = Smali.assemble(opts, smaliFiles.map { it.absolutePath })
                if (!ok || !tmpAssembledDex.isFile) {
                    throw PatchRefusedException("Smali.assemble failed for ${sourceJar.name}!${sec.entryName}")
                }
                val patchDex = DexBackedDexFile(sec.opcodes, tmpAssembledDex.readBytes())
                for (c in patchDex.classes) {
                    assembledDefs[c.type] = c
                }
            } finally {
                smaliFiles.forEach { it.delete() }
                tmpAssembledDex.delete()
            }
        }

        val pool = DexPool(sec.opcodes)
        for ((type, origDef) in sec.originalClasses) {
            pool.internClass(assembledDefs[type] ?: origDef)
        }
        for ((type, _) in sec.added) {
            val addedDef = assembledDefs[type]
                ?: throw PatchRefusedException("Assembled DEX missing added class $type")
            pool.internClass(addedDef)
        }
        val outFile = File(tempDir, "${sec.smaliDirName}_out.dex")
        outFile.delete()
        try {
            val store = FileDataStore(outFile)
            pool.writeTo(store)
            store.close()
            return outFile.readBytes()
        } finally {
            outFile.delete()
        }
    }

    private fun moveUntouchedPackage(from: DexSection, to: DexSection): Boolean {
        val byPkg = linkedMapOf<String, MutableList<String>>()
        for (type in from.originalClasses.keys) {
            if (type in from.modified) continue
            val inner = type.removePrefix("L").substringBeforeLast('/', "")
            val parts = inner.split('/')
            if (parts.size < 2) continue
            val pkg = parts.take(minOf(3, parts.size)).joinToString("/")
            byPkg.getOrPut(pkg) { mutableListOf() } += type
        }
        val best = byPkg.entries
            .filter { (_, types) -> types.size in 1..1500 && types.none { it in from.modified } }
            .maxByOrNull { it.value.size }
            ?: return false
        for (t in best.value) {
            val def = from.originalClasses.remove(t) ?: continue
            to.originalClasses[t] = def
        }
        // Mark both sections dirty so both are written.
        if (to.originalClasses.isNotEmpty() && !to.isDirty) {
            val first = to.originalClasses.entries.first()
            to.disassembled[first.key] = disassemble(first.value, to.opcodes)
            to.modified += first.key
        }
        return true
    }

    companion object {
        private val DEX_ENTRY_RE = Regex("^classes(\\d*)\\.dex$")

        fun open(jarFile: File): DexJarWorkspace {
            val sections = mutableListOf<DexSection>()
            var wasContainer = false
            ZipFile(jarFile).use { zip ->
                val dexEntries = zip.entries().toList()
                    .filter { DEX_ENTRY_RE.matches(it.name) }
                    .sortedBy { DEX_ENTRY_RE.matchEntire(it.name)!!.groupValues[1].ifEmpty { "1" }.toInt() }
                if (dexEntries.isEmpty()) {
                    throw PatchRefusedException("${jarFile.name} contains no classes*.dex entries")
                }
                var sectionIndex = 0
                for (entry in dexEntries) {
                    val raw = zip.getInputStream(entry).use { it.readBytes() }
                    val subDexes = splitDexContainerIfNeeded(raw)
                    if (subDexes.size > 1) wasContainer = true
                    for ((subBytes, subDex) in subDexes) {
                        sectionIndex++
                        val entryName = if (sectionIndex == 1) "classes.dex" else "classes$sectionIndex.dex"
                        val smaliDir = if (sectionIndex == 1) "smali" else "smali_classes$sectionIndex"
                        val classes = linkedMapOf<String, ClassDef>()
                        for (c in subDex.classes) classes[c.type] = c
                        sections += DexSection(
                            entryName = entryName,
                            smaliDirName = smaliDir,
                            opcodes = subDex.opcodes,
                            originalBytes = if (subDexes.size == 1) subBytes else null,
                            originalClasses = classes,
                        )
                    }
                }
            }
            return DexJarWorkspace(jarFile, sections, wasContainer)
        }

        /**
         * Handles both standard DEX (`035`..`040`) and Android 17 / One UI 9.5 DEX v041 multi-dex
         * containers (multiple DEX headers concatenated inside one `classes.dex` entry).
         */
        private fun splitDexContainerIfNeeded(raw: ByteArray): List<Pair<ByteArray, DexBackedDexFile>> {
            if (raw.size < 112 || raw[0] != 'd'.code.toByte() || raw[1] != 'e'.code.toByte() ||
                raw[2] != 'x'.code.toByte() || raw[3] != '\n'.code.toByte()
            ) {
                throw PatchRefusedException("Invalid DEX header magic")
            }
            val verStr = String(raw, 4, 3, Charsets.US_ASCII)
            val ver = verStr.toIntOrNull() ?: 39
            if (ver < 41) {
                val opcodes = Opcodes.forDexVersion(ver.coerceAtMost(40))
                return listOf(raw to DexBackedDexFile(opcodes, raw))
            }
            // DEX v041 container: walk each concatenated section directly by file_size (offset 0x20),
            // because dexlib2's loadDexContainer can drop trailing sections in a v041 container.
            val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            val opcodes = Opcodes.forDexVersion(40)
            val sections = mutableListOf<Pair<ByteArray, DexBackedDexFile>>()
            var off = 0
            while (off + 112 <= raw.size) {
                if (raw[off] != 'd'.code.toByte() || raw[off + 1] != 'e'.code.toByte() ||
                    raw[off + 2] != 'x'.code.toByte() || raw[off + 3] != '\n'.code.toByte()
                ) {
                    break
                }
                val fileSize = buf.getInt(off + 32)
                if (fileSize < 112 || off + fileSize > raw.size) {
                    break
                }
                val slice = raw.copyOfRange(off, off + fileSize)
                sections += slice to DexBackedDexFile(opcodes, slice)
                val next = off + fileSize
                off = if (next % 4 == 0) next else next + (4 - next % 4)
            }
            if (sections.isNotEmpty()) {
                return sections
            }
            // Fallback to DexFileFactory if header layout was unexpected.
            val tmp = File.createTempFile("oneos_dex41_", ".dex")
            try {
                tmp.writeBytes(raw)
                val container = DexFileFactory.loadDexContainer(tmp, opcodes)
                val names = container.dexEntryNames
                if (names.isEmpty()) throw PatchRefusedException("Empty DEX v041 container")
                return names.map { name ->
                    val entry = container.getEntry(name)
                        ?: throw PatchRefusedException("Missing DEX v041 container entry $name")
                    val dex = entry.dexFile as? DexBackedDexFile
                        ?: throw PatchRefusedException("Unexpected DEX v041 entry type")
                    ByteArray(0) to dex
                }
            } finally {
                tmp.delete()
            }
        }

        private fun nullBytesPlaceholder(raw: ByteArray, count: Int): ByteArray = if (count == 1) raw else ByteArray(0)

        fun disassemble(classDef: ClassDef, opcodes: Opcodes): String {
            val opts = BaksmaliOptions().apply {
                apiLevel = opcodes.api
                localsDirective = true
                sequentialLabels = true
                debugInfo = true
                parameterRegisters = true
                implicitReferences = false
            }
            val sw = StringWriter(8192)
            BaksmaliWriter(BufferedWriter(sw), null).use { writer ->
                ClassDefinition(opts, classDef).writeTo(writer)
            }
            return sw.toString().replace("\r\n", "\n")
        }

        private fun isReferenceOverflow(t: Throwable?): Boolean {
            var cur = t
            while (cur != null) {
                val msg = cur.message.orEmpty()
                if (cur is ExceptionWithContext && (msg.contains("Unsigned short value out of range") || msg.contains("65536"))) {
                    return true
                }
                if (msg.contains("Unsigned short value out of range") || msg.contains("too many ")) {
                    return true
                }
                cur = cur.cause
            }
            return false
        }

        fun writeZipEntry(zos: ZipOutputStream, name: String, data: ByteArray, stored: Boolean) {
            val e = ZipEntry(name)
            e.time = FIXED_ZIP_TIME_MS
            if (stored) {
                e.method = ZipEntry.STORED
                e.size = data.size.toLong()
                e.compressedSize = data.size.toLong()
                val crc = CRC32()
                crc.update(data)
                e.crc = crc.value
            } else {
                e.method = ZipEntry.DEFLATED
            }
            zos.putNextEntry(e)
            zos.write(data)
            zos.closeEntry()
        }

        private const val FIXED_ZIP_TIME_MS = 1230768000000L // 2009-01-01T00:00:00Z
    }
}

/**
 * Independent post-patch DEX bytecode verifier (Kotlin port of `scripts/check-dex.py` +
 * independent forbidden-call guard sweep).
 *
 * Checks every rebuilt DEX for:
 * 1. Empty try/catch ranges (`codeUnits <= 0`), which ART rejects with `VerifyError: bad exception entry`.
 * 2. Orphan `move-result*` opcodes not immediately preceded by `invoke-*` or `filled-new-array*`,
 *    which ART rejects with `VerifyError: copyRes1 ... type=Undefined`.
 * 3. When `checkForbiddenGuards = true` (on `services_patched.jar` and OEM `*-services_patched.jar`),
 *    independently walks every method's instructions to verify that zero forbidden destructive
 *    `IVold`, `IInstalld`, `AndroidKeyStoreMaintenance`, or `IGateKeeperService` calls remain, and
 *    zero direct `IInstalld$Stub;->asInterface` calls remain outside `android/os/IInstalld*`.
 */
object DexSafetyVerifier {
    private val FORBIDDEN_VOLD = setOf(
        "createUserStorageKeys", "destroyUserStorageKeys", "setCeStorageProtection",
        "unlockCeStorage", "lockCeStorage",
        "lockKeepKeyStorage", "setKeepKeyStorageProtection", "unlockKeepKeyStorage",
        "destroyUserStorage", "prepareUserStorage", "format", "partition",
        "forgetPartition", "moveStorage", "onUserRemoved", "abortChanges",
        "startCheckpoint", "shutdown", "sdlockErase",
        "destroyKeepData", "clearKeepData", "createKeepStorage", "destroyKeepStorage",
        "prepareKeepStorage", "lockKeepStorage", "unlockKeepStorage",
        "autoLockKeepStorageDestroy", "autoLockKeepStorageLockdown", "setDualDARPolicyCmd",
    )

    private val FORBIDDEN_INSTALLD = setOf(
        "destroyUserData", "destroyAppData", "clearAppData",
        "clearAppDataWithPreservedCacheEntries", "destroyAppDataSnapshot",
        "destroyCeSnapshotsNotSpecified", "destroyPccData", "rmPackageDir",
        "cleanupInvalidPackageDirs", "moveCompleteApp", "moveAppDataPath",
        "copyAppDataPath", "migrateAppData", "restoreAppDataSnapshot",
        "onPrivateVolumeRemoved", "freeCache", "reconcileSdkData",
        "deleteKnoxFile", "copyKnoxAppData", "copyKnoxChunks",
        "setDualDARPolicyDir", "setDualDARPolicyDirRecursively", "setEviction",
    )

    private val FORBIDDEN_KEYSTORE = setOf(
        "clearNamespace", "onUserRemoved", "onUserLskfRemoved", "onUserAdded",
        "migrateKeyNamespace", "initUserSuperKeys", "deleteAllKeys",
    )

    private val FORBIDDEN_GATEKEEPER = setOf(
        "enroll", "clearSecureUserId", "reportDeviceSetupComplete",
    )

    private val MOVE_RESULT_OPCODES = setOf(
        Opcode.MOVE_RESULT,
        Opcode.MOVE_RESULT_WIDE,
        Opcode.MOVE_RESULT_OBJECT,
    )

    fun verifyJar(
        jarFile: File,
        rebuiltDexNames: Set<String>,
        checkForbiddenGuards: Boolean,
    ): Int {
        var totalClasses = 0
        val violations = mutableListOf<String>()
        ZipFile(jarFile).use { zip ->
            val dexEntries = zip.entries().toList().filter { it.name.startsWith("classes") && it.name.endsWith(".dex") }
            for (entry in dexEntries) {
                val raw = zip.getInputStream(entry).use { it.readBytes() }
                val ver = String(raw, 4, 3, Charsets.US_ASCII).toIntOrNull()?.coerceAtMost(40) ?: 39
                val dex = DexBackedDexFile(Opcodes.forDexVersion(ver), raw)
                val checkStructure = entry.name in rebuiltDexNames
                for (cls in dex.classes) {
                    totalClasses++
                    val isAidlSelf = cls.type.startsWith("Landroid/os/IVold") ||
                        cls.type.startsWith("Landroid/os/IInstalld") ||
                        cls.type.startsWith("Landroid/service/gatekeeper/IGateKeeperService") ||
                        cls.type == "Lcom/android/server/pm/OneOSInstalldProxy;" ||
                        cls.type == "Lcom/android/server/locksettings/OneOSGuestFp;"
                    if (!checkStructure && !checkForbiddenGuards) continue
                    for (method in cls.methods) {
                        val impl = method.implementation ?: continue
                        if (checkStructure) {
                            for (tb in impl.tryBlocks) {
                                if (tb.codeUnitCount <= 0) {
                                    violations += "${jarFile.name}!${entry.name}: ${cls.type}->${method.name} has empty try range @${tb.startCodeAddress}"
                                }
                            }
                        }
                        var prevProducesResult = false
                        for (insn in impl.instructions) {
                            val op = insn.opcode
                            if (checkStructure && op in MOVE_RESULT_OPCODES && !prevProducesResult) {
                                violations += "${jarFile.name}!${entry.name}: ${cls.type}->${method.name} has orphan ${op.name}"
                            }
                            prevProducesResult = op.name.startsWith("invoke-") || op.name.startsWith("filled-new-array")

                            if (checkForbiddenGuards && !isAidlSelf && insn is ReferenceInstruction && insn.referenceType == ReferenceType.METHOD) {
                                val mr = insn.reference as MethodReference
                                when (mr.definingClass) {
                                    "Landroid/os/IVold;" -> {
                                        if (mr.name in FORBIDDEN_VOLD && mr.returnType in setOf("V", "I", "Z")) {
                                            violations += "${jarFile.name}: forbidden IVold.${mr.name} remains in ${cls.type}->${method.name}"
                                        }
                                    }
                                    "Landroid/os/IInstalld;" -> {
                                        if (mr.name in FORBIDDEN_INSTALLD && mr.returnType in setOf("V", "I", "Z")) {
                                            violations += "${jarFile.name}: forbidden IInstalld.${mr.name} remains in ${cls.type}->${method.name}"
                                        }
                                    }
                                    "Landroid/os/IInstalld\$Stub;" -> {
                                        if (mr.name == "asInterface") {
                                            violations += "${jarFile.name}: unredirected IInstalld\$Stub.asInterface remains in ${cls.type}->${method.name}"
                                        }
                                    }
                                    "Landroid/security/AndroidKeyStoreMaintenance;" -> {
                                        if (mr.name in FORBIDDEN_KEYSTORE) {
                                            violations += "${jarFile.name}: forbidden AndroidKeyStoreMaintenance.${mr.name} remains in ${cls.type}->${method.name}"
                                        }
                                    }
                                    "Landroid/service/gatekeeper/IGateKeeperService;" -> {
                                        if (mr.name in FORBIDDEN_GATEKEEPER && cls.type.startsWith("Lcom/android/server/locksettings/")) {
                                            violations += "${jarFile.name}: forbidden IGateKeeperService.${mr.name} remains in ${cls.type}->${method.name}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (violations.isNotEmpty()) {
            throw PatchRefusedException(
                "DEX safety verification failed (${violations.size} issue(s)):\n" +
                    violations.take(10).joinToString("\n"),
            )
        }
        return totalClasses
    }
}

internal fun Regex.replaceFirstMatch(input: String, transform: (MatchResult) -> String): String =
    find(input)?.let { input.replaceRange(it.range, transform(it)) } ?: input
