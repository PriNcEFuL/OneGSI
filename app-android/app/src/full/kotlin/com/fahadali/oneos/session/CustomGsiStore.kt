package com.fahadali.oneos.session

import android.content.Context
import android.net.Uri
import android.util.AtomicFile
import com.fahadali.oneos.core.model.CustomGsiEntry
import com.fahadali.oneos.core.model.CustomGsiRegistry
import com.fahadali.oneos.core.model.Hashes
import com.fahadali.oneos.core.model.ImageRef
import com.fahadali.oneos.core.model.PhoneProfile
import com.fahadali.oneos.core.model.SystemFamily
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.util.Locale

/**
 * Persists user-added custom GSIs and user-supplied updates for built-in catalog GSIs in
 * `filesDir/custom-gsis.json`, keeping [CustomGsiRegistry] synchronized across app restarts.
 */
object CustomGsiStore {
    private const val FILE_NAME = "custom-gsis.json"
    private const val SCHEMA = 1
    private val lock = Any()
    private val rng = SecureRandom()

    @Volatile
    private var familyOverrides: Map<String, String> = emptyMap()

    @Volatile
    private var donorProfileOverrides: Map<String, String> = emptyMap()

    private fun file(ctx: Context) = File(ctx.applicationContext.filesDir, FILE_NAME)

    fun load(ctx: Context) = synchronized(lock) {
        val f = file(ctx)
        if (!f.isFile) {
            CustomGsiRegistry.clear()
            familyOverrides = emptyMap()
            donorProfileOverrides = emptyMap()
            return@synchronized
        }
        runCatching {
            val bytes = AtomicFile(f).openRead().use { it.readBytes() }
            val root = JSONObject(bytes.toString(Charsets.UTF_8))
            val arr = root.optJSONArray("entries") ?: JSONArray()
            val list = mutableListOf<CustomGsiEntry>()
            val overrides = linkedMapOf<String, String>()
            val donorOverrides = linkedMapOf<String, String>()
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val id = o.getString("id")
                val famName = o.optString("family", SystemFamily.LINEAGE.name)
                val family = SystemFamily.entries.firstOrNull { it.name.equals(famName, ignoreCase = true) }
                    ?: SystemFamily.LINEAGE
                val filesObj = o.optJSONObject("stagedFiles") ?: JSONObject()
                val staged = linkedMapOf<String, String>()
                val keys = filesObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    staged[k] = filesObj.getString(k)
                }
                val ov = o.optString("familyOverride", "").takeIf { it.isNotBlank() }
                if (ov != null) overrides[id] = ov
                val dpov = o.optString("donorProfileId", "").takeIf { it.isNotBlank() }
                if (dpov != null) donorOverrides[id] = dpov
                list += CustomGsiEntry(
                    id = id,
                    setId = o.getString("setId"),
                    updatesBuiltIn = o.optBoolean("updatesBuiltIn", false),
                    name = o.getString("name"),
                    variant = o.optString("variant", "").takeIf { it.isNotBlank() },
                    shortName = o.optString("shortName", o.getString("name")),
                    label = o.optString("label", o.getString("name")),
                    blurb = o.optString("blurb", ""),
                    family = family,
                    sdk = o.optInt("sdk", 37),
                    buildId = o.optString("buildId", "Custom"),
                    sourceUri = o.optString("sourceUri", ""),
                    sourceName = o.optString("sourceName", ""),
                    sourceBytes = o.optLong("sourceBytes", 0L),
                    rawBytes = o.optLong("rawBytes", 0L),
                    rawSha256 = o.optString("rawSha256", ""),
                    googleServices = o.optBoolean("googleServices", false),
                    presentsGms = o.optBoolean("presentsGms", false),
                    preferredDonorSetId = o.optString("preferredDonorSetId", "").takeIf { it.isNotBlank() },
                    a17OnA16Ready = o.optBoolean("a17OnA16Ready", false),
                    stagedFiles = staged,
                    stagedFilesBytes = o.optLong("stagedFilesBytes", 650_000_000L),
                    addedAtEpochSec = o.optLong("addedAtEpochSec", 0L),
                )
            }
            familyOverrides = overrides
            donorProfileOverrides = donorOverrides
            CustomGsiRegistry.replaceAll(list)
        }.onFailure {
            CustomGsiRegistry.clear()
            familyOverrides = emptyMap()
            donorProfileOverrides = emptyMap()
        }
    }

    private fun saveLocked(
        ctx: Context,
        entries: List<CustomGsiEntry>,
        overrides: Map<String, String>,
        donorOverrides: Map<String, String> = donorProfileOverrides,
    ) {
        val arr = JSONArray()
        for (e in entries) {
            val filesObj = JSONObject()
            for ((k, v) in e.stagedFiles) filesObj.put(k, v)
            arr.put(
                JSONObject().apply {
                    put("id", e.id)
                    put("setId", e.setId)
                    put("updatesBuiltIn", e.updatesBuiltIn)
                    put("name", e.name)
                    e.variant?.let { put("variant", it) }
                    put("shortName", e.shortName)
                    put("label", e.label)
                    put("blurb", e.blurb)
                    put("family", e.family.name)
                    put("sdk", e.sdk)
                    put("buildId", e.buildId)
                    put("sourceUri", e.sourceUri)
                    put("sourceName", e.sourceName)
                    put("sourceBytes", e.sourceBytes)
                    put("rawBytes", e.rawBytes)
                    put("rawSha256", e.rawSha256)
                    put("googleServices", e.googleServices)
                    put("presentsGms", e.presentsGms)
                    e.preferredDonorSetId?.let { put("preferredDonorSetId", it) }
                    put("a17OnA16Ready", e.a17OnA16Ready)
                    put("stagedFiles", filesObj)
                    put("stagedFilesBytes", e.stagedFilesBytes)
                    put("addedAtEpochSec", e.addedAtEpochSec)
                    overrides[e.id]?.let { put("familyOverride", it) }
                    donorOverrides[e.id]?.let { put("donorProfileId", it) }
                },
            )
        }
        val root = JSONObject().apply {
            put("schema", SCHEMA)
            put("entries", arr)
        }
        val bytes = root.toString(2).toByteArray(Charsets.UTF_8)
        val af = AtomicFile(file(ctx))
        val out = af.startWrite()
        try {
            out.write(bytes)
            af.finishWrite(out)
        } catch (t: Throwable) {
            af.failWrite(out)
            throw t
        }
        familyOverrides = overrides.toMap()
        donorProfileOverrides = donorOverrides.toMap()
        CustomGsiRegistry.replaceAll(entries)
    }

    fun familyOverride(id: String): String? = familyOverrides[id]

    fun donorProfileOverride(id: String): String? = donorProfileOverrides[id]

    fun addCustomGsi(
        ctx: Context,
        uri: Uri,
        fileName: String?,
        sizeBytes: Long?,
        customTitle: String?,
        familyOverride: SystemFamily?,
        profile: PhoneProfile?,
        donorProfileId: String? = null,
    ): CustomGsiEntry = synchronized(lock) {
        val safeName = fileName?.takeIf { it.isNotBlank() } ?: "custom-gsi.img"
        val slug = randomHex8()
        val guessedFamily = familyOverride ?: guessFamilyFromName(safeName)
        // Always <= 25 chars so RootScript.ID (<= 32 chars) always accepts it.
        val id = "${CustomGsiRegistry.imageIdPrefix(guessedFamily)}-custom-$slug"
        val setId = "custom-$slug"
        val title = customTitle?.trim()?.takeIf { it.isNotBlank() } ?: cleanDisplayName(safeName)
        val donor = CustomGsiRegistry.selectDonorSet(profile, guessedFamily, 37)
        val entry = CustomGsiEntry(
            id = id,
            setId = setId,
            updatesBuiltIn = false,
            name = title,
            variant = "Custom GSI",
            shortName = title,
            label = "$title ($safeName)",
            blurb = "Custom GSI imported and patched on-device with OneOS safety guards and ${profile?.label ?: "device"} fixes.",
            family = guessedFamily,
            sdk = 37,
            buildId = "Custom",
            sourceUri = uri.toString(),
            sourceName = safeName,
            sourceBytes = sizeBytes ?: 0L,
            rawBytes = 0L,
            rawSha256 = "",
            googleServices = guessedFamily != SystemFamily.LINEAGE,
            presentsGms = false,
            preferredDonorSetId = donor.id,
            a17OnA16Ready = false,
            stagedFiles = emptyMap(),
            stagedFilesBytes = 650_000_000L,
            addedAtEpochSec = System.currentTimeMillis() / 1000L,
        )
        val next = CustomGsiRegistry.allEntries() + entry
        val ov = familyOverrides.toMutableMap()
        if (familyOverride != null) ov[id] = familyOverride.name.lowercase(Locale.ROOT)
        val dov = donorProfileOverrides.toMutableMap()
        if (donorProfileId != null) dov[id] = donorProfileId else dov.remove(id)
        saveLocked(ctx, next, ov, dov)
        SessionPrefs.setPicked(ctx, uri, safeName, sizeBytes)
        SessionPrefs.setSource(ctx, SessionPrefs.Source.GZ)
        entry
    }

    fun setBuiltInGsiUpdate(
        ctx: Context,
        builtIn: ImageRef,
        uri: Uri,
        fileName: String?,
        sizeBytes: Long?,
        profile: PhoneProfile?,
        donorProfileId: String? = null,
    ): CustomGsiEntry = synchronized(lock) {
        val safeName = fileName?.takeIf { it.isNotBlank() } ?: "${builtIn.id}-update.img"
        val shortHash = Hashes.sha256(builtIn.id.toByteArray(Charsets.UTF_8)).take(8)
        // Always 17 chars ("custom-u-" + 8 hex), guaranteed <= RootScript.ID (32 chars).
        val setId = "custom-u-$shortHash"
        val donor = CustomGsiRegistry.selectDonorSet(
            profile = profile,
            family = builtIn.family,
            guestSdk = builtIn.sdk,
            existingBuiltInImageId = builtIn.id,
        )
        val existing = CustomGsiRegistry.byImageId(builtIn.id)
        val entry = CustomGsiEntry(
            id = builtIn.id,
            setId = setId,
            updatesBuiltIn = true,
            name = builtIn.name,
            variant = "Updated · $safeName",
            shortName = builtIn.shortName,
            label = "${builtIn.name} ($safeName)",
            blurb = "User-supplied update for ${builtIn.name}, patched on-device with OneOS safety guards and device fixes.",
            family = builtIn.family,
            sdk = builtIn.sdk,
            buildId = "Updated",
            sourceUri = uri.toString(),
            sourceName = safeName,
            sourceBytes = sizeBytes ?: 0L,
            rawBytes = 0L,
            rawSha256 = "",
            googleServices = builtIn.googleServices,
            presentsGms = builtIn.presentsGms,
            preferredDonorSetId = donor.id,
            a17OnA16Ready = existing?.a17OnA16Ready ?: false,
            stagedFiles = emptyMap(),
            stagedFilesBytes = 650_000_000L,
            addedAtEpochSec = System.currentTimeMillis() / 1000L,
        )
        val next = CustomGsiRegistry.allEntries().filterNot { it.id == builtIn.id } + entry
        val ov = familyOverrides.toMutableMap().apply { put(builtIn.id, builtIn.family.name.lowercase(Locale.ROOT)) }
        val dov = donorProfileOverrides.toMutableMap()
        if (donorProfileId != null) dov[builtIn.id] = donorProfileId else dov.remove(builtIn.id)
        saveLocked(ctx, next, ov, dov)
        SessionPrefs.setPicked(ctx, uri, safeName, sizeBytes)
        SessionPrefs.setSource(ctx, SessionPrefs.Source.GZ)
        entry
    }

    fun updateCustomGsiFile(
        ctx: Context,
        entryId: String,
        uri: Uri,
        fileName: String?,
        sizeBytes: Long?,
        donorProfileId: String? = null,
    ): CustomGsiEntry? = synchronized(lock) {
        val old = CustomGsiRegistry.byImageId(entryId) ?: return@synchronized null
        val safeName = fileName?.takeIf { it.isNotBlank() } ?: old.sourceName
        val updated = old.copy(
            sourceUri = uri.toString(),
            sourceName = safeName,
            sourceBytes = sizeBytes ?: old.sourceBytes,
            rawBytes = 0L,
            rawSha256 = "",
            variant = if (old.updatesBuiltIn) "Updated · $safeName" else "Custom GSI · $safeName",
            label = "${old.name} ($safeName)",
            stagedFiles = emptyMap(),
            addedAtEpochSec = System.currentTimeMillis() / 1000L,
        )
        val next = CustomGsiRegistry.allEntries().map { if (it.id == entryId) updated else it }
        val dov = donorProfileOverrides.toMutableMap()
        if (donorProfileId != null) dov[entryId] = donorProfileId else dov.remove(entryId)
        saveLocked(ctx, next, familyOverrides, dov)
        SessionPrefs.setPicked(ctx, uri, safeName, sizeBytes)
        SessionPrefs.setSource(ctx, SessionPrefs.Source.GZ)
        updated
    }

    fun resetBuiltInGsiUpdate(ctx: Context, builtInImageId: String) = synchronized(lock) {
        val next = CustomGsiRegistry.allEntries().filterNot { it.id == builtInImageId && it.updatesBuiltIn }
        val ov = familyOverrides.toMutableMap().apply { remove(builtInImageId) }
        val dov = donorProfileOverrides.toMutableMap().apply { remove(builtInImageId) }
        saveLocked(ctx, next, ov, dov)
    }

    fun removeCustomGsi(ctx: Context, customImageId: String) = synchronized(lock) {
        val next = CustomGsiRegistry.allEntries().filterNot { it.id == customImageId && !it.updatesBuiltIn }
        val ov = familyOverrides.toMutableMap().apply { remove(customImageId) }
        val dov = donorProfileOverrides.toMutableMap().apply { remove(customImageId) }
        saveLocked(ctx, next, ov, dov)
    }

    fun recordPreparedResult(
        ctx: Context,
        entryId: String,
        rawBytes: Long,
        rawSha256: String,
        sdk: Int,
        buildId: String,
        detectedName: String,
        family: SystemFamily,
        googleServices: Boolean,
        presentsGms: Boolean,
        a17OnA16Ready: Boolean,
        preferredDonorSetId: String,
        stagedFiles: Map<String, String>,
        stagedFilesBytes: Long,
    ): CustomGsiEntry = synchronized(lock) {
        val old = CustomGsiRegistry.byImageId(entryId)
            ?: error("CustomGsiStore: entry $entryId not found")
        val updated = old.copy(
            rawBytes = rawBytes,
            rawSha256 = rawSha256,
            sdk = sdk,
            buildId = buildId.ifBlank { old.buildId },
            name = if (old.updatesBuiltIn || old.name.isNotBlank()) old.name else detectedName,
            family = family,
            googleServices = googleServices,
            presentsGms = presentsGms,
            a17OnA16Ready = a17OnA16Ready,
            preferredDonorSetId = preferredDonorSetId,
            stagedFiles = stagedFiles.toMap(),
            stagedFilesBytes = stagedFilesBytes.coerceAtLeast(350_000_000L),
        )
        val next = CustomGsiRegistry.allEntries().map { if (it.id == entryId) updated else it }
        val dov = donorProfileOverrides.toMutableMap()
        if (donorProfileId != null) dov[entryId] = donorProfileId else dov.remove(entryId)
        saveLocked(ctx, next, familyOverrides, dov)
        updated
    }

    fun cleanDisplayName(fileName: String): String {
        val base = fileName
            .removeSuffix(".zip")
            .removeSuffix(".gz")
            .removeSuffix(".xz")
            .removeSuffix(".img")
            .replace(Regex("[_-]+"), " ")
            .trim()
        return base.take(36).ifBlank { "Custom GSI" }
    }

    fun guessFamilyFromName(fileName: String): SystemFamily {
        val lower = fileName.lowercase(Locale.ROOT)
        return when {
            "coloros" in lower -> SystemFamily.COLOROS
            "oxygen" in lower -> SystemFamily.OXYGENOS
            "hyperos" in lower || "miui" in lower -> SystemFamily.HYPEROS
            "originos" in lower || "vivo" in lower -> SystemFamily.ORIGINOS
            "nothing" in lower -> SystemFamily.NOTHING
            "oneui" in lower -> SystemFamily.ONEUI
            "helloui" in lower || "moto" in lower -> SystemFamily.MOTOROLA
            "infinity" in lower -> SystemFamily.INFINITYX
            "pixelos" in lower -> SystemFamily.PIXELOS
            "evox" in lower || "evolution" in lower || "pixel" in lower -> SystemFamily.PIXEL
            else -> SystemFamily.LINEAGE
        }
    }

    private fun randomHex8(): String {
        val b = ByteArray(4)
        rng.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }
}
