package com.fahadali.oneos.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContract
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import com.fahadali.oneos.R
import com.fahadali.oneos.core.model.CustomGsiRegistry
import com.fahadali.oneos.core.model.ImageRef
import com.fahadali.oneos.core.model.PhoneProfile
import com.fahadali.oneos.core.model.Profiles
import com.fahadali.oneos.core.model.SystemFamily
import com.fahadali.oneos.core.model.Units
import com.fahadali.oneos.core.root.RootScript
import com.fahadali.oneos.session.CustomGsiStore
import com.fahadali.oneos.session.PrepareJob
import com.fahadali.oneos.session.SessionPrefs

/**
 * UI helpers and dialogs for adding user-supplied custom GSIs and updating existing GSIs
 * in place with on-device OneOS safety patching and per-device hardware fixes.
 *
 * Kept separate from neutral catalog screens (`SystemsActivity`, `EnvironmentActivity`)
 * so OS family labels stay out of `StringsNeutral*Test`-guarded files.
 */
internal object CustomGsiDialogs {

    data class PickedFileInfo(val uri: Uri, val name: String, val sizeBytes: Long?)

    class OpenGsiDocument : ActivityResultContract<Unit, Uri?>() {
        override fun createIntent(context: Context, input: Unit): Intent =
            Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    arrayOf(
                        "application/octet-stream",
                        "application/gzip",
                        "application/x-gzip",
                        "application/x-xz",
                        "application/zip",
                        "*/*",
                    ),
                )

        override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
            if (resultCode == Activity.RESULT_OK) intent?.data else null
    }

    fun queryPickedFile(ctx: Context, uri: Uri): PickedFileInfo {
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        var name: String? = null
        var size: Long? = null
        runCatching {
            ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    name = c.getString(0)
                    size = if (c.isNull(1)) null else c.getLong(1)
                }
            }
        }
        val finalName = name?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "custom-gsi.img"
        return PickedFileInfo(uri, finalName, size)
    }

    private fun familyDisplayLabel(family: SystemFamily): String = when (family) {
        SystemFamily.LINEAGE -> "LineageOS / Vanilla AOSP"
        SystemFamily.PIXEL -> "Pixel / Evolution X / GApps GSI"
        SystemFamily.PIXELOS -> "PixelOS"
        SystemFamily.INFINITYX -> "Infinity-X"
        SystemFamily.COLOROS -> "ColorOS"
        SystemFamily.OXYGENOS -> "OxygenOS"
        SystemFamily.HYPEROS -> "HyperOS"
        SystemFamily.ORIGINOS -> "OriginOS"
        SystemFamily.NOTHING -> "Nothing OS"
        SystemFamily.ONEUI -> "One UI"
        SystemFamily.MOTOROLA -> "Hello UI"
    }

    fun showAddCustomGsiDialog(
        activity: FragmentActivity,
        file: PickedFileInfo,
        profile: PhoneProfile?,
        onChanged: () -> Unit,
    ) {
        val density = activity.resources.displayMetrics.density
        val pad = (20 * density).toInt()
        val gap = (10 * density).toInt()

        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, gap, pad, 0)
        }

        val fileText = TextView(activity).apply {
            text = activity.getString(
                R.string.custom_gsi_file_info,
                file.name,
                file.sizeBytes?.takeIf { it > 0 }?.let(Units::bytes) ?: "Size read on unpack",
            )
            setTextAppearance(R.style.OneOS_Text_Body)
        }
        container.addView(fileText)

        val formatsNote = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_supported_formats)
            setTextAppearance(R.style.OneOS_Text_Caption)
            setPadding(0, (4 * density).toInt(), 0, gap)
        }
        container.addView(formatsNote)

        val nameLabel = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_name_label)
            setTextAppearance(R.style.OneOS_Text_Caption)
        }
        container.addView(nameLabel)

        val nameInput = EditText(activity).apply {
            hint = activity.getString(R.string.custom_gsi_name_hint)
            setText(CustomGsiStore.cleanDisplayName(file.name))
            isSingleLine = true
        }
        container.addView(nameInput)

        val famLabel = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_family_label)
            setTextAppearance(R.style.OneOS_Text_Caption)
            setPadding(0, gap, 0, (4 * density).toInt())
        }
        container.addView(famLabel)

        val families = SystemFamily.entries
        val labels = listOf(activity.getString(R.string.custom_gsi_family_auto)) + families.map(::familyDisplayLabel)
        val spinner = Spinner(activity).apply {
            adapter = ArrayAdapter(activity, android.R.layout.simple_spinner_dropdown_item, labels)
        }
        container.addView(spinner)

        val deviceLabel = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_device_label)
            setTextAppearance(R.style.OneOS_Text_Caption)
            setPadding(0, gap, 0, (4 * density).toInt())
        }
        container.addView(deviceLabel)

        val allProfiles = Profiles.BUILT_IN.filter { it.enabled }.sortedBy { it.label }
        val autoLabel = profile?.let { activity.getString(R.string.custom_gsi_device_auto, it.label) }
            ?: activity.getString(R.string.custom_gsi_device_auto_unknown)
        val deviceLabels = listOf(autoLabel) + allProfiles.map { "${it.label} (${it.modelPrefix}, ${it.socModel})" }
        val deviceSpinner = Spinner(activity).apply {
            adapter = ArrayAdapter(activity, android.R.layout.simple_spinner_dropdown_item, deviceLabels)
        }
        container.addView(deviceSpinner)

        AlertDialog.Builder(activity)
            .setTitle(R.string.custom_gsi_add_title)
            .setView(container)
            .setPositiveButton(R.string.custom_gsi_set_up_now) { _, _ ->
                val title = nameInput.text?.toString()?.trim()?.takeIf { it.isNotBlank() }
                val famIdx = spinner.selectedItemPosition
                val famOverride = if (famIdx > 0) families[famIdx - 1] else null
                val devIdx = deviceSpinner.selectedItemPosition
                val donorProfile = if (devIdx > 0) allProfiles[devIdx - 1] else profile
                val entry = CustomGsiStore.addCustomGsi(
                    ctx = activity,
                    uri = file.uri,
                    fileName = file.name,
                    sizeBytes = file.sizeBytes,
                    customTitle = title,
                    familyOverride = famOverride,
                    profile = donorProfile,
                    donorProfileId = if (devIdx > 0) allProfiles[devIdx - 1].id else null,
                )
                onChanged()
                PrepareJob.start(activity, PrepareJob.Plan(source = SessionPrefs.Source.GZ, targetCustomImageId = entry.id))
                if (PrepareJob.state.busy) {
                    activity.startActivity(
                        Intent(activity, SetupProgressActivity::class.java)
                            .putExtra(SetupProgressActivity.EXTRA_IMAGE, entry.id),
                    )
                }
            }
            .setNeutralButton(R.string.custom_gsi_save_only) { _, _ ->
                val title = nameInput.text?.toString()?.trim()?.takeIf { it.isNotBlank() }
                val famIdx = spinner.selectedItemPosition
                val famOverride = if (famIdx > 0) families[famIdx - 1] else null
                val devIdx = deviceSpinner.selectedItemPosition
                val donorProfile = if (devIdx > 0) allProfiles[devIdx - 1] else profile
                val entry = CustomGsiStore.addCustomGsi(
                    ctx = activity,
                    uri = file.uri,
                    fileName = file.name,
                    sizeBytes = file.sizeBytes,
                    customTitle = title,
                    familyOverride = famOverride,
                    profile = donorProfile,
                    donorProfileId = if (devIdx > 0) allProfiles[devIdx - 1].id else null,
                )
                onChanged()
                Toast.makeText(activity, activity.getString(R.string.custom_gsi_added_toast, entry.name), Toast.LENGTH_LONG).show()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    fun confirmAndStartGsiUpdate(
        activity: FragmentActivity,
        targetImage: ImageRef,
        file: PickedFileInfo,
        profile: PhoneProfile?,
        isCurrentlyStaged: Boolean,
        onChanged: () -> Unit,
    ) {
        val existing = CustomGsiRegistry.byImageId(targetImage.id)
        val msg = if (isCurrentlyStaged) {
            activity.getString(R.string.custom_gsi_update_confirm_keep, file.name)
        } else {
            activity.getString(R.string.custom_gsi_update_confirm_new, file.name, targetImage.name)
        }
        val density = activity.resources.displayMetrics.density
        val pad = (20 * density).toInt()
        val gap = (10 * density).toInt()
        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, gap, pad, 0)
        }
        val msgView = TextView(activity).apply {
            text = msg
            setTextAppearance(R.style.OneOS_Text_Body)
        }
        container.addView(msgView)
        val deviceLabel = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_device_label)
            setTextAppearance(R.style.OneOS_Text_Caption)
            setPadding(0, gap, 0, (4 * density).toInt())
        }
        container.addView(deviceLabel)
        val allProfiles = Profiles.BUILT_IN.filter { it.enabled }.sortedBy { it.label }
        val autoLabel = profile?.let { activity.getString(R.string.custom_gsi_device_auto, it.label) }
            ?: activity.getString(R.string.custom_gsi_device_auto_unknown)
        val deviceLabels = listOf(autoLabel) + allProfiles.map { "${it.label} (${it.modelPrefix}, ${it.socModel})" }
        val deviceSpinner = Spinner(activity).apply {
            adapter = ArrayAdapter(activity, android.R.layout.simple_spinner_dropdown_item, deviceLabels)
            val savedId = existing?.let { CustomGsiStore.donorProfileOverride(it.id) }
            val savedIdx = savedId?.let { id -> allProfiles.indexOfFirst { it.id == id } } ?: -1
            if (savedIdx >= 0) setSelection(savedIdx + 1)
        }
        container.addView(deviceSpinner)
        AlertDialog.Builder(activity)
            .setTitle(activity.getString(R.string.custom_gsi_update_confirm_title, targetImage.name))
            .setView(container)
            .setPositiveButton(R.string.custom_gsi_update_now) { _, _ ->
                val devIdx = deviceSpinner.selectedItemPosition
                val chosenId = if (devIdx > 0) allProfiles[devIdx - 1].id else null
                val chosenProfile = if (devIdx > 0) allProfiles[devIdx - 1] else profile
                val entry = if (existing != null && !existing.updatesBuiltIn) {
                    CustomGsiStore.updateCustomGsiFile(activity, existing.id, file.uri, file.name, file.sizeBytes, donorProfileId = chosenId)
                } else {
                    CustomGsiStore.setBuiltInGsiUpdate(activity, targetImage, file.uri, file.name, file.sizeBytes, chosenProfile, donorProfileId = chosenId)
                }
                if (entry != null) {
                    onChanged()
                    val mode = if (isCurrentlyStaged) RootScript.BeginMode.KEEP else null
                    PrepareJob.start(
                        activity,
                        PrepareJob.Plan(mode = mode, source = SessionPrefs.Source.GZ, targetCustomImageId = entry.id),
                    )
                    if (PrepareJob.state.busy) {
                        val returnToChecks = activity is EnvironmentActivity
                        activity.startActivity(
                            Intent(activity, SetupProgressActivity::class.java)
                                .putExtra(SetupProgressActivity.EXTRA_UPDATE, isCurrentlyStaged)
                                .putExtra(SetupProgressActivity.EXTRA_IMAGE, entry.id)
                                .putExtra(SetupProgressActivity.EXTRA_RETURN_TO_CHECKS, returnToChecks),
                        )
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }
}
