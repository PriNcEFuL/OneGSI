package com.fahadali.oneos.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.provider.OpenableColumns
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContract
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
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
 * Modern Liquid Glass dialogs for adding custom GSIs and updating existing GSIs in place.
 * Selector rows always show the currently selected value and subtitle clearly, avoiding
 * unreadable native Spinner popups.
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

    private fun Int.dp(ctx: Context): Int = (this * ctx.resources.displayMetrics.density).toInt()

    private fun glassColor(ctx: Context, id: Int): Int = ContextCompat.getColor(ctx, id)

    private fun createGlassDialog(activity: FragmentActivity, content: View): AlertDialog {
        val wrapper = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(16.dp(activity), 16.dp(activity), 16.dp(activity), 16.dp(activity))
            addView(content)
        }
        return AlertDialog.Builder(activity)
            .setView(wrapper)
            .create()
            .also { dlg ->
                dlg.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            }
    }

    private fun buildGlassModalRoot(ctx: Context, title: String, subtitle: String? = null): LinearLayout {
        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundResource(R.drawable.bg_liquid_glass_dialog)
            setPadding(22.dp(ctx), 22.dp(ctx), 22.dp(ctx), 18.dp(ctx))
            elevation = 16.dp(ctx).toFloat()
        }
        val titleView = TextView(ctx).apply {
            text = title
            setTextColor(glassColor(ctx, R.color.liquid_glass_text_primary))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        }
        root.addView(titleView)
        if (!subtitle.isNullOrBlank()) {
            val subView = TextView(ctx).apply {
                text = subtitle
                setTextColor(glassColor(ctx, R.color.liquid_glass_text_secondary))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, 4.dp(ctx), 0, 0)
            }
            root.addView(subView)
        }
        return root
    }

    private fun buildSelectorCard(
        ctx: Context,
        label: String,
        initialValue: String,
        initialSub: String,
        onClick: () -> Unit,
    ): Triple<LinearLayout, TextView, TextView> {
        val card = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundResource(R.drawable.bg_liquid_glass_input)
            setPadding(16.dp(ctx), 12.dp(ctx), 14.dp(ctx), 12.dp(ctx))
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        val left = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lbl = TextView(ctx).apply {
            text = label
            setTextColor(glassColor(ctx, R.color.liquid_glass_text_muted))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        }
        val valueView = TextView(ctx).apply {
            text = initialValue
            setTextColor(glassColor(ctx, R.color.liquid_glass_text_primary))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setPadding(0, 2.dp(ctx), 0, 0)
        }
        val subView = TextView(ctx).apply {
            text = initialSub
            setTextColor(glassColor(ctx, R.color.liquid_glass_text_secondary))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, 2.dp(ctx), 0, 0)
        }
        left.addView(lbl)
        left.addView(valueView)
        left.addView(subView)
        card.addView(left)

        val chevron = TextView(ctx).apply {
            text = "›"
            setTextColor(glassColor(ctx, R.color.liquid_glass_accent))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            setPadding(8.dp(ctx), 0, 2.dp(ctx), 0)
        }
        card.addView(chevron)
        return Triple(card, valueView, subView)
    }

    private fun buildGlassButton(
        ctx: Context,
        label: String,
        primary: Boolean,
        onClick: () -> Unit,
    ): TextView = TextView(ctx).apply {
        text = label
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        if (primary) {
            setBackgroundResource(R.drawable.bg_liquid_glass_button_primary)
            setTextColor(Color.WHITE)
        } else {
            setBackgroundResource(R.drawable.bg_liquid_glass_button_secondary)
            setTextColor(glassColor(ctx, R.color.liquid_glass_text_primary))
        }
        setPadding(16.dp(ctx), 12.dp(ctx), 16.dp(ctx), 12.dp(ctx))
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }
    }

    private fun showGlassPicker(
        activity: FragmentActivity,
        title: String,
        items: List<Pair<String, String>>,
        selectedIndex: Int,
        onSelected: (Int) -> Unit,
    ) {
        val root = buildGlassModalRoot(activity, title)
        val scroll = ScrollView(activity).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
            setPadding(0, 12.dp(activity), 0, 8.dp(activity))
        }
        val listCol = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
        }
        var pickerDlg: AlertDialog? = null
        items.forEachIndexed { index, (name, sub) ->
            val selected = index == selectedIndex
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundResource(
                    if (selected) R.drawable.bg_liquid_glass_nav_active else R.drawable.bg_liquid_glass_input,
                )
                setPadding(14.dp(activity), 11.dp(activity), 14.dp(activity), 11.dp(activity))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = 8.dp(activity) }
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    onSelected(index)
                    pickerDlg?.dismiss()
                }
            }
            val textCol = LinearLayout(activity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            textCol.addView(TextView(activity).apply {
                text = name
                setTextColor(
                    glassColor(
                        activity,
                        if (selected) R.color.liquid_glass_accent else R.color.liquid_glass_text_primary,
                    ),
                )
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
                typeface = Typeface.create("sans-serif-medium", if (selected) Typeface.BOLD else Typeface.NORMAL)
            })
            if (sub.isNotBlank()) {
                textCol.addView(TextView(activity).apply {
                    text = sub
                    setTextColor(glassColor(activity, R.color.liquid_glass_text_muted))
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                })
            }
            row.addView(textCol)
            if (selected) {
                row.addView(TextView(activity).apply {
                    text = "✓"
                    setTextColor(glassColor(activity, R.color.liquid_glass_accent))
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                    typeface = Typeface.DEFAULT_BOLD
                    setPadding(8.dp(activity), 0, 0, 0)
                })
            }
            listCol.addView(row)
        }
        scroll.addView(listCol)
        root.addView(scroll)
        val closeBtn = buildGlassButton(activity, activity.getString(android.R.string.cancel), primary = false) {
            pickerDlg?.dismiss()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 8.dp(activity) }
        }
        root.addView(closeBtn)
        pickerDlg = createGlassDialog(activity, root)
        pickerDlg.show()
    }

    fun showAddCustomGsiDialog(
        activity: FragmentActivity,
        file: PickedFileInfo,
        profile: PhoneProfile?,
        onChanged: () -> Unit,
    ) {
        val families = SystemFamily.entries
        val allProfiles = Profiles.BUILT_IN.filter { it.enabled }.sortedBy { it.label }
        var selectedFamIdx = 0 // 0 = Auto-detect
        var selectedDevIdx = 0 // 0 = Auto-detect

        val sizeLabel = file.sizeBytes?.takeIf { it > 0 }?.let(Units::bytes) ?: "Size read on unpack"
        val root = buildGlassModalRoot(
            activity,
            activity.getString(R.string.custom_gsi_add_title),
            activity.getString(R.string.custom_gsi_supported_formats),
        )

        // File info glass chip
        val fileChip = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundResource(R.drawable.bg_liquid_glass_card)
            setPadding(14.dp(activity), 10.dp(activity), 14.dp(activity), 10.dp(activity))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 14.dp(activity) }
        }
        fileChip.addView(TextView(activity).apply {
            text = file.name
            setTextColor(glassColor(activity, R.color.liquid_glass_text_primary))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        })
        fileChip.addView(TextView(activity).apply {
            text = sizeLabel
            setTextColor(glassColor(activity, R.color.liquid_glass_text_secondary))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        })
        root.addView(fileChip)

        // System name input
        val nameLabel = TextView(activity).apply {
            text = activity.getString(R.string.custom_gsi_name_label)
            setTextColor(glassColor(activity, R.color.liquid_glass_text_muted))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setPadding(4.dp(activity), 14.dp(activity), 0, 5.dp(activity))
        }
        root.addView(nameLabel)

        val nameInput = EditText(activity).apply {
            hint = activity.getString(R.string.custom_gsi_name_hint)
            setText(CustomGsiStore.cleanDisplayName(file.name))
            setTextColor(glassColor(activity, R.color.liquid_glass_text_primary))
            setHintTextColor(glassColor(activity, R.color.liquid_glass_text_muted))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setBackgroundResource(R.drawable.bg_liquid_glass_input)
            setPadding(16.dp(activity), 12.dp(activity), 16.dp(activity), 12.dp(activity))
            isSingleLine = true
        }
        root.addView(nameInput)

        // OS family selector card
        val famItems = listOf(
            activity.getString(R.string.custom_gsi_family_auto) to "Reads ro.build.* from the mounted image",
        ) + families.map { familyDisplayLabel(it) to "Force ${it.name.lowercase()} framework patches" }

        lateinit var famValueView: TextView
        lateinit var famSubView: TextView
        val (famCard, fv, fs) = buildSelectorCard(
            activity,
            activity.getString(R.string.custom_gsi_family_label),
            famItems[0].first,
            famItems[0].second,
        ) {
            showGlassPicker(
                activity,
                activity.getString(R.string.custom_gsi_family_label),
                famItems,
                selectedFamIdx,
            ) { idx ->
                selectedFamIdx = idx
                famValueView.text = famItems[idx].first
                famSubView.text = famItems[idx].second
            }
        }
        famValueView = fv
        famSubView = fs
        famCard.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 12.dp(activity) }
        root.addView(famCard)

        // Device fixes profile selector card
        val autoLabel = profile?.let { activity.getString(R.string.custom_gsi_device_auto, it.label) }
            ?: activity.getString(R.string.custom_gsi_device_auto_unknown)
        val autoSub = profile?.let { "${it.modelPrefix} · ${it.socModel}" } ?: "Detect from this Galaxy"
        val devItems = listOf(autoLabel to autoSub) +
            allProfiles.map { it.label to "${it.modelPrefix} · ${it.socModel}" }

        lateinit var devValueView: TextView
        lateinit var devSubView: TextView
        val (devCard, dv, ds) = buildSelectorCard(
            activity,
            activity.getString(R.string.custom_gsi_device_label),
            devItems[0].first,
            devItems[0].second,
        ) {
            showGlassPicker(
                activity,
                activity.getString(R.string.custom_gsi_device_label),
                devItems,
                selectedDevIdx,
            ) { idx ->
                selectedDevIdx = idx
                devValueView.text = devItems[idx].first
                devSubView.text = devItems[idx].second
            }
        }
        devValueView = dv
        devSubView = ds
        devCard.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 10.dp(activity) }
        root.addView(devCard)

        // Action pills
        var mainDlg: AlertDialog? = null
        val btnRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 18.dp(activity) }
        }
        val addOnlyBtn = buildGlassButton(activity, activity.getString(R.string.custom_gsi_save_only), primary = false) {
            val title = nameInput.text?.toString()?.trim()?.takeIf { it.isNotBlank() }
            val famOverride = if (selectedFamIdx > 0) families[selectedFamIdx - 1] else null
            val donorProfile = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1] else profile
            val entry = CustomGsiStore.addCustomGsi(
                ctx = activity,
                uri = file.uri,
                fileName = file.name,
                sizeBytes = file.sizeBytes,
                customTitle = title,
                familyOverride = famOverride,
                profile = donorProfile,
                donorProfileId = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1].id else null,
            )
            onChanged()
            mainDlg?.dismiss()
            Toast.makeText(activity, activity.getString(R.string.custom_gsi_added_toast, entry.name), Toast.LENGTH_LONG).show()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = 8.dp(activity)
            }
        }
        val setupNowBtn = buildGlassButton(activity, activity.getString(R.string.custom_gsi_set_up_now), primary = true) {
            val title = nameInput.text?.toString()?.trim()?.takeIf { it.isNotBlank() }
            val famOverride = if (selectedFamIdx > 0) families[selectedFamIdx - 1] else null
            val donorProfile = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1] else profile
            val entry = CustomGsiStore.addCustomGsi(
                ctx = activity,
                uri = file.uri,
                fileName = file.name,
                sizeBytes = file.sizeBytes,
                customTitle = title,
                familyOverride = famOverride,
                profile = donorProfile,
                donorProfileId = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1].id else null,
            )
            onChanged()
            mainDlg?.dismiss()
            PrepareJob.start(activity, PrepareJob.Plan(source = SessionPrefs.Source.GZ, targetCustomImageId = entry.id))
            if (PrepareJob.state.busy) {
                activity.startActivity(
                    Intent(activity, SetupProgressActivity::class.java)
                        .putExtra(SetupProgressActivity.EXTRA_IMAGE, entry.id),
                )
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.2f)
        }
        btnRow.addView(addOnlyBtn)
        btnRow.addView(setupNowBtn)
        root.addView(btnRow)

        val cancelLink = TextView(activity).apply {
            text = activity.getString(android.R.string.cancel)
            gravity = Gravity.CENTER
            setTextColor(glassColor(activity, R.color.liquid_glass_text_muted))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setPadding(0, 12.dp(activity), 0, 2.dp(activity))
            setOnClickListener { mainDlg?.dismiss() }
        }
        root.addView(cancelLink)

        mainDlg = createGlassDialog(activity, root)
        mainDlg.show()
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
        val allProfiles = Profiles.BUILT_IN.filter { it.enabled }.sortedBy { it.label }
        val savedId = existing?.let { CustomGsiStore.donorProfileOverride(it.id) }
        var selectedDevIdx = savedId?.let { id -> allProfiles.indexOfFirst { it.id == id } }?.takeIf { it >= 0 }?.plus(1) ?: 0

        val root = buildGlassModalRoot(
            activity,
            activity.getString(R.string.custom_gsi_update_confirm_title, targetImage.name),
            msg,
        )

        val autoLabel = profile?.let { activity.getString(R.string.custom_gsi_device_auto, it.label) }
            ?: activity.getString(R.string.custom_gsi_device_auto_unknown)
        val autoSub = profile?.let { "${it.modelPrefix} · ${it.socModel}" } ?: "Detect from this Galaxy"
        val devItems = listOf(autoLabel to autoSub) +
            allProfiles.map { it.label to "${it.modelPrefix} · ${it.socModel}" }

        lateinit var devValueView: TextView
        lateinit var devSubView: TextView
        val (devCard, dv, ds) = buildSelectorCard(
            activity,
            activity.getString(R.string.custom_gsi_device_label),
            devItems[selectedDevIdx].first,
            devItems[selectedDevIdx].second,
        ) {
            showGlassPicker(
                activity,
                activity.getString(R.string.custom_gsi_device_label),
                devItems,
                selectedDevIdx,
            ) { idx ->
                selectedDevIdx = idx
                devValueView.text = devItems[idx].first
                devSubView.text = devItems[idx].second
            }
        }
        devValueView = dv
        devSubView = ds
        devCard.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 14.dp(activity) }
        root.addView(devCard)

        var dlg: AlertDialog? = null
        val btnRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 18.dp(activity) }
        }
        val cancelBtn = buildGlassButton(activity, activity.getString(android.R.string.cancel), primary = false) {
            dlg?.dismiss()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = 8.dp(activity)
            }
        }
        val updateBtn = buildGlassButton(activity, activity.getString(R.string.custom_gsi_update_now), primary = true) {
            val chosenId = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1].id else null
            val chosenProfile = if (selectedDevIdx > 0) allProfiles[selectedDevIdx - 1] else profile
            val entry = if (existing != null && !existing.updatesBuiltIn) {
                CustomGsiStore.updateCustomGsiFile(activity, existing.id, file.uri, file.name, file.sizeBytes, donorProfileId = chosenId)
            } else {
                CustomGsiStore.setBuiltInGsiUpdate(activity, targetImage, file.uri, file.name, file.sizeBytes, chosenProfile, donorProfileId = chosenId)
            }
            dlg?.dismiss()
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
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.2f)
        }
        btnRow.addView(cancelBtn)
        btnRow.addView(updateBtn)
        root.addView(btnRow)

        dlg = createGlassDialog(activity, root)
        dlg.show()
    }
}
