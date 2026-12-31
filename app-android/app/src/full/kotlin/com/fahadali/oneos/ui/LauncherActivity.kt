package com.fahadali.oneos.ui

import android.content.Intent
import android.view.Menu
import android.view.MenuItem
import com.fahadali.oneos.R
import dev.oneuiproject.oneui.R as OuiIcons
import dev.oneuiproject.oneui.ktx.startPopOverActivity
import dev.oneuiproject.oneui.popover.PopOverOptions

class LauncherActivity : SystemsActivity() {
    override val screenTitle: CharSequence get() = android.text.SpannableString(getString(R.string.app_name)).apply {
        setSpan(android.text.style.ForegroundColorSpan(getColor(R.color.oneos_blue)), maxOf(0, length - 3), length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        toolbarLayout.toolbar.apply {
            setLogo(R.drawable.toolbar_brand_logo)
            logoDescription = getString(R.string.app_name)
            titleMarginStart = (12 * resources.displayMetrics.density).toInt()
        }
        attachSectionBar()
    }

    private fun attachSectionBar() {
        val content = findViewById<android.widget.FrameLayout>(android.R.id.content) ?: return
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        var customActive = false
        val bar = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER
            setBackgroundResource(R.drawable.bg_liquid_glass_nav)
            setPadding(dp(6), dp(5), dp(6), dp(5))
            elevation = dp(10).toFloat()
            layoutParams = android.widget.FrameLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                android.view.Gravity.TOP or android.view.Gravity.CENTER_HORIZONTAL,
            ).apply {
                topMargin = dp(88)
            }
        }

        val ogBtn = android.widget.TextView(this).apply {
            text = "OG OneOS"
            gravity = android.view.Gravity.CENTER
            textSize = 12.5f
            typeface = android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.BOLD)
            setPadding(dp(16), dp(8), dp(16), dp(8))
            isClickable = true
            isFocusable = true
        }
        val customBtn = android.widget.TextView(this).apply {
            text = "Custom GSI"
            gravity = android.view.Gravity.CENTER
            textSize = 12.5f
            typeface = android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.BOLD)
            setPadding(dp(16), dp(8), dp(16), dp(8))
            isClickable = true
            isFocusable = true
        }

        fun render() {
            if (!customActive) {
                ogBtn.setBackgroundResource(R.drawable.bg_liquid_glass_nav_active)
                ogBtn.setTextColor(androidx.core.content.ContextCompat.getColor(this, R.color.liquid_glass_text_primary))
                customBtn.background = null
                customBtn.setTextColor(androidx.core.content.ContextCompat.getColor(this, R.color.liquid_glass_text_secondary))
            } else {
                customBtn.setBackgroundResource(R.drawable.bg_liquid_glass_button_primary)
                customBtn.setTextColor(android.graphics.Color.WHITE)
                ogBtn.background = null
                ogBtn.setTextColor(androidx.core.content.ContextCompat.getColor(this, R.color.liquid_glass_text_secondary))
            }
        }

        ogBtn.setOnClickListener {
            customActive = false
            render()
        }
        customBtn.setOnClickListener {
            customActive = true
            render()
            chooseCustomGsi(null)
        }
        render()
        bar.addView(ogBtn)
        bar.addView(customBtn)
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(bar) { v, insets ->
            val top = insets.getInsets(androidx.core.view.WindowInsetsCompat.Type.statusBars()).top
            val lp = v.layoutParams as android.widget.FrameLayout.LayoutParams
            lp.topMargin = top + dp(62)
            v.layoutParams = lp
            insets
        }
        content.addView(bar)
    }
    override val showBack = false
    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menu.add(0, 901, 0, R.string.custom_gsi_add_action).apply {
            setIcon(OuiIcons.drawable.ic_oui_add)
            setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS)
        }
        menu.add(0, 900, 1, R.string.catalog_settings).apply {
            setIcon(OuiIcons.drawable.ic_oui_settings_outline)
            setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS)
        }
        return true
    }
    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == 901) {
            chooseCustomGsi(null)
            return true
        }
        if (item.itemId == 900) {
            val target = Intent(this, AdvancedActivity::class.java)
            if (resources.configuration.smallestScreenWidthDp >= 600) {
                startPopOverActivity(target, PopOverOptions.centerRightAnchored(this))
            } else startActivity(target)
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}
