package com.fahadali.oneos.ui

import android.content.Intent
import android.graphics.Typeface
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.FragmentActivity
import com.fahadali.oneos.R

/**
 * Floating translucent Liquid Glass pill navigation bar attached above the system
 * navigation gesture inset.
 */
internal object FloatingGlassNav {
    enum class Tab { SYSTEMS, ADD_GSI, SETTINGS }

    fun attach(
        activity: FragmentActivity,
        active: Tab,
        onAddGsi: (() -> Unit)? = null,
    ) {
        val content = activity.findViewById<FrameLayout>(android.R.id.content) ?: return
        val density = activity.resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val bar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundResource(R.drawable.bg_liquid_glass_nav)
            setPadding(dp(8), dp(6), dp(8), dp(6))
            elevation = dp(12).toFloat()
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
            ).apply {
                bottomMargin = dp(18)
            }
        }

        fun tabView(label: String, isActive: Boolean, isAccent: Boolean = false, onClick: () -> Unit): View =
            TextView(activity).apply {
                text = label
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                typeface = Typeface.create("sans-serif-medium", if (isActive || isAccent) Typeface.BOLD else Typeface.NORMAL)
                when {
                    isAccent -> {
                        setBackgroundResource(R.drawable.bg_liquid_glass_button_primary)
                        setTextColor(android.graphics.Color.WHITE)
                    }
                    isActive -> {
                        setBackgroundResource(R.drawable.bg_liquid_glass_nav_active)
                        setTextColor(ContextCompat.getColor(activity, R.color.liquid_glass_text_primary))
                    }
                    else -> {
                        setTextColor(ContextCompat.getColor(activity, R.color.liquid_glass_text_secondary))
                    }
                }
                setPadding(dp(18), dp(10), dp(18), dp(10))
                isClickable = true
                isFocusable = true
                setOnClickListener { onClick() }
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply {
                    marginStart = dp(3)
                    marginEnd = dp(3)
                }
            }

        bar.addView(
            tabView("Systems", isActive = active == Tab.SYSTEMS) {
                if (active != Tab.SYSTEMS) {
                    activity.startActivity(
                        Intent(activity, LauncherActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    )
                }
            },
        )
        bar.addView(
            tabView("+ Add GSI", isActive = false, isAccent = true) {
                onAddGsi?.invoke()
            },
        )
        bar.addView(
            tabView("Settings", isActive = active == Tab.SETTINGS) {
                if (active != Tab.SETTINGS) {
                    activity.startActivity(Intent(activity, AdvancedActivity::class.java))
                }
            },
        )

        ViewCompat.setOnApplyWindowInsetsListener(bar) { v, insets ->
            val navBottom = insets.getInsets(WindowInsetsCompat.Type.navigationBars()).bottom
            val lp = v.layoutParams as FrameLayout.LayoutParams
            lp.bottomMargin = navBottom + dp(16)
            v.layoutParams = lp
            insets
        }

        content.addView(bar)
    }
}
