package com.tripartitus.zerowipe.apps

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.R
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ItemAllAppBinding

/** Colours for the Smart clean tag: amber, neutral, and red for danger. */
object DebloatColors {
    fun of(view: View, tag: DebloatTag): Int = when {
        tag.risk.isDanger -> MaterialColors.getColor(
            view,
            com.google.android.material.R.attr.colorError,
        )
        tag.category == DebloatCategory.TELEMETRY -> ContextCompat.getColor(
            view.context,
            R.color.zw_telemetry,
        )
        else -> MaterialColors.getColor(
            view,
            com.google.android.material.R.attr.colorOnSurfaceVariant,
        )
    }
}

class AllAppsAdapter(
    private val onChecked: (AppEntry, Boolean) -> Unit,
    private val onOpen: (AppEntry) -> Unit,
) : RecyclerView.Adapter<AllAppsAdapter.Holder>() {

    private var items: List<AppEntry> = emptyList()
    private var selected: Set<String> = emptySet()
    private var reasons: Map<String, String> = emptyMap()
    private var tags: Map<String, DebloatTag> = emptyMap()
    private var now: Long = System.currentTimeMillis()

    fun submit(
        apps: List<AppEntry>,
        selected: Set<String>,
        reasons: Map<String, String>,
        now: Long = System.currentTimeMillis(),
        tags: Map<String, DebloatTag> = emptyMap(),
    ) {
        items = apps
        this.selected = selected
        this.reasons = reasons
        this.now = now
        this.tags = tags
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemAllAppBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false,
        )
        return Holder(binding)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    inner class Holder(
        private val binding: ItemAllAppBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(app: AppEntry) {
            val context = binding.root.context
            binding.appLabel.text = app.label
            binding.appPackage.text = app.packageName

            val sizeText = if (app.apkBytes <= 0L && app.dataBytes == null) {
                context.getString(R.string.apps_size_unknown)
            } else {
                val note = context.getString(
                    if (app.dataBytes == null) R.string.apps_apk_only else R.string.apps_apk_data
                )
                "${formatBytes(app.totalBytes)} · $note"
            }
            binding.metaText.text = context.getString(R.string.apps_meta, app.version, sizeText)

            val debloatTag = tags[app.packageName]
            binding.debloatText.isVisible = debloatTag != null
            if (debloatTag != null) {
                binding.debloatText.text = debloatTag.rowLabel
                binding.debloatText.setTextColor(DebloatColors.of(binding.debloatText, debloatTag))
            }

            val tag = AppRules.tag(app, now)
            binding.tagText.text = tag
            binding.tagText.setTextColor(
                when (tag) {
                    "Sideloaded" -> MaterialColors.getColor(
                        binding.tagText,
                        com.google.android.material.R.attr.colorError,
                    )
                    "Updated today" -> MaterialColors.getColor(
                        binding.tagText,
                        com.google.android.material.R.attr.colorPrimary,
                    )
                    else -> MaterialColors.getColor(
                        binding.tagText,
                        com.google.android.material.R.attr.colorOnSurfaceVariant,
                    )
                }
            )

            val installer = AppRules.installerLabel(app.installer)
            binding.installerText.isVisible = installer != null
            binding.installerText.text = installer

            val reason = reasons[app.packageName]
            binding.protectedText.isVisible = reason != null
            binding.protectedText.text = reason

            binding.selectCheck.setOnCheckedChangeListener(null)
            binding.selectCheck.isEnabled = reason == null
            binding.selectCheck.alpha = if (reason == null) 1f else 0.45f
            binding.selectCheck.isChecked = reason == null && app.packageName in selected
            binding.selectCheck.setOnCheckedChangeListener { _, checked ->
                if (reason == null) onChecked(app, checked)
            }

            binding.root.setOnClickListener { onOpen(app) }

            val icon = runCatching {
                context.packageManager.getApplicationIcon(app.packageName)
            }.getOrNull() ?: ContextCompat.getDrawable(
                context,
                android.R.drawable.sym_def_app_icon,
            )
            binding.appIcon.setImageDrawable(icon)
        }
    }
}
