package com.tripartitus.zerowipe

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.apps.AppRules
import com.tripartitus.zerowipe.controls.ControlRules
import com.tripartitus.zerowipe.databinding.ItemFindingBinding
import com.tripartitus.zerowipe.protection.Finding
import com.tripartitus.zerowipe.protection.Severity

enum class FindingAction { DISABLE, REMOVE, REVOKE, FIX, INFO, IGNORE }

class FindingAdapter(
    private val allowSelection: Boolean = false,
    private val onAction: (Finding, FindingAction) -> Unit,
    private val onSelected: (Finding, Boolean) -> Unit = { _, _ -> },
) : ListAdapter<Finding, FindingAdapter.Holder>(Diff) {

    private var selectedPackages: Set<String> = emptySet()

    fun setSelected(packages: Set<String>) {
        selectedPackages = packages
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemFindingBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false,
        )
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(getItem(position))
    }

    fun remove(finding: Finding) {
        val list = currentList.toMutableList()
        list.removeAll { it.id == finding.id }
        submitList(list)
    }

    inner class Holder(
        private val binding: ItemFindingBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(finding: Finding) {
            val context = binding.root.context
            binding.appLabel.text = finding.appLabel
            binding.appPackage.text = finding.packageName?.let {
                context.getString(R.string.protection_finding_package, it)
            } ?: context.getString(R.string.protection_apk_file)

            val protectedReason = finding.packageName?.let { packageName ->
                AppRules.protectedReason(packageName, context.packageName)
            }
            val canSelect = allowSelection && finding.packageName != null && finding.canRemove
            binding.selectCheck.isVisible = canSelect
            binding.selectCheck.isEnabled = canSelect && protectedReason == null
            binding.selectCheck.alpha = if (protectedReason == null) 1f else 0.45f
            binding.selectCheck.isChecked =
                protectedReason == null && finding.packageName in selectedPackages
            binding.selectCheck.setOnCheckedChangeListener(null)
            binding.selectCheck.setOnCheckedChangeListener { _, checked ->
                if (canSelect && protectedReason == null) onSelected(finding, checked)
            }
            binding.selectNote.isVisible = canSelect && protectedReason != null
            binding.selectNote.text = protectedReason
            binding.categoryText.text = context.getString(
                R.string.protection_finding_category,
                finding.category.label,
                finding.severity.label,
            )
            binding.severityText.text = finding.severity.label
            binding.severityText.setTextColor(
                when (finding.severity) {
                    Severity.HIGH -> MaterialColors.getColor(
                        binding.severityText,
                        com.google.android.material.R.attr.colorError,
                    )
                    Severity.MEDIUM -> MaterialColors.getColor(
                        binding.severityText,
                        com.google.android.material.R.attr.colorPrimary,
                    )
                    else -> MaterialColors.getColor(
                        binding.severityText,
                        com.google.android.material.R.attr.colorOnSurfaceVariant,
                    )
                }
            )
            binding.titleText.text = finding.title
            binding.evidenceText.text = finding.evidence
            binding.adviceText.text = finding.advice

            val icon = finding.packageName?.let { packageName ->
                runCatching { context.packageManager.getApplicationIcon(packageName) }.getOrNull()
            } ?: ContextCompat.getDrawable(context, android.R.drawable.sym_def_app_icon)
            binding.appIcon.setImageDrawable(icon)

            binding.disableButton.isVisible = finding.canDisable
            binding.removeButton.isVisible = finding.canRemove
            binding.revokeButton.isVisible = finding.canRevoke
            binding.infoButton.isVisible = finding.packageName != null
            binding.ignoreButton.isVisible = true
            val canFix = finding.packageName != null &&
                ControlRules.fixForPermission(finding.permission) != null
            binding.fixButton.isVisible = canFix
            binding.fixButton.setOnClickListener {
                onAction(finding, FindingAction.FIX)
            }

            binding.disableButton.setOnClickListener {
                onAction(finding, FindingAction.DISABLE)
            }
            binding.removeButton.setOnClickListener {
                onAction(finding, FindingAction.REMOVE)
            }
            binding.revokeButton.setOnClickListener {
                onAction(finding, FindingAction.REVOKE)
            }
            binding.infoButton.setOnClickListener {
                onAction(finding, FindingAction.INFO)
            }
            binding.ignoreButton.setOnClickListener {
                onAction(finding, FindingAction.IGNORE)
            }
        }
    }

    private object Diff : DiffUtil.ItemCallback<Finding>() {
        override fun areItemsTheSame(oldItem: Finding, newItem: Finding): Boolean =
            oldItem.id == newItem.id

        override fun areContentsTheSame(oldItem: Finding, newItem: Finding): Boolean =
            oldItem == newItem
    }
}
