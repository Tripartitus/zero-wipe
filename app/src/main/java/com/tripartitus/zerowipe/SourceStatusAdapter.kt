package com.tripartitus.zerowipe

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.view.isVisible
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ItemSourceStatusBinding
import com.tripartitus.zerowipe.protection.SourceStatus

class SourceStatusAdapter : ListAdapter<SourceStatus, SourceStatusAdapter.Holder>(Diff) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemSourceStatusBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false,
        )
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(getItem(position))
    }

    inner class Holder(
        private val binding: ItemSourceStatusBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(status: SourceStatus) {
            val context = binding.root.context
            binding.sourceName.text = status.name
            binding.sourceStatus.text = when (status.status) {
                "ok" -> context.getString(R.string.protection_source_ok)
                "failed" -> context.getString(R.string.protection_source_failed)
                else -> context.getString(R.string.protection_source_never)
            }
            binding.sourceStatus.setTextColor(
                when (status.status) {
                    "ok" -> MaterialColors.getColor(
                        binding.sourceStatus,
                        com.google.android.material.R.attr.colorPrimary,
                    )
                    "failed" -> MaterialColors.getColor(
                        binding.sourceStatus,
                        com.google.android.material.R.attr.colorError,
                    )
                    else -> MaterialColors.getColor(
                        binding.sourceStatus,
                        com.google.android.material.R.attr.colorOnSurfaceVariant,
                    )
                }
            )
            binding.sourceDetails.text = when {
                status.status == "ok" -> context.getString(
                    R.string.protection_source_details,
                    formatBytes(status.bytes),
                    context.getString(R.string.protection_source_ok),
                    status.entries,
                )
                status.status == "failed" -> context.getString(
                    R.string.protection_source_details,
                    formatBytes(0),
                    context.getString(R.string.protection_source_failed),
                    0,
                )
                else -> context.getString(R.string.protection_source_never)
            }
            binding.sourceHash.isVisible = !status.sha256.isNullOrEmpty()
            binding.sourceHash.text = status.sha256?.let {
                context.getString(
                    R.string.protection_source_hash,
                    it.take(16) + "…",
                )
            }
            binding.sourceError.isVisible = !status.error.isNullOrEmpty()
            binding.sourceError.text = status.error?.let {
                context.getString(R.string.protection_source_error, it)
            }
            binding.sourceLicence.text = context.getString(
                R.string.protection_source_licence,
                status.licence,
            )
        }
    }

    private object Diff : DiffUtil.ItemCallback<SourceStatus>() {
        override fun areItemsTheSame(oldItem: SourceStatus, newItem: SourceStatus): Boolean =
            oldItem.id == newItem.id

        override fun areContentsTheSame(oldItem: SourceStatus, newItem: SourceStatus): Boolean =
            oldItem == newItem
    }
}
