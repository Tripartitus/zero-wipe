/*
 * ZeroWipe 4.7 -- adapter for the Threat lists screen.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.view.isVisible
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.color.MaterialColors
import com.tripartitus.zerowipe.databinding.ItemThreatListBinding
import com.tripartitus.zerowipe.protection.threat.ThreatListOverview
import com.tripartitus.zerowipe.protection.threat.ThreatLists

class ThreatListAdapter(
    private val onDownloadPhishing: () -> Unit,
    private val onUpdatePhishing: () -> Unit,
    private val onRemovePhishing: () -> Unit,
) : ListAdapter<ThreatListOverview, ThreatListAdapter.Holder>(Diff) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemThreatListBinding.inflate(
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
        private val binding: ItemThreatListBinding,
    ) : RecyclerView.ViewHolder(binding.root) {
        fun bind(item: ThreatListOverview) {
            val context = binding.root.context
            val def = item.definition
            binding.listName.text = def.displayName

            val badge = when {
                def.optional && item.installed -> context.getString(R.string.protection_phishing_downloaded_badge)
                def.optional -> context.getString(R.string.protection_phishing_optional_badge)
                item.usingBundled -> context.getString(R.string.protection_bundled_badge)
                else -> context.getString(R.string.protection_updated_badge)
            }
            binding.listBadge.text = badge
            binding.listBadge.setTextColor(
                MaterialColors.getColor(
                    binding.listBadge,
                    if (item.lastStatus?.ok == false) {
                        com.google.android.material.R.attr.colorError
                    } else {
                        com.google.android.material.R.attr.colorPrimary
                    },
                )
            )

            binding.listOrigin.text = when {
                def.optional && item.active != null ->
                    context.getString(
                        R.string.protection_phishing_downloaded,
                        ThreatFormat.listDate(item.active.date),
                    )
                def.optional -> context.getString(R.string.protection_phishing_not_downloaded)
                item.usingBundled -> context.getString(
                    R.string.protection_bundled_copy_in_use,
                    ThreatFormat.listDate(item.active?.date ?: item.bundled?.date ?: ""),
                )
                else -> context.getString(
                    R.string.protection_updated_copy,
                    ThreatFormat.listDate(item.active?.date ?: ""),
                )
            }

            binding.listEntries.text = if (item.active != null) {
                context.getString(R.string.protection_entry_count, item.active.entries)
            } else {
                context.getString(R.string.protection_phishing_not_downloaded) + " · " +
                    context.getString(R.string.protection_phishing_size_note)
            }

            binding.listBundledDate.isVisible = item.bundled != null
            if (item.bundled != null) {
                binding.listBundledDate.text = context.getString(
                    R.string.protection_bundled_list_date,
                    ThreatFormat.listDate(item.bundled.date),
                )
            }

            val attempt = item.lastStatus
            if (attempt == null) {
                binding.listLastResult.text = context.getString(R.string.protection_last_result_none)
            } else {
                val label = context.getString(
                    if (attempt.ok) R.string.protection_attempt_ok else R.string.protection_attempt_failed,
                )
                binding.listLastResult.text = context.getString(
                    R.string.protection_last_result,
                    label,
                    "${attempt.message} (${ThreatFormat.dateTime(attempt.at)})",
                )
            }
            binding.listLastResult.setTextColor(
                MaterialColors.getColor(
                    binding.listLastResult,
                    if (attempt?.ok == false) {
                        com.google.android.material.R.attr.colorError
                    } else {
                        com.google.android.material.R.attr.colorOnSurfaceVariant
                    },
                )
            )
            binding.listLicence.text = context.getString(R.string.protection_source_licence, def.licence)
            binding.optionalNote.isVisible = def.optional
            binding.downloadPhishingButton.isVisible = def.optional && !item.installed
            binding.updatePhishingButton.isVisible = def.optional && item.installed
            binding.removePhishingButton.isVisible = def.optional && item.installed
            binding.downloadPhishingButton.text = context.getString(
                R.string.protection_phishing_download,
                def.approxPlainMb,
            )
            binding.downloadPhishingButton.setOnClickListener { onDownloadPhishing() }
            binding.updatePhishingButton.setOnClickListener { onUpdatePhishing() }
            binding.removePhishingButton.setOnClickListener { onRemovePhishing() }
        }
    }

    private object Diff : DiffUtil.ItemCallback<ThreatListOverview>() {
        override fun areItemsTheSame(oldItem: ThreatListOverview, newItem: ThreatListOverview): Boolean =
            oldItem.definition.id == newItem.definition.id

        override fun areContentsTheSame(oldItem: ThreatListOverview, newItem: ThreatListOverview): Boolean =
            oldItem == newItem
    }
}
