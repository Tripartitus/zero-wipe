package com.tripartitus.zerowipe

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.tripartitus.zerowipe.core.AppCacheInfo
import com.tripartitus.zerowipe.core.formatBytes
import com.tripartitus.zerowipe.databinding.ItemAppCacheBinding

class AppCacheAdapter(
    private val onOpen: (AppCacheInfo) -> Unit,
) : RecyclerView.Adapter<AppCacheAdapter.Holder>() {

    private val items = ArrayList<AppCacheInfo>()

    fun submit(list: List<AppCacheInfo>) {
        items.clear()
        items.addAll(list)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemAppCacheBinding.inflate(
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
        private val binding: ItemAppCacheBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(item: AppCacheInfo) {
            binding.appLabel.text = item.label
            binding.appPackage.text = item.packageName
            binding.appSize.text = binding.root.context.getString(
                R.string.app_cache_item_size,
                formatBytes(item.cacheBytes),
                formatBytes(item.dataBytes),
            )
            binding.root.setOnClickListener { onOpen(item) }
        }
    }
}
