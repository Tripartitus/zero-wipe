package com.tripartitus.zerowipe.apps

import java.util.Locale

/**
 * The "Smart clean" filter row on the All apps screen. It reads the offline
 * catalog and never changes an app.
 */
object SmartClean {

    const val TELEMETRY = "telemetry"
    const val BLOATWARE = "bloatware"
    const val LOW = "low"
    const val RISKY = "risky"
    const val OTHER_TELEMETRY = "other_telemetry"
    const val BRAND_PREFIX = "brand:"

    data class Chip(val id: String, val label: String, val count: Int)

    fun tagFor(app: AppEntry, catalog: DebloatCatalog): DebloatTag? =
        catalog.find(app.packageName)

    /** Counts only installed apps, so every number is real on this phone. */
    fun chips(
        apps: List<AppEntry>,
        catalog: DebloatCatalog,
        phoneBrand: DebloatBrand,
    ): List<Chip> {
        val tags = apps.mapNotNull { catalog.find(it.packageName) }
        val chips = ArrayList<Chip>()

        val telemetry = tags.count { it.category == DebloatCategory.TELEMETRY }
        if (telemetry > 0) chips.add(Chip(TELEMETRY, "Telemetry on this phone", telemetry))

        val bloatware = tags.count { it.category == DebloatCategory.BLOATWARE }
        if (bloatware > 0) chips.add(Chip(BLOATWARE, "Brand bloatware", bloatware))

        val low = tags.count { it.risk.isLow }
        if (low > 0) chips.add(Chip(LOW, "Safe to remove", low))

        val danger = tags.count { it.risk.isDanger }
        if (danger > 0) chips.add(Chip(RISKY, "Risky", danger))

        val brands = LinkedHashMap<DebloatBrand, Int>()
        for (tag in tags) {
            if (tag.brand == DebloatBrand.UNKNOWN) continue
            if (tag.category != DebloatCategory.TELEMETRY &&
                tag.category != DebloatCategory.BLOATWARE
            ) {
                continue
            }
            brands[tag.brand] = (brands[tag.brand] ?: 0) + 1
        }
        val ordered = brands.entries.sortedWith(
            compareBy(
                { (brand, _) -> if (brand == phoneBrand) 0 else 1 },
                { (_, count) -> -count },
                { (brand, _) -> brand.label },
            )
        )
        for ((brand, count) in ordered) {
            chips.add(
                Chip(
                    BRAND_PREFIX + brand.key,
                    "${brand.label} bloat",
                    count,
                )
            )
        }

        if (phoneBrand == DebloatBrand.UNKNOWN) {
            val other = tags.count {
                it.category == DebloatCategory.TELEMETRY && it.brand != DebloatBrand.UNKNOWN
            }
            if (other > 0) {
                chips.add(Chip(OTHER_TELEMETRY, "Other telemetry", other))
            }
        }
        return chips
    }

    /** One tag is enough to match. Several selected tags must all match. */
    fun matches(tag: DebloatTag?, chipId: String, phoneBrand: DebloatBrand): Boolean {
        if (tag == null) return false
        return when {
            chipId == TELEMETRY -> tag.category == DebloatCategory.TELEMETRY
            chipId == BLOATWARE -> tag.category == DebloatCategory.BLOATWARE
            chipId == LOW -> tag.risk.isLow
            chipId == RISKY -> tag.risk.isDanger
            chipId == OTHER_TELEMETRY -> tag.category == DebloatCategory.TELEMETRY &&
                tag.brand != DebloatBrand.UNKNOWN && phoneBrand == DebloatBrand.UNKNOWN
            chipId.startsWith(BRAND_PREFIX) -> {
                val key = chipId.removePrefix(BRAND_PREFIX)
                tag.brand.key == key &&
                    (tag.category == DebloatCategory.TELEMETRY ||
                        tag.category == DebloatCategory.BLOATWARE)
            }
            else -> true
        }
    }

    /** True for an app that passes every selected chip. */
    fun passes(
        app: AppEntry,
        chips: Set<String>,
        catalog: DebloatCatalog,
        phoneBrand: DebloatBrand,
    ): Boolean {
        if (chips.isEmpty()) return true
        val tag = catalog.find(app.packageName)
        return chips.all { matches(tag, it, phoneBrand) }
    }

    /** The rows that "Select all low-risk" may add. Protected apps never pass. */
    fun lowRiskSelection(
        apps: List<AppEntry>,
        catalog: DebloatCatalog,
        ownPackage: String,
    ): List<AppEntry> = apps.filter { app ->
        val tag = catalog.find(app.packageName)
        tag != null && tag.risk.isLow &&
            !AppRules.isProtected(app.packageName, ownPackage)
    }

    /** The confirm text for "Select all low-risk". */
    fun lowRiskMessage(apps: List<AppEntry>): String = buildString {
        append("Select ")
        append(apps.size)
        append(if (apps.size == 1) " app?\n\n" else " apps?\n\n")
        apps.sortedBy { it.packageName }.forEach { app ->
            append("• ")
            append(app.packageName)
            append("\n")
        }
        append("\n")
        append(LOW_RISK_WARNING)
    }

    const val LOW_RISK_WARNING =
        "A removed app can only come back from the store. Its data is lost. " +
            "System apps are removed for this user only."

    /** Our own short line about the app. Never copied from another list. */
    fun describe(tag: DebloatTag): String {
        val what = when (tag.category) {
            DebloatCategory.TELEMETRY ->
                "This app sends usage and device data to the phone maker. " +
                    "Calls and messages do not need it."
            DebloatCategory.BLOATWARE ->
                "This app comes with the phone, not with Android. " +
                    "Most people never open it."
            DebloatCategory.OEM ->
                "This is a built-in app from the phone maker. Some phone features use it."
            DebloatCategory.CARRIER ->
                "This app comes from the mobile operator. The phone works without it."
            DebloatCategory.GOOGLE ->
                "This is a Google app. It can share data with other Google apps."
            DebloatCategory.AOSP ->
                "This is part of Android. Remove it only if you know what it does."
        }
        val risk = when (tag.risk) {
            DebloatRisk.LOW -> "Most people can remove it."
            DebloatRisk.CAREFUL -> "Check that you use none of its features before you remove it."
            DebloatRisk.RISKY -> "This app may be needed. Keep it if you are not sure."
            DebloatRisk.KEEP -> "Keep this app. The phone may need it."
        }
        return "$what $risk"
    }

    fun riskLabel(tag: DebloatTag): String = tag.risk.label

    fun brandLabel(tag: DebloatTag): String =
        if (tag.brand == DebloatBrand.UNKNOWN) "Other" else tag.brand.label

    fun categoryLabel(tag: DebloatTag): String =
        tag.category.label.lowercase(Locale.US).replaceFirstChar { it.uppercase(Locale.US) }
}
