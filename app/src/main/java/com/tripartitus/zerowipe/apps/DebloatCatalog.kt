package com.tripartitus.zerowipe.apps

import android.content.Context
import android.os.Build
import java.util.Locale

enum class DebloatCategory(val key: String, val label: String) {
    TELEMETRY("telemetry", "Telemetry"),
    BLOATWARE("bloatware", "Bloatware"),
    OEM("oem", "Phone maker app"),
    CARRIER("carrier", "Carrier app"),
    GOOGLE("google", "Google app"),
    AOSP("aosp", "Android part"),
    ;

    companion object {
        fun from(value: String?): DebloatCategory? = when (value?.lowercase(Locale.US)) {
            "telemetry" -> TELEMETRY
            "bloatware" -> BLOATWARE
            "oem" -> OEM
            "carrier" -> CARRIER
            "google" -> GOOGLE
            "aosp" -> AOSP
            else -> null
        }
    }
}

enum class DebloatRisk(val key: String, val label: String) {
    LOW("low", "Low risk"),
    CAREFUL("careful", "Careful"),
    RISKY("risky", "Risky"),
    KEEP("keep", "Keep"),
    ;

    val isLow: Boolean get() = this == LOW

    val isDanger: Boolean get() = this == RISKY || this == KEEP

    companion object {
        fun from(value: String?): DebloatRisk? = when (value?.lowercase(Locale.US)) {
            "low" -> LOW
            "careful" -> CAREFUL
            "risky" -> RISKY
            "keep" -> KEEP
            else -> null
        }
    }
}

enum class DebloatBrand(val key: String, val label: String) {
    XIAOMI("xiaomi", "Xiaomi"),
    SAMSUNG("samsung", "Samsung"),
    ONEPLUS("oneplus", "OnePlus"),
    HUAWEI("huawei", "Huawei"),
    VIVO("vivo", "Vivo"),
    MOTOROLA("motorola", "Motorola"),
    LG("lg", "LG"),
    SONY("sony", "Sony"),
    NOKIA("nokia", "Nokia"),
    ASUS("asus", "Asus"),
    ZTE("zte", "ZTE"),
    TRANSSION("transsion", "Transsion"),
    REALME("realme", "Realme"),
    GOOGLE("google", "Google"),
    AMAZON("amazon", "Amazon"),
    UNKNOWN("", "Other"),
    ;

    companion object {
        fun fromKey(value: String?): DebloatBrand {
            val key = value?.trim()?.lowercase(Locale.US).orEmpty()
            return values().firstOrNull { it != UNKNOWN && it.key == key } ?: UNKNOWN
        }

        /** Reads Build.BRAND and Build.MANUFACTURER. POCO counts as Xiaomi. */
        fun fromDevice(brand: String?, manufacturer: String?): DebloatBrand =
            fromName(brand).takeIf { it != UNKNOWN } ?: fromName(manufacturer)

        fun fromName(value: String?): DebloatBrand {
            val name = value?.trim()?.lowercase(Locale.US).orEmpty()
            if (name.isEmpty()) return UNKNOWN
            return when {
                name.contains("xiaomi") || name.contains("redmi") || name.contains("poco") ->
                    XIAOMI
                name.contains("samsung") -> SAMSUNG
                name.contains("oneplus") -> ONEPLUS
                name.contains("huawei") || name.contains("honor") -> HUAWEI
                name.contains("vivo") || name.contains("iqoo") -> VIVO
                name.contains("motorola") || name.contains("moto") -> MOTOROLA
                name == "lg" || name.contains("lge") || name.contains("lg electronics") -> LG
                name.contains("sony") -> SONY
                name.contains("nokia") || name.contains("hmd") -> NOKIA
                name.contains("asus") -> ASUS
                name.contains("zte") -> ZTE
                name.contains("transsion") || name.contains("tecno") ||
                    name.contains("infinix") || name.contains("itel") -> TRANSSION
                name.contains("realme") -> REALME
                name.contains("google") -> GOOGLE
                name.contains("amazon") -> AMAZON
                else -> UNKNOWN
            }
        }

        /** A guess from the package name. It only fills an empty brand in the file. */
        fun fromPackage(packageName: String?): DebloatBrand {
            val name = packageName?.lowercase(Locale.US).orEmpty()
            if (name.isEmpty()) return UNKNOWN
            return when {
                name.startsWith("com.miui.") || name.startsWith("com.xiaomi.") ||
                    name.startsWith("miui.") || name.startsWith("com.mi.") ||
                    name.startsWith("com.android.thememanager") -> XIAOMI
                name.startsWith("com.samsung.") || name.startsWith("com.sec.") -> SAMSUNG
                name.startsWith("com.oneplus.") || name.startsWith("net.oneplus.") -> ONEPLUS
                name.startsWith("com.huawei.") || name.startsWith("com.hihonor.") -> HUAWEI
                name.startsWith("com.vivo.") || name.startsWith("com.bbk.") ||
                    name.startsWith("com.iqoo.") -> VIVO
                name.startsWith("com.motorola.") || name.startsWith("com.moto.") -> MOTOROLA
                name.startsWith("com.lge.") || name.startsWith("com.lg.") -> LG
                name.startsWith("com.sony.") || name.startsWith("com.sonymobile.") ||
                    name.startsWith("com.sonyericsson.") -> SONY
                name.startsWith("com.hmdglobal.") -> NOKIA
                name.startsWith("com.asus.") -> ASUS
                name.startsWith("com.zte.") || name.startsWith("com.ztedevice.") -> ZTE
                name.startsWith("com.transsion.") || name.startsWith("com.itel.") ||
                    name.startsWith("com.tecno.") || name.startsWith("com.infinix.") -> TRANSSION
                name.startsWith("com.realme.") -> REALME
                name.startsWith("com.google.") -> GOOGLE
                name.startsWith("com.amazon.") -> AMAZON
                else -> UNKNOWN
            }
        }
    }
}

data class DebloatTag(
    val packageName: String,
    val brand: DebloatBrand,
    val category: DebloatCategory,
    val risk: DebloatRisk,
) {
    /** "Xiaomi telemetry - Careful" or "Bloatware - Low risk". */
    val rowLabel: String
        get() {
            val kind = when (category) {
                DebloatCategory.TELEMETRY -> "telemetry"
                DebloatCategory.BLOATWARE -> "bloatware"
                else -> category.label
            }
            val name = if (brand == DebloatBrand.UNKNOWN ||
                category != DebloatCategory.TELEMETRY &&
                category != DebloatCategory.BLOATWARE
            ) {
                kind
            } else {
                "${brand.label} $kind"
            }
            val first = name.replaceFirstChar { it.uppercase(Locale.US) }
            return "$first - ${risk.label}"
        }
}

/**
 * The offline list of known telemetry and bloatware packages. One look up by
 * package name. A missing or broken asset gives an empty list and the rest of
 * the screen keeps working.
 */
class DebloatCatalog private constructor(
    private val entries: Map<String, DebloatTag>,
) {

    val size: Int get() = entries.size

    fun find(packageName: String?): DebloatTag? =
        if (packageName == null) null else entries[packageName]

    fun values(): Collection<DebloatTag> = entries.values

    companion object {

        const val ASSET = "debloat_catalog.json"

        private val empty = DebloatCatalog(emptyMap())

        @Volatile
        private var cached: DebloatCatalog? = null

        fun empty(): DebloatCatalog = empty

        /** Reads the asset once and keeps it in memory. Never throws. */
        fun load(context: Context): DebloatCatalog {
            cached?.let { return it }
            val parsed = try {
                val text = context.assets.open(ASSET).bufferedReader().use { it.readText() }
                parse(text)
            } catch (e: Exception) {
                empty()
            }
            cached = parsed
            return parsed
        }

        /** Never throws. A broken file gives an empty list. */
        fun parse(json: String): DebloatCatalog {
            if (json.isBlank()) return empty
            val map = try {
                parseObject(json)
            } catch (e: Exception) {
                return empty
            }
            return DebloatCatalog(map)
        }

        /**
         * Reads the flat shape {"package":{"b":..,"c":..,"r":..}}. Unknown keys
         * are skipped. This small reader keeps the app free of a JSON library
         * and keeps a broken file harmless.
         */
        private fun parseObject(json: String): Map<String, DebloatTag> {
            val out = LinkedHashMap<String, DebloatTag>()
            var i = skipSpace(json, 0)
            if (i >= json.length || json[i] != '{') {
                throw IllegalArgumentException("not an object")
            }
            i++
            while (true) {
                i = skipSpace(json, i)
                if (i >= json.length) throw IllegalArgumentException("unexpected end")
                if (json[i] == '}') return out
                if (json[i] == ',') {
                    i++
                    continue
                }
                if (json[i] != '"') throw IllegalArgumentException("expected a key")
                val keyResult = readString(json, i)
                val packageName = keyResult.first
                i = skipSpace(json, keyResult.second)
                if (i >= json.length || json[i] != ':') {
                    throw IllegalArgumentException("expected a colon")
                }
                i = skipSpace(json, i + 1)
                if (i >= json.length) throw IllegalArgumentException("unexpected end")
                if (json[i] != '{') {
                    // A value that is not an object cannot be a tag. Skip it.
                    i = skipValue(json, i)
                    continue
                }
                i++
                var brand: String? = null
                var category: String? = null
                var risk: String? = null
                while (true) {
                    i = skipSpace(json, i)
                    if (i >= json.length) throw IllegalArgumentException("unexpected end")
                    if (json[i] == '}') {
                        i++
                        break
                    }
                    if (json[i] == ',') {
                        i++
                        continue
                    }
                    if (json[i] != '"') throw IllegalArgumentException("expected a field")
                    val fieldResult = readString(json, i)
                    val field = fieldResult.first
                    i = skipSpace(json, fieldResult.second)
                    if (i >= json.length || json[i] != ':') {
                        throw IllegalArgumentException("expected a colon")
                    }
                    i = skipSpace(json, i + 1)
                    if (i >= json.length) throw IllegalArgumentException("unexpected end")
                    val value: String?
                    if (json[i] == '"') {
                        val valueResult = readString(json, i)
                        value = valueResult.first
                        i = valueResult.second
                    } else {
                        i = skipValue(json, i)
                        value = null
                    }
                    when (field) {
                        "b" -> brand = value
                        "c" -> category = value
                        "r" -> risk = value
                    }
                }
                val parsedCategory = DebloatCategory.from(category)
                val parsedRisk = DebloatRisk.from(risk)
                if (packageName.isNotBlank() && parsedCategory != null && parsedRisk != null) {
                    val parsedBrand = DebloatBrand.fromKey(brand)
                    out[packageName] = DebloatTag(
                        packageName = packageName,
                        brand = if (parsedBrand == DebloatBrand.UNKNOWN) {
                            DebloatBrand.fromPackage(packageName)
                        } else {
                            parsedBrand
                        },
                        category = parsedCategory,
                        risk = parsedRisk,
                    )
                }
            }
        }

        private fun skipSpace(json: String, start: Int): Int {
            var i = start
            while (i < json.length && json[i].isWhitespace()) i++
            return i
        }

        /** Returns the string and the index after the closing quote. */
        private fun readString(json: String, start: Int): Pair<String, Int> {
            if (json[start] != '"') throw IllegalArgumentException("expected a string")
            val out = StringBuilder()
            var i = start + 1
            while (i < json.length) {
                val c = json[i]
                when {
                    c == '"' -> return out.toString() to i + 1
                    c == '\\' -> {
                        if (i + 1 >= json.length) throw IllegalArgumentException("bad escape")
                        when (val next = json[i + 1]) {
                            '"', '\\', '/' -> out.append(next)
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                if (i + 5 >= json.length) {
                                    throw IllegalArgumentException("bad unicode escape")
                                }
                                out.append(
                                    json.substring(i + 2, i + 6).toInt(16).toChar(),
                                )
                                i += 4
                            }
                            else -> throw IllegalArgumentException("bad escape")
                        }
                        i += 2
                    }
                    else -> {
                        out.append(c)
                        i++
                    }
                }
            }
            throw IllegalArgumentException("unterminated string")
        }

        private fun skipValue(json: String, start: Int): Int {
            var i = start
            var depth = 0
            var inString = false
            while (i < json.length) {
                val c = json[i]
                if (inString) {
                    if (c == '\\') i++ else if (c == '"') inString = false
                } else {
                    when (c) {
                        '"' -> inString = true
                        '{', '[' -> depth++
                        '}', ']' -> {
                            if (depth == 0) return i
                            depth--
                        }
                        ',' -> if (depth == 0) return i
                    }
                }
                i++
            }
            return i
        }
    }
}

/** Maps a device to one brand. Kept apart so the screen and the tests share it. */
object PhoneBrand {
    fun current(): DebloatBrand = DebloatBrand.fromDevice(Build.BRAND, Build.MANUFACTURER)
}
