package dk.tdgs.agents.data

import org.json.JSONArray
import org.json.JSONObject

/**
 * Health check editor model, shared with the web CMDB page: field types come from the hub's /health-fields.json
 * (tools/health_fields.py <- tools/health_engine.py + health/README.md). Each field is edited as plain text,
 * so a phone edit can never break the check's JSON structure.
 */
data class CheckField(val name: String, val type: String, val text: String = "", val entries: List<Pair<String, String>> = emptyList())

class CheckSchema(private val f: JSONObject) {
    private fun strings(a: JSONArray?) = (0 until (a?.length() ?: 0)).map { a!!.optString(it) }
    private fun stringMap(o: JSONObject?): Map<String, String> = o?.keys()?.asSequence()?.associateWith { o.optString(it) }.orEmpty()
    val fixed: List<String> = strings(f.optJSONArray("fixed"))
    fun types(kind: String): Map<String, String> = stringMap(f.optJSONObject("common")) + stringMap(f.optJSONObject("kinds")?.optJSONObject(kind))
    fun required(kind: String): List<String> =
        strings(f.optJSONObject("required")?.optJSONArray("_common")) + strings(f.optJSONObject("required")?.optJSONArray(kind))
    /** [default, text] from the README tables, or null. */
    fun help(kind: String, name: String): Pair<String, String>? =
        (f.optJSONObject("help")?.optJSONObject(kind)?.optJSONArray(name) ?: f.optJSONObject("help")?.optJSONObject("common")?.optJSONArray(name))
            ?.let { it.optString(0) to it.optString(1) }

    /** The fields to show for a check: required ones first, then every field the spec already has. */
    fun fieldsOf(kind: String, spec: JSONObject): List<CheckField> {
        val types = types(kind)
        val names = (required(kind) + spec.keys().asSequence().filter { it !in fixed }).distinct()
        return names.map { field(it, types[it] ?: "raw", if (spec.has(it)) spec.get(it) else null) }
    }
    fun field(name: String, type: String, value: Any?): CheckField = when (type) {
        "table" -> CheckField(name, type, entries = (value as? JSONObject)?.let { o -> o.keys().asSequence().map { it to literal(o.get(it)) }.toList() }.orEmpty())
        "list" -> CheckField(name, type, (value as? JSONArray)?.let { a -> (0 until a.length()).joinToString(", ") { literal(a.get(it)) } }.orEmpty())
        "bool" -> CheckField(name, type, when (value) { true -> "true"; false -> "false"; else -> "" })
        else -> CheckField(name, type, value?.let { if (type == "raw") literal(it) else it.toString() }.orEmpty())
    }

    /** Build the spec the hub's health_edit takes; throws IllegalArgumentException with a readable message. */
    fun read(kind: String, fields: List<CheckField>): JSONObject {
        val spec = JSONObject()
        fields.forEach { x ->
            val t = x.text.trim()
            when (x.type) {
                "table" -> x.entries.filter { it.first.isNotBlank() }.takeIf { it.isNotEmpty() }?.let { e ->
                    spec.put(x.name, JSONObject().apply { e.forEach { (k, v) -> put(k.trim(), parseLiteral(v.trim())) } }) }
                "list" -> if (t.isNotEmpty()) spec.put(x.name, JSONArray(t.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    .map { it.toLongOrNull()?.let { n -> if (n in Int.MIN_VALUE..Int.MAX_VALUE) n.toInt() else n } ?: it }))
                "number" -> if (t.isNotEmpty()) spec.put(x.name, t.toLongOrNull()?.let { if (it in Int.MIN_VALUE..Int.MAX_VALUE) it.toInt() else it }
                    ?: t.toDoubleOrNull() ?: throw IllegalArgumentException("${x.name}: a number"))
                "bool" -> if (t.isNotEmpty()) spec.put(x.name, t == "true")
                "raw" -> if (t.isNotEmpty()) spec.put(x.name, parseLiteral(t))
                else -> if (t.isNotEmpty()) spec.put(x.name, t)
            }
        }
        val missing = required(kind).filter { !spec.has(it) }
        if (missing.isNotEmpty()) throw IllegalArgumentException("Required: ${missing.joinToString(", ")}")
        return spec
    }

    companion object {
        fun literal(v: Any?): String = when (v) { null, JSONObject.NULL -> ""; is String -> v; else -> v.toString() }
        /** "true" -> true, "12" -> 12, "{"a":1}" -> object, anything else stays text (like the web form). */
        fun parseLiteral(t: String): Any = when {
            t == "true" -> true
            t == "false" -> false
            t.toLongOrNull() != null -> t.toLong().let { if (it in Int.MIN_VALUE..Int.MAX_VALUE) it.toInt() else it }
            t.toDoubleOrNull() != null && t.trim().first().let { it.isDigit() || it == '-' } -> t.toDouble()
            t.startsWith("{") -> runCatching { JSONObject(t) }.getOrDefault(t)
            t.startsWith("[") -> runCatching { JSONArray(t) }.getOrDefault(t)
            t.length >= 2 && t.startsWith("\"") && t.endsWith("\"") -> runCatching { JSONArray("[$t]").getString(0) }.getOrDefault(t)
            else -> t
        }
    }
}
