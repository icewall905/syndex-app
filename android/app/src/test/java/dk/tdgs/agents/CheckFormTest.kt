package dk.tdgs.agents

import dk.tdgs.agents.data.CheckSchema
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CheckFormTest {
    // the hub's generated file (tools/health_fields.py), so the test follows the real schema
    private val schema = CheckSchema(JSONObject(File("../../hub/static/health-fields.json").readText()))

    @Test fun roundTripsAnHttpCheck() {
        val spec = JSONObject("""{"entity":"service:192.0.2.23:x","name":"web","kind":"http","url":"http://192.0.2.23:8030/health",
            "json":{"path":"status","equals":true},"expect_status":["200-299",401],"max_ms":1500,"critical":true,"note":"It answers"}""")
        val fields = schema.fieldsOf("http", spec)
        assertEquals(listOf("note", "url"), fields.take(2).map { it.name })   // required first
        assertFalse(fields.any { it.name in setOf("entity", "name", "kind") })
        val out = schema.read("http", fields)
        listOf("url", "json", "expect_status", "max_ms", "critical", "note").forEach { assertEquals(it, spec.get(it).toString(), out.get(it).toString()) }
        assertEquals(true, out.getJSONObject("json").get("equals"))
        assertEquals(401, out.getJSONArray("expect_status").get(1))
    }

    @Test fun requiredAndNumbers() {
        val f = schema.fieldsOf("tcp", JSONObject("""{"host":"192.0.2.1","port":22,"note":"n"}"""))
        val noPort = f.map { if (it.name == "port") it.copy(text = "") else it }
        assertTrue(runCatching { schema.read("tcp", noPort) }.exceptionOrNull()?.message!!.contains("port"))
        val bad = f.map { if (it.name == "port") it.copy(text = "twenty") else it }
        assertTrue(runCatching { schema.read("tcp", bad) }.exceptionOrNull()?.message!!.contains("a number"))
        val off = f + schema.field("enabled", "bool", false)
        assertEquals(false, schema.read("tcp", off).get("enabled"))
    }
}
