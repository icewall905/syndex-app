package dk.tdgs.status

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelTest {
    private fun st(state: String, overall: String = "partial") = Status.parse(JSONObject("""
        {"generated":"2026-11-28T21:30:00.1+01:00","overall":"$overall",
         "components":[{"group":"Infrastructure","key":"dns","name":"DNS","host":null,"status":"up","since":null,"uptime":[{"d":"2026-11-28","pct":100.0}]},
                       {"group":"Services","key":"gpu","name":"Gpu","host":"gpu.example.net","status":"down","since":"2026-11-28T21:15:06+01:00","uptime":[{"d":"2026-11-28","pct":87.5}]}],
         "incidents":[{"id":2,"title":"The AI assistant is unavailable","impact":"minor","state":"$state","components":["Gpu","Llm"],
                       "started_at":"2026-11-28T21:19:25+01:00","resolved_at":null,
                       "updates":[{"at":"2026-11-28T21:21:00+01:00","state":"$state","text":"Looking into it."}]}]}"""))

    @Test fun parsesTheApi() {
        val s = st("investigating")
        assertEquals(2, s.components.size)
        assertEquals(listOf("Gpu"), s.bad.map { it.name })
        assertEquals("Gpu is having trouble", s.headline)
        assertNotNull(s.incidents[0].startedAt)
        assertEquals(87.5, s.components[1].avg!!, 0.001)
    }

    @Test fun firstPollIsSilent() = assertTrue(changes(st("investigating"), null).isEmpty())

    @Test fun notifiesOpenIdentifyResolveOnce() {
        assertEquals("opened", changes(st("investigating"), emptyMap()).single().kind)
        assertTrue(changes(st("investigating"), mapOf(2L to "investigating")).isEmpty())
        assertEquals("identified", changes(st("identified"), mapOf(2L to "investigating")).single().kind)
        assertEquals("resolved", changes(st("resolved"), mapOf(2L to "identified")).single().kind)
        assertTrue(changes(st("resolved"), emptyMap()).isEmpty())   // never saw it open: no "resolved" out of nowhere
    }

    @Test fun formats() {
        assertEquals("100%", pct(100.0)); assertEquals("99.68%", pct(99.68)); assertEquals("—", pct(null))
        assertEquals("1 h 5 min", lasted(0, 65 * 60_000L))
    }

    @Test fun notificationTitlesNameTheService() {
        val i = st("resolved").incidents[0]
        assertEquals("The AI assistant is unavailable", changeTitle(Change(i, "opened")))
        assertEquals("Gpu and Llm are back", changeTitle(Change(i, "resolved")))
        assertEquals("Gpu is back", changeTitle(Change(i.copy(components = listOf("Gpu")), "resolved")))
        assertEquals("Gpu and 2 more are back", changeTitle(Change(i.copy(components = listOf("Gpu", "Llm", "Dns")), "resolved")))
    }
}
