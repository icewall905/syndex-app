package dk.tdgs.agents

import dk.tdgs.agents.data.Story
import dk.tdgs.agents.data.StoryActor
import dk.tdgs.agents.data.stepDelay
import dk.tdgs.agents.data.stepTime
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StoryTest {
    private val t = 1_800_000_000_000L
    private val json = """
        {"slug":"wazuh","status":"running","live":true,"now":${t + 9000},"t0":$t,
         "actors":[{"id":"agent","kind":"agent","label":"Wazuh agent"},
                   {"id":"host:192.0.2.20","kind":"host","label":"demo-host (192.0.2.20)"}],
         "phases":[{"name":"Build prompt","label":"Prepare","state":"done"},
                   {"name":"Analyze alert","label":"Analyze","state":"done"},
                   {"name":"Check host","label":"Check","state":"now"},
                   {"name":"Store verdict","label":"Store","state":"todo"}],
         "expect_ms":{"think":3500,"command":2000},
         "steps":[
           {"i":0,"kind":"start","actor":"agent","title":"Wazuh raised a security alert","why":"","state":"ok","t":$t,"ms":0},
           {"i":1,"kind":"think","actor":"model","title":"Decided to check demo-host","why":"","state":"ok","t":${t + 20},
            "ms":4000,"phase":"Analyze alert","node":"Analyze alert","thought":"Check the build.","calls":["ssh_check"],
            "tokens_in":1000,"tokens_out":50},
           {"i":2,"kind":"command","actor":"host:192.0.2.20","title":"Running a command on demo-host","why":"",
            "state":"running","t":${t + 4100},"phase":"Check host","node":"Check host","host":"192.0.2.20",
            "command":"journalctl -n 50"}]}
    """.trimIndent()

    @Test fun parsesStory() {
        val s = Story.parse(JSONObject(json))
        assertEquals(3, s.steps.size)
        assertEquals(listOf("ssh_check"), s.steps[1].calls)
        assertEquals(1000L, s.steps[1].tokensIn)
        assertTrue(s.steps[2].running && s.steps[2].isTool)
        assertNull(s.steps[2].ms)
        assertEquals(3500L, s.expectMs["think"])
        assertEquals("demo-host", s.actor("host:192.0.2.20").name)
        assertEquals("192.0.2.20", s.actor("host:192.0.2.20").sub)
        assertEquals("unknown", s.actor("unknown").label)
    }

    @Test fun liveElapsedAndTotals() {
        val s = Story.parse(JSONObject(json))
        assertEquals(4900L, s.steps[2].elapsed(t + 9000))
        val tot = s.totals(2, t + 9000)
        assertEquals(9000L, tot.elapsedMs)
        assertEquals(1, tot.modelCalls)
        assertEquals(1, tot.toolCalls)
        assertEquals(1050L, tot.tokens)
        assertEquals(1, tot.hosts)
        assertEquals(9000L, s.span(t + 9000))
    }

    @Test fun phaseStates() {
        val s = Story.parse(JSONObject(json))
        assertEquals(listOf("todo", "done", "now", "todo"), s.phaseStates(2).map { it.second })
        val done = s.copy(live = false, steps = s.steps.map { if (it.running) it.copy(state = "ok", ms = 900) else it })
        assertEquals(listOf("skipped", "done", "done", "skipped"), done.phaseStates(2).map { it.second })
    }

    @Test fun timesAndPace() {
        assertEquals("850 ms", stepTime(850))
        assertEquals("38 s", stepTime(38_000))
        assertEquals("", stepTime(null))
        val s = Story.parse(JSONObject(json))
        assertTrue(stepDelay(s.steps[1]) > stepDelay(s.steps[0].copy(kind = "store")))
        assertEquals("x", StoryActor("a", "agent", "x").name)
    }
}
