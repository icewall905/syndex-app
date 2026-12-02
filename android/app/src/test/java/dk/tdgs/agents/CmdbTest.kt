package dk.tdgs.agents

import dk.tdgs.agents.data.ciAddr
import dk.tdgs.agents.data.ciEditable
import dk.tdgs.agents.data.ciFallbackName
import dk.tdgs.agents.data.ciType
import dk.tdgs.agents.data.confidencePct
import dk.tdgs.agents.data.describeHistory
import dk.tdgs.agents.data.findLabAddress
import dk.tdgs.agents.data.healthState
import dk.tdgs.agents.data.isLabAddress
import dk.tdgs.agents.data.needsReview
import dk.tdgs.agents.data.relKind
import dk.tdgs.agents.data.relPending
import dk.tdgs.agents.ui.wikiSlug
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.OffsetDateTime

class CmdbTest {
    @Test fun backupGroupsAndWikiSlugs() {
        assertEquals("backup", ciType("group:backup:192.0.2.86:vaultwarden"))
        assertEquals("vaultwarden", ciFallbackName("group:backup:192.0.2.86:vaultwarden"))
        assertEquals("restore-test", wikiSlug("  Restore test! "))   // same as lab_wiki_slug / wikiSlug in common.js
        assertEquals("ok-a-b", wikiSlug("OK: a/b"))
        val old = OffsetDateTime.now().minusMinutes(40).toString()
        assertEquals("stale", healthState("up", old))
        assertEquals("up", healthState("up", old, staleMin = 130))   // hourly backup checks use stale_min
    }

    @Test fun keysMapToTypesNamesAndAddresses() {
        assertEquals("server", ciType("server:192.0.2.7"))
        assertEquals("route", ciType("group:route:192.0.2.2:app.example.net"))
        assertEquals("compose", ciType("group:compose:192.0.2.7:immich"))
        assertEquals("group", ciType("group:misc"))
        assertEquals("nginx:alt", ciFallbackName("service:192.0.2.7:nginx:alt"))
        assertEquals("guest 101", ciFallbackName("guest:192.0.2.5:101"))
        assertEquals("app.example.net", ciFallbackName("group:route:192.0.2.2:app.example.net"))
        assertEquals("192.0.2.5", ciAddr("guest:192.0.2.5:101"))
        assertEquals("", ciAddr("group:cluster:pve"))
        assertTrue(ciEditable("service:192.0.2.7:nginx"))
        assertFalse(ciEditable("group:compose:192.0.2.7:x"))
    }

    @Test fun healthGoesStaleAfterFifteenMinutes() {
        val now = OffsetDateTime.parse("2026-11-27T12:00:00+01:00").toInstant().toEpochMilli()
        assertEquals("unchecked", healthState(null, null, now))
        assertEquals("down", healthState("down", "2026-11-27T11:50:00+01:00", now))
        assertEquals("stale", healthState("up", "2026-11-27T11:40:00+01:00", now))
    }

    @Test fun overviewKpisMatchTheWeb() {
        val s = JSONObject("""{"edges":{"total":200,"verified_fresh":181,"proposed":3,"unverified":4},"gaps":{"open":5}}""")
        assertEquals(91, confidencePct(s.getJSONObject("edges")))
        assertEquals(0, confidencePct(JSONObject("""{"total":0}""")))
        assertEquals(12, needsReview(s))
    }

    @Test fun pendingRelationshipsAndHistoryText() {
        assertTrue(relPending(JSONObject("""{"state":"proposed","confidence":"verified"}""")))
        assertTrue(relPending(JSONObject("""{"state":"current","confidence":"probable"}""")))
        assertFalse(relPending(JSONObject("""{"state":"current","confidence":"verified"}""")))
        assertEquals("Health changed to down", describeHistory(JSONObject("""{"kind":"health","evidence":{"status":"down"}}""")))
        assertEquals("added: nginx runs on this",
            describeHistory(JSONObject("""{"kind":"relation","evidence":{"change":"added","child":"service:192.0.2.7:nginx","relation":"runs_on"}}""")))
        assertEquals("Gap dismissed: no MAC — ok", describeHistory(JSONObject("""{"kind":"gap","evidence":{"change":"dismissed","reason":"no MAC","note":"ok"}}""")))
    }

    @Test fun movedRelationWithoutKind() {
        assertEquals("Moved old → nginx", describeHistory(JSONObject("""{"kind":"relation","evidence":{"change":"moved","from":"server:old","to":"service:192.0.2.7:nginx","source":"refresh"}}""")))
        assertEquals("Moved runs on a → b", describeHistory(JSONObject("""{"kind":"relation","evidence":{"from":"server:a","to":"server:b","kind":"runs_on"}}""")))
        assertEquals("relation", relKind("").label)
    }

    @Test fun labAddresses() {
        assertTrue(isLabAddress("192.0.2.23"))
        assertFalse(isLabAddress("203.0.113.12"))
        assertEquals("198.51.100.11", findLabAddress("moved to 198.51.100.11 last week"))
    }
}
