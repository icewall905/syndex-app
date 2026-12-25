package dk.tdgs.agents

import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.HealthClosed
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.notify.HOLD_MS
import dk.tdgs.agents.notify.HealthNote
import dk.tdgs.agents.notify.approvalNotice
import dk.tdgs.agents.notify.decodeNotes
import dk.tdgs.agents.notify.diff
import dk.tdgs.agents.notify.digestNotice
import dk.tdgs.agents.notify.encodeNotes
import dk.tdgs.agents.notify.healthPlan
import dk.tdgs.agents.notify.noticeOf
import dk.tdgs.agents.notify.recoveredNotice
import java.time.Instant
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What notifications say, and when they sound. */
class NoticeTest {
    private val t0 = 1_780_000_000_000L
    private fun health(critical: Boolean = false, cause: String? = null, escalated: Long? = null) = Attention(JSONObject()
        .put("slug", "health").put("ref", "7").put("kind", "health_down").put("title", "x").put("at", Instant.ofEpochMilli(t0).toString())
        .put("escalated_at", escalated?.let { Instant.ofEpochMilli(it).toString() } ?: JSONObject.NULL)
        .put("notice", JSONObject().put("title", "photos: app not answering (502)").put("body", "The app behind the proxy is not running.")
            .put("critical", critical).put("ticket", "INC-H-7").put("cause", cause ?: JSONObject.NULL)))
    private val closed = HealthClosed.parse(JSONObject("""{"ref":"7","resolution":"recovered","minutes":8,"notice":{"title":"photos: app not answering (502)","body":"b"}}"""))

    @Test fun aShortOutageNeverSounds() {
        val a = healthPlan(listOf(health()), emptyList(), emptyMap(), emptyList(), t0 + 30_000)
        assertEquals(listOf(false to false), a.posts.map { it.sound to it.update })
        assertTrue(healthPlan(listOf(health()), emptyList(), a.notes, emptyList(), t0 + 60_000).posts.isEmpty())
        val b = healthPlan(emptyList(), listOf(closed), a.notes, emptyList(), t0 + 8 * 60_000)
        assertEquals(listOf("7"), b.recovered.map { it.ref }); assertTrue(b.posts.isEmpty()); assertTrue(b.notes.isEmpty())
        assertTrue(healthPlan(emptyList(), listOf(closed), b.notes, emptyList(), t0 + 9 * 60_000).recovered.isEmpty())
    }

    @Test fun aLongOutageSoundsOnceAndAgainWhenItEscalates() {
        var notes = healthPlan(listOf(health()), emptyList(), emptyMap(), emptyList(), t0).notes
        val late = healthPlan(listOf(health()), emptyList(), notes, emptyList(), t0 + HOLD_MS)
        assertEquals(listOf(true), late.posts.map { it.sound })
        assertTrue(healthPlan(listOf(health()), emptyList(), late.notes, emptyList(), t0 + 2 * HOLD_MS).posts.isEmpty())
        // the cause arrives: the notification changes silently, and stays away if it was dismissed
        val cause = healthPlan(listOf(health(cause = "Disk full")), emptyList(), late.notes, emptyList(), t0 + 2 * HOLD_MS)
        assertEquals(listOf(false to true), cause.posts.map { it.sound to it.update })
        notes = cause.notes
        val esc = health(cause = "Disk full", escalated = t0 + 3 * HOLD_MS)
        val up = healthPlan(listOf(esc), emptyList(), notes, emptyList(), t0 + 3 * HOLD_MS)
        assertEquals(listOf(true), up.posts.map { it.sound })
        assertTrue(healthPlan(listOf(esc), emptyList(), up.notes, emptyList(), t0 + 4 * HOLD_MS).posts.isEmpty())
    }

    @Test fun aCriticalCheckSoundsAtOnce() =
        assertEquals(listOf(true), healthPlan(listOf(health(critical = true)), emptyList(), emptyMap(), emptyList(), t0).posts.map { it.sound })

    @Test fun theHubDecidesWhenAnOutageIsNews() {
        fun hub(hold: Boolean, cause: String? = null) = health(cause = cause).let { it.raw.getJSONObject("notice").put("hold", hold); Attention(it.raw) }
        val ov = Overview.parse(JSONObject().put("attention", org.json.JSONArray().put(hub(true).raw)))
        val seen = diff(ov, emptyList()).seen
        assertFalse(hub(true).key in seen)   // or it would count as already announced later
        val held = healthPlan(listOf(hub(true)), emptyList(), emptyMap(), seen, t0 + 2 * HOLD_MS)
        assertTrue(held.posts.isEmpty()); assertTrue(held.notes.isEmpty())
        // recovered before it was announced: nothing to take back
        assertTrue(healthPlan(emptyList(), listOf(closed), held.notes, seen, t0 + 60_000).recovered.isEmpty())
        // one notification, with sound and the result, also when the hub lifts the hold early
        val told = healthPlan(listOf(hub(false, "Model still loading")), emptyList(), held.notes, seen, t0 + 60_000)
        assertEquals(listOf(true to false), told.posts.map { it.sound to it.update })
        assertTrue(healthPlan(listOf(hub(false, "Model still loading")), emptyList(), told.notes, seen, t0 + 2 * HOLD_MS).posts.isEmpty())
        // announced before (an older hub): updates go on
        assertEquals(1, healthPlan(listOf(hub(true, "x")), emptyList(), mapOf("7" to HealthNote(true, null, 0)), seen, t0).posts.size)
    }

    @Test fun signInAndUpgradeStayQuiet() {
        val first = healthPlan(listOf(health()), emptyList(), emptyMap(), null, t0 + 2 * HOLD_MS)
        assertTrue(first.posts.isEmpty()); assertTrue(first.notes.getValue("7").alerted)
        assertTrue(healthPlan(listOf(health()), emptyList(), emptyMap(), listOf(health().key), t0 + 2 * HOLD_MS).posts.isEmpty())
        // the plain Inbox path leaves health incidents to healthPlan
        val ov = Overview.parse(JSONObject().put("attention", org.json.JSONArray().put(health().raw)))
        assertTrue(diff(ov, emptyList()).attention.isEmpty())
    }

    @Test fun notesSurviveStorage() {
        val n = mapOf("7" to HealthNote(true, null, -5), "8" to HealthNote(false, t0, 3))
        assertEquals(n, decodeNotes(encodeNotes(n))); assertEquals(emptyMap<String, HealthNote>(), decodeNotes(""))
    }

    @Test fun theCollapsedLineIsTheMostUsefulOne() {
        val n = noticeOf(health(cause = "The disk is full"), "Health")
        assertEquals("The disk is full", n.line)
        assertEquals("The app behind the proxy is not running.\nCause: The disk is full\nINC-H-7", n.full)
        assertEquals("Clear the cache", n.copy(next = "Clear the cache").line)
        // an older hub sends no notice
        val old = noticeOf(Attention(JSONObject("""{"slug":"health","ref":"1","kind":"health_down","title":"web is down","detail":"HTTP 500"}""")), "health")
        assertEquals("web is down", old.title); assertTrue(old.line.isNotBlank())
    }

    @Test fun recoveryNamesTheFaultAndItsLength() {
        recoveredNotice(closed).let { assertEquals("photos recovered", it.title); assertEquals("App not answering (502) · lasted 8 min", it.line) }
        assertEquals("lasted 1 h 5 min", recoveredNotice(closed.copy(minutes = 65)).body.substringAfter("· "))
        assertEquals("Recovered: Outage on several hosts", recoveredNotice(closed.copy(notice = closed.notice!!.copy(title = "Outage on several hosts"))).title)
    }

    @Test fun aBurstSaysWhatItIsAbout() {
        val n = noticeOf(health(), "Health")
        assertEquals("4 devices went quiet", digestNotice(listOf(n), setOf("scout"), setOf("scout_missing"), 4).title)
        assertEquals("5 security findings", digestNotice(listOf(n), setOf("wazuh"), setOf("needs_action"), 5).title)
        assertEquals("3 new Inbox items", digestNotice(listOf(n), setOf("wazuh", "kuma"), setOf("error"), 3).title)
    }

    private fun approval(cls: String, reason: String, command: String, service: String? = null) = Approval.parse(JSONObject()
        .put("id", 1).put("agent", "overseer").put("host", "web1").put("class", cls).put("reason", reason).put("command", command)
        .put("service", service ?: JSONObject.NULL).put("status", "pending"))

    @Test fun approvalsSayWhatYesDoes() {
        fun cmdb(c: String) = approvalNotice(approval("cmdb_change", "Repair plan\nReview the proposed CMDB changes", "PLAN_STALE: guard.\n\n$c"), "Overseer")
        cmdb("Approve runs_on service:192.0.2.5:web → server:192.0.2.5\nThe check answers.").let {
            assertEquals("Approve CMDB link?", it.title); assertEquals("web runs on 192.0.2.5", it.body); assertEquals("The check answers.", it.cause) }
        cmdb("Reject depends_on service:192.0.2.5:web → server:192.0.2.6").let {
            assertEquals("Remove CMDB link?", it.title); assertEquals("Not true: web depends on 192.0.2.6", it.body) }
        cmdb("Approve (keep) resolves_to guest:192.0.2.10:107 → server:192.0.2.79").let { assertEquals("guest 107 on 192.0.2.10 is 192.0.2.79", it.body) }
        cmdb("Re-discover gap 72 (exposed_by)").let { assertEquals("Rescan the CMDB?", it.title); assertFalse("72" in it.body) }
        assertEquals("Approve 2 CMDB changes?", cmdb("Approve runs_on service:192.0.2.5:web → server:192.0.2.5\n\nRe-discover gap 72 (exposed_by)").title)
        approvalNotice(approval("repair_plan", "Repair plan\nDisk is full.\nChange: clear the apt cache", "set -e; apt-get clean"), "Kuma").let {
            assertEquals("Repair web1?", it.title); assertEquals("Clear the apt cache", it.body) }
        approvalNotice(approval("dangerous", "restart", "systemctl restart x"), "Kuma").let {
            assertEquals("Run a command on web1?", it.title); assertEquals("$ systemctl restart x\nAsked by Kuma, flagged as: restart", it.body) }
    }
}
