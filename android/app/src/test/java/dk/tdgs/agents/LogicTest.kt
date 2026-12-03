package dk.tdgs.agents

import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.Btn
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.Tone
import dk.tdgs.agents.data.agentOutput
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.dispatchLine
import dk.tdgs.agents.data.dispatchHealthLine
import dk.tdgs.agents.data.DispatchState
import dk.tdgs.agents.data.toolLabel
import dk.tdgs.agents.notify.diff
import dk.tdgs.agents.notify.watchdog
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LogicTest {
    private fun ov(pending: String = "[]", attention: String = "[]", recent: String = "[]", dispatches: String = "[]") = Overview.parse(JSONObject("""
        {"agents":[{"slug":"kuma","name":"Uptime Kuma troubleshooter","kind":"kuma","color":"--s2","icon":"pulse","meta":{"active":true}}],
         "pending":$pending,"attention":$attention,"recent":$recent,"dispatches":$dispatches,
         "status":{"success":3},"tokens":{"in":1,"out":2},"approval_timeout":"15","daily":[]}"""))

    private val appr = """[{"id":7,"agent":"kuma","host":"192.0.2.5","command":"systemctl restart x","reason":"restart","status":"pending","requested_at":"2026-11-14T22:00:00+01:00"}]"""
    private val att = """[{"slug":"kuma","ref":"123","kind":"agent_report","title":"x down","monitor":"x","now_up":false,"at":"2026-11-14T19:35:02.357924+01:00"}]"""

    @Test fun firstPollSeedsSilentlyExceptApprovals() {
        val e = diff(ov(appr, att), null)
        assertEquals(1, e.approvals.size)
        assertTrue(e.attention.isEmpty())
        assertTrue("att:kuma:agent_report:123" in e.seen && "appr:7" in e.seen)
    }

    @Test fun newItemsNotifyOnceAndGoneApprovalsCancel() {
        val e1 = diff(ov(appr, att), emptyList())
        assertEquals(1, e1.attention.size)
        val e2 = diff(ov(appr, att), e1.seen)
        assertTrue(e2.approvals.isEmpty() && e2.attention.isEmpty())
        val e3 = diff(ov("[]", att), e2.seen)
        assertEquals(listOf("7"), e3.goneApprovals)
        assertTrue("appr:7" !in e3.seen)
    }

    @Test fun wazuhFindingNotifiesOncePerRun() {
        val finding = """[{"slug":"wazuh","ref":"10","exec_id":"42","kind":"error","count":1}]"""
        val failedRun = """[{"slug":"wazuh","id":"42","status":"error"}]"""
        val first = diff(ov(attention = finding, recent = failedRun), emptyList())
        assertEquals(1, first.attention.size)
        assertTrue(first.failures.isEmpty())

        val repeatedAlert = finding.replace("\"count\":1", "\"count\":2")
        assertTrue(diff(ov(attention = repeatedAlert), first.seen).attention.isEmpty())
        val newRun = finding.replace("\"42\"", "\"43\"")
        assertEquals(1, diff(ov(attention = newRun), first.seen).attention.size)
    }

    @Test fun failedRunsAndDispatches() {
        val rec = """[{"slug":"matrix","id":5,"status":"error","ack":false},{"slug":"matrix","id":6,"status":"success"}]"""
        val dis = """[{"id":4,"slug":"kuma","status":"done","fix_status":"fixed","title":"t"},{"id":5,"status":"running"}]"""
        val e = diff(ov(recent = rec, dispatches = dis), emptyList())
        assertEquals(listOf("5"), e.failures.map { it.id })
        assertEquals(listOf("4"), e.dispatches.map { it.id })
    }

    @Test fun describeKumaStillDown() {
        val d = describe(Attention(org.json.JSONArray(att).getJSONObject(0)))
        assertEquals(Tone.Crit, d.tone)
        assertEquals(Btn.DispatchWith, d.buttons.first())
    }

    @Test fun kumaReportUsesCurrentStateAndReportTitleForMalformedResult() {
        val d = describe(Attention(JSONObject("""{"slug":"kuma","ref":"1","kind":"agent_report","title":"generic title","report_title":"Invalid report format","monitor":"api","now_up":true,"agent_status":"unknown"}""")))
        assertEquals(Tone.Ok, d.tone)
        assertTrue(d.need.contains("wrong format"))
        assertTrue(d.need.contains("api is up now"))
    }

    @Test fun healthMetadataIsPreservedAndUsesCheckKind() {
        val x = Attention(JSONObject("""{"slug":"health","ref":"8","kind":"health_down","title":"stale title","detail":"connection refused","host":"node","check":"api","check_kind":"http","ticket":"INC-H-8"}"""))
        assertEquals("http", x.checkKind)
        assertEquals("INC-H-8", x.ticket)
        val d = describe(x)
        assertTrue(d.need.startsWith("Connection refused."))
        assertTrue(d.need.contains("Check “api” (http) on node."))
        assertTrue(d.need.endsWith("INC-H-8."))
        assertEquals(listOf(Btn.Ack, Btn.Dispatch, Btn.Cmdb), d.buttons)
    }

    @Test fun skippedDispatchDoesNotNotifyAndUnknownStatusHasFallbackText() {
        val skipped = """[{"id":9,"slug":"health","status":"skipped","title":"closed","health_state":"recovered"}]"""
        assertTrue(diff(ov(dispatches = skipped), emptyList()).dispatches.isEmpty())
        assertEquals("mystery", dispatchLine(DispatchState("mystery", 0, null, null, null, null)))
    }

    @Test fun healthDispatchHeadingUsesTheIncidentOutcome() {
        val headings = mapOf("open" to "Health incident is open", "recovered" to "Health check recovered",
            "check removed" to "Health check removed", "ignored" to "Health check closed",
            "resolved by Robin" to "Health check closed")
        headings.forEach { (state, expected) ->
            val row = ov(dispatches = """[{"id":9,"slug":"health","status":"done","health_state":"$state"}]""").dispatches.single()
            assertEquals(expected, dispatchHealthLine(row))
        }
    }

    @Test fun unwrapsLangchainArgs() {
        val l = toolLabel(JSONObject("""{"query":"{\"host\":\"192.0.2.81\",\"command\":\"docker ps\"}"}"""))
        assertEquals("ssh", l.kind); assertEquals("docker ps", l.cmd); assertEquals("192.0.2.81", l.host)
        assertEquals("hi", agentOutput("""{ "reply": "hi" }"""))
    }

    @Test fun scoutRunFailureGetsAcknowledgeNotFindingButtons() {
        val d = describe(Attention(JSONObject("""{"slug":"scout","ref":"813567","kind":"error","title":"Run failed in Due?","error":"column reference manual is ambiguous","error_node":"Due?","later_ok":true}""")))
        assertEquals(Btn.Ack, d.buttons.first())
        assertTrue(Btn.ScoutWatch !in d.buttons && Btn.ScoutRemoveNow !in d.buttons)
        assertEquals(Tone.Ok, d.tone)
    }

    @Test fun wazuhBundleFoldsMembersAndNotifiesOnce() {
        val att = """[{"slug":"wazuh","kind":"wazuh_bundle","ref":"pkg:k","title":"2 CVEs in k on h","count":2,"ids":[1,2],"no_patch":2,"hosts":["h"],"host":"h"},
            {"slug":"wazuh","ref":"1","kind":"needs_action","title":"CVE-1 affects k","bundle":"pkg:k","exec_id":"11"},
            {"slug":"wazuh","ref":"2","kind":"needs_action","title":"CVE-2 affects k","bundle":"pkg:k","exec_id":"12"}]"""
        val o = ov(attention = att)
        assertEquals(2, o.needsYou)
        val b = describe(o.inbox.first { it.isBundle })
        assertEquals(Btn.BWatch, b.buttons.first())
        val ev = diff(o, listOf("seed"))
        assertEquals(listOf("pkg:k"), ev.attention.map { it.ref })
    }

    @Test fun wazuhNoPatchOffersWatchAndErrorsOfferRetry() {
        assertEquals(Btn.WWatch, describe(Attention(JSONObject("""{"slug":"wazuh","ref":"7","title":"x","patch_available":false}"""))).buttons.first())
        val err = describe(Attention(JSONObject("""{"slug":"wazuh","ref":"7","kind":"error","title":"x","detail":"Agent failed"}""")))
        assertEquals(Btn.Reanalyze, err.buttons.first())
        assertTrue(Btn.SnoozeDay !in err.buttons && Btn.SnoozeWeek !in err.buttons)
    }

    @Test fun expiredPlanOffersApproveAndRunAndNotifiesAgain() {
        val plain = Attention(JSONObject("""{"slug":"wazuh","ref":"504","kind":"needs_action","title":"x","exec_id":"9"}"""))
        val saved = Attention(JSONObject("""{"slug":"wazuh","ref":"504","kind":"needs_action","title":"x","exec_id":"9","saved_plan":{"command_id":39,"host":"192.0.2.155","plan":"Repair plan","command":"echo PLAN_CVE_PATCHED"}}"""))
        assertEquals(Btn.ApproveSaved, describe(saved).buttons.first())
        assertTrue(plain.key != saved.key)
    }

    @Test fun selfCheckingPlansHaveNoDeadline() {
        fun plan(extra: String) = Approval.parse(JSONObject(
            """{"id":"5","agent":"dispatcher","host":"192.0.2.23","reason":"Repair plan\nStart it","requested_at":"2026-01-01T00:00:00Z",$extra}"""))
        assertNull(plan(""""command":"[ -x /x ] || { echo PLAN_STALE; exit 1; }"""").expiresAt(15))
        assertNull(plan(""""command":"x","saved":true""").expiresAt(15))
        assertNotNull(plan(""""command":"x"""").expiresAt(15))
    }

    @Test fun wazuhSendAgentReanalysesUnlessARepairCanBePrepared() {
        val plain = describe(Attention(JSONObject("""{"slug":"wazuh","ref":"7","title":"x","severity":"high"}""")))
        assertEquals(Btn.Reanalyze, plain.buttons.first())
        val repair = describe(Attention(JSONObject("""{"slug":"wazuh","ref":"7","title":"x","can_prepare_repair":true}""")))
        assertEquals(Btn.PrepareRepair, repair.buttons.first())
        val scout = describe(Attention(JSONObject("""{"slug":"scout","ref":"3","kind":"scout_changed","title":"t","scout":{"text":"198.51.100.9 has another MAC."}}""")))
        assertEquals(listOf(Btn.ScoutExpected, Btn.ScoutQuiet, Btn.Dispatch, Btn.Cmdb), scout.buttons)
    }

    @Test fun scoutChangedDecisions() {
        assertEquals("approve", Btn.ScoutExpected.scoutDecision)
        assertEquals("dismiss", Btn.ScoutQuiet.scoutDecision)
    }


    @Test fun watchdogQuietWhenFine() {
        val now = 100 * 60_000L
        assertNull(watchdog(now, now, null, now - 3 * 60_000))
        assertNull(watchdog(now, 0, "timeout", null))                 // never had a good poll: settings problem, not an outage
        assertNull(watchdog(now, now - 5 * 60_000, "timeout", null))  // short blip
    }

    @Test fun watchdogFiresWhenHubOrHealthStops() {
        val now = 100 * 60_000L
        assertNotNull(watchdog(now, now - 11 * 60_000, "timeout", null))
        assertNotNull(watchdog(now, now, null, now - 12 * 60_000))
    }

    @Test fun overviewParsesHealthLastCheck() {
        val o = Overview.parse(JSONObject("""{"agents":[],"pending":[],"attention":[],"recent":[],"dispatches":[],"health_last_check":"2026-11-28T19:38:37.347016+01:00"}"""))
        assertNotNull(o.healthLastCheck)
    }
}
