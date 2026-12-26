package dk.tdgs.agents

import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.AutoRepair
import dk.tdgs.agents.data.Btn
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.Tone
import dk.tdgs.agents.data.agentOutput
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.dispatchLine
import dk.tdgs.agents.data.dispatchHealthLine
import dk.tdgs.agents.data.firstSentence
import dk.tdgs.agents.data.DispatchState
import dk.tdgs.agents.data.planText
import dk.tdgs.agents.data.toolLabel
import dk.tdgs.agents.data.RecentRun
import dk.tdgs.agents.ui.countdownFraction
import dk.tdgs.agents.ui.dayLabel
import dk.tdgs.agents.ui.groupByDay
import dk.tdgs.agents.ui.healthSnoozeMsg
import dk.tdgs.agents.ui.okOr
import dk.tdgs.agents.ui.ringAngle
import java.time.ZoneOffset
import java.time.ZonedDateTime
import dk.tdgs.agents.notify.diff
import dk.tdgs.agents.notify.toldByRepair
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

    @Test fun autoRepairsKeepOnlyRepairPlans() {
        val a = JSONObject("""{"rows":[
          {"id":226,"agent":"dispatcher","class":"repair_plan","ticket":"INC-H-497","title":"sendspin: cannot connect","wrong":"start limit hit",
           "did":"reset-failed and start","result":"Fixed: the plan ran.","result_state":"ok","exec_id":1133,"seen":false,"note":"auto: judge It only clears the start limit","requested_at":"2026-12-04T20:05:00+01:00"},
          {"id":225,"agent":"dispatcher","class":"investigation_judged","notice":null,"seen":true}]}""")
        val rows = AutoRepair.list(a)
        assertEquals(1, rows.size)
        val r = rows[0]
        assertEquals("INC-H-497", r.ticket); assertEquals("ok", r.state); assertEquals("1133", r.execId); assertEquals(false, r.seen)
        assertEquals("sendspin: cannot connect", r.title)
        assertEquals(true, r.judged)
        assertEquals(emptyList<AutoRepair>(), AutoRepair.list(null))
    }

    @Test fun anAutomaticRepairIsNewsOnceItHasAnOutcome() {
        fun ov(id: Int, notice: String?, seen: Boolean = false) = Overview.parse(JSONObject("{\"auto_actions\":{\"rows\":[{\"id\":$id,\"agent\":\"repair-native\"," +
            "\"class\":\"repair_native\",\"exec_id\":8000000000000001,\"seen\":$seen,\"requested_at\":\"2026-01-10T12:00:00Z\",\"notice\":${notice ?: "null"}}]}}"))
        val words = "{\"title\":\"Started web on web1\",\"body\":\"It worked.\",\"level\":\"routine\"}"
        val at = java.time.Instant.parse("2026-01-10T12:00:00Z").toEpochMilli()
        val running = diff(ov(1, null), emptyList(), at)
        assertTrue(running.repairs.isEmpty() && "auto:1" !in running.seen)
        val done = diff(ov(1, words), running.seen, at)
        assertEquals("Started web on web1", done.repairs.single().notice?.title)
        assertTrue(diff(ov(1, words), done.seen, at).repairs.isEmpty())
        // older than the app update, first sign-in, or already marked seen on the web
        assertTrue(diff(ov(1, words), emptyList(), at + 1).repairs.isEmpty())
        assertTrue(diff(ov(1, words), null, at).repairs.isEmpty())
        assertTrue(diff(ov(1, words, seen = true), emptyList(), at).repairs.isEmpty())
        // the agent's own report is not a second notification, unless it says the problem is still there
        fun report(fix: String) = dk.tdgs.agents.data.Dispatch.parse(JSONObject("{\"id\":1,\"status\":\"done\",\"exec_id\":8000000000000001,\"fix_status\":\"$fix\"}"))
        assertTrue(toldByRepair(report("fixed"), done.repairs))
        assertEquals(false, toldByRepair(report("needs_human"), done.repairs))
    }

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

    @Test fun workingAgentsMergesRunningDispatchesAndKeepsTheLiveQueue() {
        val overview = Overview.parse(JSONObject("""
            {
                "agents":[
                    {"slug":"dispatcher","meta":{"running":[{"id":10},{"id":11}]}},
                    {"slug":"overseer","meta":{"running":[{"id":20}]}}
                ],
                "dispatches":[
                    {"id":1,"status":"running","exec_id":10,"title":"Group investigation"},
                    {"id":2,"status":"done","exec_id":11},
                    {"id":3,"status":"running","title":"Starting"},
                    {"id":4,"status":"queued"}
                ],
                "fix_queue":[{"slug":"dispatcher","source":"health","ref":"45","position":1,"title":"Queued group"}]
            }
        """))
        val active = overview.activeAgentRuns()
        assertEquals(listOf("10", "20", null), active.map { it.execId })
        assertEquals("Group investigation", active.first().dispatch?.title)
        assertEquals("45", overview.fixQueue.single().ref)
        assertEquals(1, overview.fixQueue.single().position)
        assertTrue(ov().fixQueue.isEmpty())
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
        assertEquals(listOf(Btn.Dispatch, Btn.Ack, Btn.Cmdb, Btn.HSnoozeDay, Btn.HSnoozeWeek, Btn.HIgnore), d.buttons)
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

    private fun approval(cls: String, reason: String, command: String) = Approval.parse(JSONObject(
        """{"id":"9","agent":"dispatcher","host":"192.0.2.23","class":"$cls","reason":${JSONObject.quote(reason)},"command":${JSONObject.quote(command)},"requested_at":"2026-01-01T00:00:00Z"}"""))

    @Test fun planTextShowsTheChangeNotTheScript() {
        val t = planText(approval("repair_plan", "Repair plan\nIssue: The router container is gone, so app.example.net answers 502.\nChange: Start only the api-router service of the llm-proxies stack.\nVerification: The route answers 200.",
            "[ -f /opt/compose/x.yml ] || { echo PLAN_STALE; exit 1; }\nsudo -n docker compose up -d api-router"))
        assertEquals("The router container is gone, so app.example.net answers 502.", t.why)
        assertEquals("Start only the api-router service of the llm-proxies stack.", t.does)
        assertEquals(false, t.command)
        assertEquals("Issue: The router container is gone, so app.example.net answers 502.\nChange: Start only the api-router service of the llm-proxies stack.\nVerification: The route answers 200.", t.all)
        assertEquals("Restart the unit and wait until it answers.", // a value that continues on the next line
            planText(approval("repair_plan", "Repair plan\nChange: Restart the unit\nand wait until it answers.", "true")).does)
    }

    @Test fun planTextKeepsTheLeadBeforeTheIssue() {
        val t = planText(approval("repair_plan", "Repair plan\nFix and snooze for 7 days\nTemporary mitigation - no patch for this host yet.\nIssue: Glances serves its API on every interface.\nChange: Rebind the API to loopback.", "echo ok"))
        assertEquals("Fix and snooze for 7 days\nTemporary mitigation - no patch for this host yet.", t.why)
        assertEquals("Rebind the API to loopback.", t.does)
    }

    @Test fun planTextDropsAQualifiedTitleAndKeepsAProsePlan() {
        val cve = planText(approval("repair_native", "Repair plan (CVE mitigation)\nIssue: Blocking an unused module mitigates one CVE.\nChange: Block kernel module sch_fiction with /etc/modprobe.d/syndex-cve.conf.",
            "[ -z \"$(grep ^sch_fiction /proc/modules)\" ] || exit 1\nprintf 'install sch_fiction /bin/false\\n' | sudo -n tee /etc/modprobe.d/syndex-cve.conf"))
        assertEquals("Blocking an unused module mitigates one CVE.", cve.why); assertEquals(false, cve.command)
        assertEquals("Block kernel module sch_fiction with /etc/modprobe.d/syndex-cve.conf.", cve.does)
        val prose = "Patch agent: db.example.net (198.51.100.8, debian 12, lxc). Why this needs you: reboot required. The script runs apt-get dist-upgrade and reboots one minute after PLAN_OK."
        val p = planText(approval("repair_plan", prose, "sudo -n apt-get dist-upgrade || exit 1\nsudo -n shutdown -r +1"))
        assertNull(p.why); assertEquals(prose, p.does); assertEquals(false, p.command); assertEquals(prose, p.all)
    }

    @Test fun cmdbReviewListsItsDecisionsWithoutTheGuardLine() {
        val a = approval("cmdb_change", "Repair plan\nReview the proposed CMDB changes",
            "PLAN_STALE: the review stops if the evidence changed.\n\nApprove runs_on service:192.0.2.5:web → server:192.0.2.5\nApprove runs_on service:192.0.2.5:web → server:192.0.2.5: the service's own check answers 200 with 0 fails, the parent server is up and fresh, the link was seen a moment ago, and the subject has 0 open gaps.\n\nRe-discover gap 72 (exposed_by)\nGap 72 has no entity for the backend, so the gap is rediscovered. Nothing else changes.")
        assertEquals(true, a.cmdbChange); assertEquals(false, a.flagged)
        val t = planText(a)
        assertEquals("Review the proposed CMDB changes", t.why); assertEquals(false, t.command)
        // a long reason ends at its last clause, so that every decision fits the card
        assertEquals("Approve runs_on service:192.0.2.5:web → server:192.0.2.5\nThe service's own check answers 200 with 0 fails, the parent server is up and fresh, the link was seen a moment ago…\n\nRe-discover gap 72 (exposed_by)\nGap 72 has no entity for the backend, so the gap is rediscovered.", t.does)
    }

    @Test fun flaggedCommandsStayExact() {
        val t = planText(approval("dangerous", "Piping remote content to shell", "curl -s https://packages.example.net/x.sh | sudo bash"))
        assertEquals(true, t.command); assertNull(t.why)
        assertEquals("curl -s https://packages.example.net/x.sh | sudo bash", t.does)
        // a hub that does not send the class: the exact command is the safe choice
        assertEquals(true, Approval.parse(JSONObject("""{"id":"1","agent":"kuma","host":"192.0.2.5","command":"systemctl restart x","reason":"restart"}""")).flagged)
    }

    @Test fun patchBatchListsItsHosts() {
        val t = planText(approval("patch_batch", "Patch 3 hosts", "192.0.2.8\n192.0.2.9\n192.0.2.10"))
        assertEquals("Patch 3 hosts", t.why); assertEquals("192.0.2.8\n192.0.2.9\n192.0.2.10", t.does); assertEquals(false, t.command)
    }

    @Test fun firstSentenceStopsAtTheFirstPeriodOrAtAWord() {
        assertEquals("The link is fresh.", firstSentence("The link is fresh. The parent is up.", 200))
        assertEquals("The subject has 0 open gaps and 11 sibling links…",
            firstSentence("The subject has 0 open gaps and 11 sibling links on the same host answer", 50))
        assertEquals("The link is fresh…", firstSentence("The link is fresh, the parent is up, and 11 siblings exist. More.", 20))
        // the last word when the only comma sits too far back
        assertEquals("A, very long reason without…", firstSentence("A, very long reason without any further commas here. More.", 30))
        assertEquals("Restarts the unit.", planText(approval("repair_plan", "Repair plan\nChange: restarts the unit.", "true")).does) // sentence case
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

    @Test fun healthIncidentOffersSnoozeAndIgnore() {
        val d = describe(Attention(JSONObject("""{"slug":"health","ref":"8","kind":"health_down","title":"t","check":"api"}""")))
        assertEquals(Btn.Dispatch, d.buttons.first())
        assertEquals(listOf(1, 7, 0), listOf(Btn.HSnoozeDay, Btn.HSnoozeWeek, Btn.HIgnore).map { it.healthDays })
        assertNull(Btn.Ack.healthDays)
        assertEquals("Snooze 7 days", Btn.HSnoozeWeek.label)
        assertEquals("Ignored until it recovers", healthSnoozeMsg(0))
        assertEquals("Snoozed for 1 day", healthSnoozeMsg(1))
        assertEquals("Snoozed for 7 days", healthSnoozeMsg(7))
    }

    @Test fun kumaSavedPlanCanBeRunOrDismissed() {
        val x = Attention(JSONObject("""{"slug":"kuma","ref":"5","kind":"agent_report","title":"t","saved_plan":{"command_id":"42","host":"h","command":"echo PLAN_STALE"}}"""))
        assertEquals(listOf(Btn.ApproveSaved, Btn.DismissSaved, Btn.Open), describe(x).buttons)
    }

    @Test fun refusedActionsAreReportedNotCelebrated() {
        assertEquals("Dismissed", okOr(JSONObject("""{"ok":true}"""), "Dismissed"))
        assertEquals("Dismissed", okOr(JSONObject("{}"), "Dismissed"))
        assertEquals("Not done: this saved plan is no longer actionable", okOr(JSONObject("""{"ok":false,"error":"this saved plan is no longer actionable"}"""), "Running"))
    }

    @Test fun countdownRingEmptiesTowardsTheDeadline() {
        assertEquals(1f, countdownFraction(900, 15), 0.001f)
        assertEquals(0.5f, countdownFraction(450, 15), 0.001f)
        assertEquals(0f, countdownFraction(-5, 15), 0.001f)
        assertEquals(0f, countdownFraction(100, 0), 0.001f)
    }

    @Test fun historyDayLabels() {
        val z = ZoneOffset.UTC
        val now = ZonedDateTime.of(2026, 12, 3, 9, 0, 0, 0, z).toInstant().toEpochMilli()
        fun at(y: Int, m: Int, d: Int, h: Int = 12) = ZonedDateTime.of(y, m, d, h, 0, 0, 0, z).toInstant().toEpochMilli()
        assertEquals("Today", dayLabel(at(2026, 12, 3, 0), now, z))
        assertEquals("Yesterday", dayLabel(at(2026, 12, 2, 23), now, z))
        assertEquals("Mon 30 Nov", dayLabel(at(2026, 11, 30), now, z))
        assertEquals("Wed 31 Dec 2025", dayLabel(at(2025, 12, 31), now, z))
        assertEquals("Earlier", dayLabel(null, now, z))
    }

    @Test fun historyGroupsConsecutiveRunsByDay() {
        val z = ZoneOffset.UTC
        val now = ZonedDateTime.of(2026, 12, 3, 9, 0, 0, 0, z).toInstant().toEpochMilli()
        fun run(id: String, at: String) = RecentRun.parse(JSONObject("""{"slug":"kuma","id":"$id","status":"success","at":"$at"}"""))
        val g = groupByDay(listOf(run("3", "2026-12-03T08:00:00Z"), run("2", "2026-12-03T01:00:00Z"), run("1", "2026-12-02T10:00:00Z")), now, z)
        assertEquals(listOf("Today", "Yesterday"), g.map { it.first })
        assertEquals(listOf("3", "2"), g[0].second.map { it.id })
    }

    @Test fun syndicateRingStartsAtTheTop() {
        assertEquals(-Math.PI / 2, ringAngle(0, 6), 1e-9)
        assertEquals(Math.PI / 2, ringAngle(3, 6), 1e-9)
        assertEquals(-Math.PI / 2, ringAngle(0, 0), 1e-9)
    }

    @Test fun clearedItemStaysHiddenUntilTheDataIsNewer() {
        val o = ov(pending = """[{"id":"7","command":"x"}]""", attention = """[{"slug":"kuma","kind":"k","ref":"1"}]""")
        val cleared = mapOf("appr:7" to 100_000L)
        // a poll already in flight, a stale snapshot, and a read that may have started before the click
        for (at in listOf(90_000L, 100_000L, 104_000L)) assertEquals(setOf("appr:7"), o.copy(readAt = at).hiddenKeys(cleared))
        assertEquals(1, o.needsYou(setOf("appr:7")))
        // still listed in newer data: it really needs an answer again
        assertEquals(emptySet<String>(), o.copy(readAt = 120_000).hiddenKeys(cleared))
        assertEquals(setOf("appr:7"), o.copy(readAt = 120_000).hiddenKeys(mapOf("appr:7" to Overview.CLEARING)))
    }

    @Test fun approvedSavedPlanStaysHiddenWhileItRuns() {
        val plan = Approval.parse(JSONObject("""{"id":"7","command":"x"}"""))
        val o = ov().copy(readAt = 120_000)
        val cleared = mapOf("appr:7" to 100_000L)
        assertEquals(setOf("appr:7"), o.copy(late = listOf(plan.copy(lateStatus = "running"))).hiddenKeys(cleared))
        assertEquals(emptySet<String>(), o.copy(late = listOf(plan.copy(lateStatus = "failed"))).hiddenKeys(cleared))
    }

    @Test fun hiddenBundleTakesItsMembersAlong() {
        val o = ov(attention = """[{"slug":"wazuh","kind":"wazuh_bundle","ref":"b"},{"slug":"wazuh","kind":"w","ref":"1","bundle":"b"},
            {"slug":"wazuh","kind":"w","ref":"2"}]""")
        assertEquals(listOf("2"), o.visibleInbox(setOf("att:wazuh:wazuh_bundle:b")).map { it.ref })
    }
}

/** Parsers for the Security, Uptime, Devices, Metrics and Map screens (shapes from the hub's web pages). */
class FeatureParityParsersTest {
    private fun j(s: String) = org.json.JSONObject(s)

    @Test fun wazuhStatsParse() {
        val s = dk.tdgs.agents.data.parseWazuhStats(j("""{"kpi":{"events_24h":12,"needs_action":2,"fp_rules":1},
            "settings":{"max_analyses_per_hour":6,"notify_min_severity":"high"},"status":{"needs_action":2,"error":1},
            "groups":[{"id":7,"agent":"web1","rule_id":"5710","max_level":10,"count":3,"status":"needs_action","severity":"high",
              "description":"sshd: attempt","summary":"Brute force","last_seen":"2026-11-14T19:35:02+01:00"},
             {"id":8,"agent":"db1","rule_id":"1","status":"error","recheck_requested_at":"2026-11-14T19:35:02+01:00"},
             {"id":9,"agent":"db1","rule_id":"2","status":"needs_action","snoozed_until":"2026-11-15T19:35:02+01:00"}],
            "fp_rules":[{"id":3,"active":true,"rule_id":"5710","agent":null,"hits":4}],
            "daily":[{"day":"2026-11-14","analyzed":2,"false_positive":5}],"top_agents":[{"agent":"web1","n":9}],"top_rules":[{"rule_id":"5710","description":"x","n":9}]}"""))
        assertEquals(12L, s.kpi.events24h)
        assertEquals(1L, s.triageErrors)
        assertEquals(listOf("needs_action", "recheck", "snoozed"), s.issues.map { it.display })
        assertEquals("Brute force", s.issues[0].summary)
        assertEquals(null, s.fpRules[0].agent)
        assertEquals(5L, s.daily[0].second["false_positive"])
        assertEquals("6", s.maxPerHour)
    }

    @Test fun wazuhEventsAndDetail() {
        val ev = dk.tdgs.agents.data.parseWazuhEvents(j("""{"events":[{"at":"2026-11-14T19:35:02+01:00","agent":"web1","rule_id":"5710","level":10,
            "disposition":"analyzed","group_id":7,"group_status":"known","full_log":"Failed password"},{"agent":"x","rule_id":"1","group_id":null}]}"""))
        assertEquals(7L, ev[0].groupId); assertNull(ev[1].groupId); assertEquals("Failed password", ev[0].log)
        val d = dk.tdgs.agents.data.parseWazuhDetail(j("""{"group":{"id":7,"agent":"web1","rule_id":"5710","status":"needs_action","description":"sshd",
            "root_cause":"bots","evidence":["ss -tn",{"cmd":"x"}],"recommendations":[{"action":"block","risk":"low","command":"ufw deny"}],"confidence":0.8},
            "timeline":[{"id":1,"kind":"note","actor":"human","text":"hi","ts":"2026-11-14T19:35:02+01:00"},
              {"id":2,"kind":"investigation","status":"running","text":"still?","data":{"answer":"yes"}},
              {"id":3,"kind":"status","data":{"to":"resolved"}}],
            "host_context":"GPU box","fp_rule":null,"events":[{"received_at":"2026-11-14T19:35:02+01:00","full_log":"l"}]}"""))
        assertEquals(2, d.evidence.size); assertEquals("ufw deny", d.recs[0].command)
        assertTrue(d.checkRunning); assertEquals("Marked resolved", d.timeline[2].title); assertTrue(d.timeline[0].human)
        assertEquals("still?\n\nyes", d.timeline[1].body)
        assertEquals(listOf("snooze_day", "snooze_week", "reanalyze", "mark_known", "mark_fp", "resolve"), dk.tdgs.agents.data.wazuhActions(d))
        assertEquals("GPU box", d.hostContext); assertNull(d.fpRule)
    }

    @Test fun kumaViewAndMonitor() {
        val v = dk.tdgs.agents.data.parseKumaView(j("""{"kpi":{"runs":10,"down_now":1,"attention":2},"approval_mode":"block","approval_timeout":"20",
            "pending":[{"id":5,"agent":"kuma","host":"h","command":"c"}],"muted":[{"monitor":"nas","until":null,"reason":"noisy"}],
            "down_now":[{"monitor":"web","since":"2026-11-14T19:35:02+01:00","outcome":"Still down"}],
            "monitors":[{"monitor":"web","state":"down","down":3,"agent":1}],"outcomes":{"Short blip":4,"Back up":9},
            "runs":[{"id":11,"monitor":"web","group":"Agent investigated","attention":true,"ack":false,"msg":"down","secs":30}]}"""))
        assertTrue(!v.asks); assertEquals(20, v.timeout); assertEquals("5", v.pending[0].id)
        assertNull(v.muted[0].until); assertEquals("Back up", v.outcomes[0].first)
        assertTrue(v.runs[0].needsYou); assertEquals("down", v.runs[0].title); assertEquals(30L, v.runs[0].secs)
        val m = dk.tdgs.agents.data.parseKumaMonitor(j("""{"notes":[{"id":1,"body":"maint","at":"2026-11-14T19:35:02+01:00"}],"runs":[{"id":2,"group":"Short blip","title":"t"}]}"""))
        assertEquals("1", m.notes[0].id); assertEquals("Short blip", m.runs[0].group)
    }

    @Test fun scoutDevices() {
        val d = dk.tdgs.agents.data.parseScoutDevices(j("""{"queue":2,"devices":[
            {"id":1,"ident":"aa:bb","mac":"aa:bb","vendor":"Acme","addr":"192.0.2.9","addrs":["192.0.2.9","192.0.2.10"],"flags":{"active":true,"new":true,"quiet":false},"scanned_at":"2026-11-14T19:35:02+01:00","open_ports":3},
            {"id":2,"ident":"wg:abc","cmdb":"laptop","flags":{"unidentified":false,"quiet":true}}]}"""))
        assertEquals("Acme", d.devices[0].label); assertEquals("laptop", d.devices[1].label)
        assertEquals(setOf("active", "new"), d.devices[0].flags); assertTrue(d.devices[1].wireguard)
        assertEquals(1, d.count("new")); assertEquals(2, d.count("all")); assertEquals(3L, d.devices[0].openPorts)
        assertTrue(d.devices[0].matches("all", "192.0.2.10")); assertTrue(!d.devices[0].matches("quiet", ""))
        val x = dk.tdgs.agents.data.parseDeviceDetail(j("""{"device":{"last_addr":"192.0.2.9","cmdb_name":"nas","entity":"server:192.0.2.9","os":"Linux","os_accuracy":95},
            "services":[{"proto":"tcp","port":22,"service":"ssh","product":"OpenSSH"},{"proto":"tcp","port":80,"gone_at":"2026-11-14T19:35:02+01:00"}],
            "addrs":[{"addr":"192.0.2.9","source":"arp"}],"findings":[],"history":[{"field":"last_addr","old":"a","new":"b","source":"dhcp"}],"scans":[{"state":"done","reason":"new","mode":"careful"}]}"""))
        assertEquals("nas", x.title); assertEquals(1, x.open.size); assertEquals("ssh OpenSSH", x.open[0].what); assertEquals(1, x.gone.size)
        assertEquals("last addr", x.history[0].field); assertEquals(95, x.osAccuracy)
    }

    @Test fun metricsParse() {
        val a = dk.tdgs.agents.data.parseMetricAgents(j("""{"status":"success","data":{"resultType":"vector","result":[
            {"metric":{"agent":"zeta"},"value":[1,"1"]},{"metric":{"agent":"alpha"},"value":[1,"0"]}]}}"""))
        assertEquals(listOf("alpha", "zeta"), a.map { it.name }); assertTrue(!a[0].live && a[1].live)
        val s = dk.tdgs.agents.data.parseMetricSeries(j("""{"status":"success","data":{"resultType":"matrix","result":[
            {"metric":{"mount":"/","device":"sda1"},"values":[[100,"1.5"],[160,"NaN"],[220,"2"]]},{"metric":{},"values":[]}]}}"""), "CPU")
        assertEquals("/ · sda1", s[0].name); assertEquals(listOf(100L to 1.5, 220L to 2.0), s[0].points); assertEquals("CPU", s[1].name)
        assertEquals(listOf(0.0, 25.0, 50.0, 75.0, 100.0), dk.tdgs.agents.data.niceTicks(0.0, 100.0, 4))
        assertEquals(listOf(0.0, 0.5, 1.0), dk.tdgs.agents.data.niceTicks(0.0, 1.0, 2))
        assertEquals("12.3k", dk.tdgs.agents.data.fmtMetric(12_345.0)); assertEquals("42", dk.tdgs.agents.data.fmtMetric(42.0)); assertEquals("3.14", dk.tdgs.agents.data.fmtMetric(3.14159))
    }

    @Test fun topologyParseAndLayout() {
        val now = dk.tdgs.agents.data.parseTime("2026-11-14T19:40:00+01:00")!!
        val t = dk.tdgs.agents.data.parseTopology(j("""{"focus":"server:192.0.2.1","nodes":[
            {"key":"server:192.0.2.1","type":"server","name":"pve","dist":0,"health":{"status":"up","checked_at":"2026-11-14T19:35:00+01:00"}},
            {"key":"guest:192.0.2.1:101","type":"guest","name":"web","dist":1,"health":{"status":"up","checked_at":"2026-11-14T18:00:00+01:00"}},
            {"key":"service:192.0.2.5:nginx","type":"service","name":"nginx","dist":2,"runtime_state":"exited"}],
            "edges":[{"child":"guest:192.0.2.1:101","parent":"server:192.0.2.1","kind":"hosted_on","state":"current","confidence":"verified"},
                     {"child":"service:192.0.2.5:nginx","parent":"guest:192.0.2.1:101","kind":"runs_on","state":"proposed"}],
            "gaps":[{"subject":"service:192.0.2.5:nginx"}]}"""), now)
        assertEquals(listOf("up", "stale", "unchecked"), t.nodes.map { it.health })
        assertTrue(t.nodes[2].stopped); assertTrue(t.edges[0].verified); assertTrue(!t.edges[1].verified)
        assertEquals(setOf("service:192.0.2.5:nginx"), t.gaps)
        val p = dk.tdgs.agents.data.radialLayout(t)
        assertEquals(0f to 0f, p["server:192.0.2.1"])
        val r1 = p.getValue("guest:192.0.2.1:101").let { kotlin.math.hypot(it.first, it.second) }
        val r2 = p.getValue("service:192.0.2.5:nginx").let { kotlin.math.hypot(it.first, it.second) }
        assertTrue(r1 > 0f && r2 > r1)
        assertEquals(p, dk.tdgs.agents.data.radialLayout(t)) // deterministic
        val slug = j(dk.tdgs.agents.data.topologySlug("server:192.0.2.1", 9))
        assertEquals(4, slug.getInt("depth")); assertTrue(slug.getBoolean("groups"))
    }
}
