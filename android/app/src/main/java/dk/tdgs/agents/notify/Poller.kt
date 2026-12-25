package dk.tdgs.agents.notify

import android.content.Context
import dk.tdgs.agents.data.Api
import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.AutoRepair
import dk.tdgs.agents.data.Dispatch
import dk.tdgs.agents.data.Overview
import dk.tdgs.agents.data.Prefs
import dk.tdgs.agents.data.RecentRun
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** What changed since the last poll. Pure, so it is unit-tested. */
data class Events(
    val approvals: List<Approval>, val attention: List<Attention>, val dispatches: List<Dispatch>,
    val failures: List<RecentRun>, val goneApprovals: List<String>, val seen: List<String>,
    val repairs: List<AutoRepair> = emptyList(),
)

/** [repairsSince]: automatic repairs started before this are remembered silently. */
fun diff(ov: Overview, seenBefore: List<String>?, repairsSince: Long = 0): Events {
    val first = seenBefore == null
    val seen = LinkedHashSet(seenBefore ?: emptyList())
    val pendingKeys = ov.pending.map { "appr:${it.id}" }.toSet()
    // approvals are urgent: notify even on the very first poll
    val approvals = ov.pending.filter { "appr:${it.id}" !in seen }
    val gone = seen.filter { it.startsWith("appr:") && it !in pendingKeys }.map { it.removePrefix("appr:") }
    // health incidents have their own life cycle (healthPlan); a Wazuh finding inside a bundle is announced by its bundle row, not on its own
    val bundles = ov.inbox.filter { it.isBundle }.map { it.ref }.toSet()
    val attention = ov.inbox.filter { it.slug != "health" && it.key !in seen && (it.bundle == null || it.bundle !in bundles) }
    val finished = ov.dispatches.filter { it.status == "done" || it.status == "failed" }
    val dispatches = finished.filter { "disp:${it.id}" !in seen && !it.planDecided }
    val wazuhFindings = ov.inbox.filter { it.slug == "wazuh" }.mapNotNull { it.execId }.toSet()
    val failures = ov.recent.filter {
        it.failed && !it.ack && "fail:${it.slug}:${it.id}" !in seen &&
            (it.slug != "wazuh" || it.id !in wazuhFindings)
    }
    // a repair is news once it has an outcome (the hub then sends its words)
    val done = ov.autoRepairs.filter { it.notice != null }
    val repairs = done.filter { "auto:${it.id}" !in seen && !it.seen && (it.at ?: 0) >= repairsSince }
    done.map { "auto:${it.id}" }.let { keys -> seen.removeAll(keys.toSet()); seen += keys } // moved to the end: they stay listed for 7 days
    seen.removeAll(gone.map { "appr:$it" }.toSet())
    seen += pendingKeys
    seen += ov.inbox.filterNot { it.held }.map { it.key }
    seen += finished.map { "disp:${it.id}" }
    seen += ov.recent.filter { it.failed }.map { "fail:${it.slug}:${it.id}" }
    return if (first) Events(approvals, emptyList(), emptyList(), emptyList(), emptyList(), seen.toList())
    else Events(approvals, attention, dispatches, failures, gone, seen.toList(), repairs)
}

/** The repair notification already tells this story, unless the agent's report says the problem is still there. */
fun toldByRepair(d: Dispatch, repairs: List<AutoRepair>) = d.execId != null && d.fixStatus in setOf("fixed", "not_needed") &&
    repairs.any { it.execId == d.execId && it.notice != null }

/** Outside watchdog: the phone notices when Syndex itself goes quiet. Null = all fine. Pure, so it is unit-tested.
 *  - the hub has not answered for [limitMs] (after at least one good poll), or
 *  - the hub answers but no health check result is newer than [limitMs] (the health worker stopped). */
fun watchdog(now: Long, lastOk: Long, error: String?, healthLast: Long?, limitMs: Long = 10 * 60_000L): String? = when {
    !error.isNullOrBlank() && lastOk > 0 && now - lastOk > limitMs ->
        "The hub has not answered for ${(now - lastOk) / 60_000} min ($error). Nothing in the lab is being watched or reported."
    error.isNullOrBlank() && healthLast != null && now - healthLast > limitMs ->
        "No health check has run for ${(now - healthLast) / 60_000} min: the health worker or its timer has stopped."
    else -> null
}

object Poller {
    private val lock = Mutex()

    /** Fetch the overview, post notifications for anything new. Returns the overview (or null on error). */
    suspend fun poll(ctx: Context, fresh: Boolean = false): Overview? = lock.withLock {
        val p = Prefs.get(ctx)
        if (!p.configured) return null
        val ov = try { Api(p).overview(fresh) } catch (e: Exception) {
            p.lastPollError = e.message ?: e.javaClass.simpleName
            guard(ctx, p, watchdog(System.currentTimeMillis(), p.lastPollOk, p.lastPollError, null))
            return null
        }
        p.lastPollOk = System.currentTimeMillis(); p.lastPollError = ""
        guard(ctx, p, watchdog(p.lastPollOk, p.lastPollOk, null, ov.healthLastCheck))
        if (p.repairsSince == 0L) p.repairsSince = System.currentTimeMillis()
        val ev = diff(ov, p.seen, p.repairsSince)
        val health = healthPlan(ov.inbox, ov.healthClosed, decodeNotes(p.healthNotes), p.seen, System.currentTimeMillis())
        fun name(slug: String) = ov.agent(slug)?.name ?: slug
        if (p.notifyApprovals) ev.approvals.forEach { Notifier.approval(ctx, it, name(it.agent), ov.approvalTimeout) }
        ev.goneApprovals.forEach { id -> Notifier.cancel(ctx, 100_000 + (id.toIntOrNull() ?: id.hashCode() and 0xffff)) }
        if (p.notifyInbox) {
            health.posts.forEach { if (!it.update || Notifier.shown(ctx, it.item.key)) Notifier.health(ctx, it.item, it.sound) }
            health.recovered.forEach { healthKey(it.ref).let { key -> if (Notifier.shown(ctx, key)) Notifier.recovered(ctx, key, it) } }
            // a burst (overnight re-investigation, many alerts at once) is one notification, not a flood
            ev.attention.groupBy { it.notice?.routine == true }.forEach { (routine, items) ->
                if (items.size > 2) Notifier.digest(ctx, items, routine) { name(it) }
                else items.forEach { Notifier.attention(ctx, it, name(it.slug)) }
            }
        }
        // a report on an outage that is in the shade, or not announced yet, is part of that notification
        if (p.notifyDispatch) ev.dispatches.filterNot { it.slug == "health" && p.notifyInbox &&
            (ov.inbox.any { x -> x.held && x.ref == it.ref } || Notifier.shown(ctx, healthKey(it.ref)) || health.posts.any { h -> !h.update && h.item.ref == it.ref }) }
            .filterNot { p.notifyRepairs && toldByRepair(it, ov.autoRepairs) }
            .take(3).forEach { Notifier.dispatch(ctx, it) }
        if (p.notifyRepairs) ev.repairs.forEach { Notifier.repair(ctx, it) }
        if (p.notifyFailures) ev.failures.take(3).forEach { Notifier.failed(ctx, it, name(it.slug)) }
        Notifier.sweep(ctx, ov.inbox.map { it.key }.toSet(), ov.recent.filter { it.ack }.map { "fail:${it.slug}:${it.id}" }.toSet(),
            keep = health.recovered.map { healthKey(it.ref) }.toSet())
        Notifier.headers(ctx)
        p.seen = ev.seen
        p.healthNotes = encodeNotes(health.notes)
        // home-screen widget: needs-you + health badge (same predicate as the Health tab)
        val badge = try { Api(p).lab("health_badge") } catch (e: Exception) { null }
        SyndexWidget.store(ctx, WidgetState(ov.needsYou, ov.pending.size, badge?.optInt("down") ?: 0, badge?.optInt("degraded") ?: 0,
            ov.agents.count { it.running.isNotEmpty() }, System.currentTimeMillis()))
        ov
    }

    private fun healthKey(ref: String) = "att:health:health_down:$ref"

    private fun guard(ctx: Context, p: Prefs, problem: String?) {
        if (problem != null && !p.watchdogAlerted) { Notifier.watchdog(ctx, problem); p.watchdogAlerted = true }
        if (problem == null && p.watchdogAlerted) { Notifier.cancel(ctx, Notifier.WATCHDOG_ID); p.watchdogAlerted = false }
    }
}
