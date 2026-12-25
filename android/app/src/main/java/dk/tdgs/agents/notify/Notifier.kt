package dk.tdgs.agents.notify

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dk.tdgs.agents.MainActivity
import dk.tdgs.agents.R
import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.AutoRepair
import dk.tdgs.agents.data.Dispatch
import dk.tdgs.agents.data.RecentRun
import dk.tdgs.agents.data.HealthClosed
import dk.tdgs.agents.data.Notice
import dk.tdgs.agents.data.firstSentence
import dk.tdgs.agents.data.short

/** Where a notification tap lands. MainActivity reads these extras. */
object Nav {
    const val EXTRA = "nav"
    const val NEEDS = "needs"          // Needs-you tab (approvals + inbox); FOCUS = attention key or approval id
    const val RUN = "run"              // run detail: SLUG + ID
    const val FOCUS = "focus"
    const val SLUG = "slug"
    const val ID = "id"
}

object Notifier {
    const val CH_APPROVAL = "approvals"
    const val CH_INBOX = "inbox"
    const val CH_HEALTH = "outages"
    const val CH_ROUTINE = "routine"
    const val CH_DISPATCH = "dispatch"
    const val CH_FAIL = "failures"
    const val CH_REPAIR = "repairs"
    const val CH_SERVICE = "watcher"
    const val SERVICE_ID = 1
    const val CH_WATCHDOG = "watchdog"
    const val WATCHDOG_ID = 2

    fun channels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannels(listOf(
            NotificationChannel(CH_APPROVAL, "Approvals", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "An agent wants to run a command, a repair or a CMDB change"
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            },
            NotificationChannel(CH_INBOX, "Inbox items", NotificationManager.IMPORTANCE_HIGH).apply { description = "Security findings and other items that need you" },
            NotificationChannel(CH_HEALTH, "Outages", NotificationManager.IMPORTANCE_HIGH).apply { description = "A service or host is down. Silent for the first 10 minutes unless the check is critical." },
            NotificationChannel(CH_ROUTINE, "Routine findings", NotificationManager.IMPORTANCE_LOW).apply { description = "Devices that came or went, and vulnerabilities without a patch. Never makes a sound." },
            NotificationChannel(CH_DISPATCH, "Agent reports", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "An agent you sent has finished" },
            NotificationChannel(CH_FAIL, "Failed runs", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "An agent run failed" },
            NotificationChannel(CH_REPAIR, "Automatic repairs", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "What an agent fixed without asking. Makes a sound only when it did not work." },
            NotificationChannel(CH_WATCHDOG, "Syndex stopped watching", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "The hub is unreachable or its health checks stopped: nothing in the lab is being monitored"
            },
            NotificationChannel(CH_SERVICE, "Background watcher", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Ongoing notification while Syndex watches the hub. Safe to hide."
                setShowBadge(false)
            },
        ))
    }

    fun allowed(ctx: Context) = Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun openIntent(ctx: Context, req: Int, vararg extras: Pair<String, String>): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            extras.forEach { (k, v) -> putExtra(k, v) }
        }
        return PendingIntent.getActivity(ctx, req, i, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    private const val TEAL = 0xFF0E8A93.toInt() // Syndex teal (tertiary), readable on light and dark shades
    private const val RED = 0xFFD92D20.toInt()
    private const val AMBER = 0xFFB54708.toInt()
    private const val GREEN = 0xFF067647.toInt()
    /** Items are posted under their key as the tag, so one item is one notification however often it changes. */
    private const val ITEM_ID = 3
    private const val SUMMARY_ID = 4
    private const val KEYS = "syndex.keys"

    private fun base(ctx: Context, ch: String, color: Int = TEAL) = NotificationCompat.Builder(ctx, ch)
        .setSmallIcon(R.drawable.ic_notif)
        .setColor(color)
        .setAutoCancel(true)

    /** Title = what and where, one line = what to do or why, expanded = the rest. No subtext: newer Android puts it on the title's line and cuts the title. */
    private fun NotificationCompat.Builder.words(n: Notice, line: String = n.line, full: String = n.full) =
        setContentTitle(n.title).setContentText(line).setStyle(NotificationCompat.BigTextStyle().bigText(full))

    private fun post(ctx: Context, id: Int, n: android.app.Notification, tag: String? = null) {
        if (!allowed(ctx)) return
        try { NotificationManagerCompat.from(ctx).notify(tag, id, n) } catch (_: SecurityException) {}
    }

    private fun active(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).activeNotifications.orEmpty()
    fun shown(ctx: Context, key: String) = active(ctx).any { it.tag == key && it.id == ITEM_ID }

    fun approvalId(a: Approval) = 100_000 + (a.id.toIntOrNull() ?: a.id.hashCode() and 0xffff)

    /** A button that acts through the hub without opening the app; the device must be unlocked. */
    private fun action(ctx: Context, req: Int, act: String, label: String, vararg extras: Pair<String, String>) = NotificationCompat.Action.Builder(0, label,
        PendingIntent.getBroadcast(ctx, req, Intent(ctx, ActionReceiver::class.java).setAction(act).apply { extras.forEach { (k, v) -> putExtra(k, v) } },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        .setAuthenticationRequired(true)
        .build()

    fun approval(ctx: Context, a: Approval, agentName: String, timeoutMin: Int) {
        val id = approvalId(a)
        val expires = a.expiresAt(timeoutMin)
        val notice = approvalNotice(a, agentName)
        val n = base(ctx, CH_APPROVAL, AMBER)
            .words(notice, line = notice.body)
            .setCategory(if (expires != null) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_RECOMMENDATION)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(base(ctx, CH_APPROVAL).setContentTitle("Approval needed").build())
            .setContentIntent(openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS, Nav.FOCUS to "appr:${a.id}"))
            .setGroup("approvals")
            .apply {
                // only a plain command, shown in full, is decided here; plans are reviewed in the app
                if (a.flagged && a.planSummary == null && !a.dryRun) {
                    addAction(action(ctx, id * 2, "approve", "Approve & run", "command_id" to a.id, "notif_id" to "$id"))
                    addAction(action(ctx, id * 2 + 1, "deny", "Deny", "command_id" to a.id, "notif_id" to "$id"))
                }
            }
            .apply { expires?.let { setTimeoutAfter((it - System.currentTimeMillis()).coerceAtLeast(60_000)) } }
            .build()
        post(ctx, id, n)
    }

    fun cancel(ctx: Context, id: Int) = NotificationManagerCompat.from(ctx).cancel(id)
    fun cancelItem(ctx: Context, key: String) = NotificationManagerCompat.from(ctx).cancel(key, ITEM_ID)

    private fun keys(vararg k: String) = Bundle().apply { putStringArray(KEYS, arrayOf(*k)) }

    /** An open outage: opened, cause found and escalated all redraw this one notification. */
    fun health(ctx: Context, x: Attention, sound: Boolean) {
        val req = x.key.hashCode()
        val notice = noticeOf(x, "Health")
        post(ctx, ITEM_ID, base(ctx, CH_HEALTH, if (notice.critical) RED else AMBER)
            .words(notice, full = notice.full + if (x.escalatedAt != null) " · escalated, still open" else "")
            .setWhen(x.at ?: System.currentTimeMillis()).setShowWhen(true)
            .setSilent(!sound)
            .setGroup("outages").addExtras(keys(x.key))
            .setContentIntent(openIntent(ctx, req, Nav.EXTRA to Nav.NEEDS, Nav.FOCUS to x.key))
            .addAction(action(ctx, req, "health_dispatch", "Send agent", "ref" to x.ref, "key" to x.key))
            .addAction(action(ctx, req, "health_snooze", "Snooze 1 day", "ref" to x.ref, "key" to x.key))
            .build(), x.key)
    }

    /** The same notification turns green, without a sound, and clears itself after an hour. */
    fun recovered(ctx: Context, key: String, c: HealthClosed) = post(ctx, ITEM_ID, base(ctx, CH_HEALTH, GREEN)
        .words(recoveredNotice(c))
        .setSilent(true).setGroup("outages").setTimeoutAfter(60 * 60_000L)
        .setContentIntent(openIntent(ctx, key.hashCode(), Nav.EXTRA to Nav.NEEDS))
        .build(), key)

    fun attention(ctx: Context, x: Attention, agentName: String) {
        val notice = noticeOf(x, agentName)
        val severe = Regex("high|critical").containsMatchIn(x.severity ?: "")
        post(ctx, ITEM_ID, base(ctx, if (notice.routine) CH_ROUTINE else CH_INBOX, if (severe && !notice.routine) RED else TEAL)
            .words(notice)
            .setWhen(x.at ?: System.currentTimeMillis()).setShowWhen(true)
            .setGroup(if (notice.routine) "routine" else "inbox").addExtras(keys(x.key))
            .setContentIntent(openIntent(ctx, x.key.hashCode(), Nav.EXTRA to Nav.NEEDS, Nav.FOCUS to x.key))
            .build(), x.key)
    }

    /** A burst (a nightly scan, a batch of findings) is one notification, not a flood. */
    fun digest(ctx: Context, items: List<Attention>, routine: Boolean, name: (String) -> String) {
        val findings = items.sumOf { if (it.isBundle) it.count.toInt() else 1 }
        val notices = items.map { noticeOf(it, name(it.slug)) }
        val d = digestNotice(notices, items.map { it.slug }.toSet(), items.map { it.kind }.toSet(), findings)
        val style = NotificationCompat.InboxStyle()
        notices.take(6).forEach { style.addLine(it.title) }
        if (items.size > 6) style.setSummaryText("+${items.size - 6} more")
        val tag = if (routine) "digest:routine" else "digest:inbox"
        post(ctx, ITEM_ID, base(ctx, if (routine) CH_ROUTINE else CH_INBOX)
            .setContentTitle(d.title).setContentText(d.body).setStyle(style).setNumber(findings)
            .setGroup(if (routine) "routine" else "inbox").addExtras(keys(*items.map { it.key }.toTypedArray()))
            .setContentIntent(openIntent(ctx, tag.hashCode(), Nav.EXTRA to Nav.NEEDS))
            .build(), tag)
    }

    fun dispatch(ctx: Context, d: Dispatch) {
        // a second report on the same item replaces the first
        val tag = "report:${d.slug}:${d.ref}"
        val id = tag.hashCode()
        val tap = if (d.execId != null) openIntent(ctx, id, Nav.EXTRA to Nav.RUN, Nav.SLUG to "dispatcher", Nav.ID to d.execId)
                  else openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS)
        val failed = d.status == "failed"
        val recovered = d.healthState == "recovered" || d.healthState == "all checks recovered"
        val notice = d.notice ?: Notice(short(d.title, 60), firstSentence(d.summary.orEmpty(), 160))
        val kind = when { failed -> "Agent failed"; d.fixStatus == "fixed" -> "Agent fixed it"; recovered -> "Agent report, recovered"; else -> "Agent report" }
        post(ctx, ITEM_ID, base(ctx, CH_DISPATCH, if (failed) RED else if (recovered || d.fixStatus == "fixed") GREEN else TEAL)
            .words(notice, line = "${if (failed) "Agent failed" else "Agent"}: ${notice.line}", full = "$kind\n${notice.full}")
            .setSilent(recovered)
            .setContentIntent(tap)
            .build(), tag)
    }

    /** What an agent did without asking. Silent when it worked. */
    fun repair(ctx: Context, r: AutoRepair) {
        val notice = r.notice ?: return
        val key = "auto:${r.id}"
        val tap = if (r.execId != null) openIntent(ctx, key.hashCode(), Nav.EXTRA to Nav.RUN, Nav.SLUG to r.agent, Nav.ID to r.execId)
                  else openIntent(ctx, key.hashCode(), Nav.EXTRA to Nav.NEEDS)
        post(ctx, ITEM_ID, base(ctx, CH_REPAIR, when (r.state) { "ok" -> GREEN; "bad" -> RED; "warn" -> AMBER; else -> TEAL })
            .words(notice)
            .setWhen(r.at ?: System.currentTimeMillis()).setShowWhen(true)
            .setSilent(notice.routine).setGroup("repairs")
            .setContentIntent(tap)
            .build(), key)
    }

    fun failed(ctx: Context, r: RecentRun, agentName: String) {
        val key = "fail:${r.slug}:${r.id}"
        val why = short(r.error, 300).ifBlank { "It stopped without an error message." }
        post(ctx, ITEM_ID, base(ctx, CH_FAIL, RED)
            .words(Notice("$agentName run failed", (r.errorNode?.let { "In “$it”: $why" } ?: why) + (r.trigger?.let { "\nWorking on: ${short(it, 160)}" } ?: "")))
            .addExtras(keys(key))
            .setContentIntent(openIntent(ctx, key.hashCode(), Nav.EXTRA to Nav.RUN, Nav.SLUG to r.slug, Nav.ID to r.id))
            .build(), key)
    }

    /** Take down what no longer needs anyone: items that left the Inbox, failures acknowledged elsewhere. */
    fun sweep(ctx: Context, inbox: Set<String>, acknowledged: Set<String>, keep: Set<String>) {
        active(ctx).filter { it.id == ITEM_ID && it.tag != null && it.tag !in keep }.forEach { n ->
            val keys = n.notification.extras.getStringArray(KEYS) ?: return@forEach
            if (keys.all { if (it.startsWith("fail:")) it in acknowledged else it !in inbox }) NotificationManagerCompat.from(ctx).cancel(n.tag, n.id)
        }
    }

    /** One header per type once it has two or more. Canceling a header takes its items along, so it goes only when it is empty. */
    fun headers(ctx: Context) {
        val now = active(ctx)
        for ((group, ch, title) in listOf(Triple("outages", CH_HEALTH, "Outages"), Triple("inbox", CH_INBOX, "Inbox"),
            Triple("routine", CH_ROUTINE, "Routine findings"), Triple("approvals", CH_APPROVAL, "Approvals"), Triple("repairs", CH_REPAIR, "Automatic repairs"))) {
            val items = now.count { it.notification.group == group && it.id != SUMMARY_ID }
            val header = now.any { it.id == SUMMARY_ID && it.tag == group }
            if (items == 0 && header) NotificationManagerCompat.from(ctx).cancel(group, SUMMARY_ID)
            if (items >= 2 && !header) post(ctx, SUMMARY_ID, base(ctx, ch).setContentTitle(title).setSubText(title)
                .setGroup(group).setGroupSummary(true).setSilent(true).setAutoCancel(false)
                .setContentIntent(openIntent(ctx, group.hashCode(), Nav.EXTRA to Nav.NEEDS)).build(), group)
        }
    }

    fun watchdog(ctx: Context, text: String) {
        val n = base(ctx, CH_WATCHDOG)
            .setContentTitle("Syndex has stopped watching the lab")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setAutoCancel(false)
            .setContentIntent(openIntent(ctx, WATCHDOG_ID))
            .build()
        post(ctx, WATCHDOG_ID, n)
    }

    fun service(ctx: Context, text: String) = NotificationCompat.Builder(ctx, CH_SERVICE)
        .setSmallIcon(R.drawable.ic_notif)
        .setContentTitle("Watching agents")
        .setContentText(text)
        .setOngoing(true)
        .setSilent(true)
        .setPriority(NotificationCompat.PRIORITY_MIN)
        .setContentIntent(openIntent(ctx, 1, Nav.EXTRA to Nav.NEEDS))
        .build()
}
