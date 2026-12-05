package dk.tdgs.agents.notify

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dk.tdgs.agents.MainActivity
import dk.tdgs.agents.R
import dk.tdgs.agents.data.Approval
import dk.tdgs.agents.data.Attention
import dk.tdgs.agents.data.Dispatch
import dk.tdgs.agents.data.RecentRun
import dk.tdgs.agents.data.describe
import dk.tdgs.agents.data.short
import dk.tdgs.agents.data.dispatchHealthLine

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
    const val CH_DISPATCH = "dispatch"
    const val CH_FAIL = "failures"
    const val CH_SERVICE = "watcher"
    const val SERVICE_ID = 1
    const val CH_WATCHDOG = "watchdog"
    const val WATCHDOG_ID = 2

    fun channels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannels(listOf(
            NotificationChannel(CH_APPROVAL, "Command approvals", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "An agent wants to run a command the safety filter flagged. Expires in minutes."
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            },
            NotificationChannel(CH_INBOX, "Inbox items", NotificationManager.IMPORTANCE_HIGH).apply { description = "New items that need you" },
            NotificationChannel(CH_DISPATCH, "Dispatcher reports", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "A dispatched agent finished" },
            NotificationChannel(CH_FAIL, "Failed runs", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "An agent run failed" },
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

    private fun base(ctx: Context, ch: String) = NotificationCompat.Builder(ctx, ch)
        .setSmallIcon(R.drawable.ic_notif)
        .setColor(0xFF0E8A93.toInt()) // Syndex teal (tertiary), readable on light and dark shades
        .setAutoCancel(true)

    private fun post(ctx: Context, id: Int, n: android.app.Notification) {
        if (!allowed(ctx)) return
        try { NotificationManagerCompat.from(ctx).notify(id, n) } catch (_: SecurityException) {}
    }

    fun approvalId(a: Approval) = 100_000 + (a.id.toIntOrNull() ?: a.id.hashCode() and 0xffff)

    fun approval(ctx: Context, a: Approval, agentName: String, timeoutMin: Int) {
        val id = approvalId(a)
        val planText = a.planSummary?.let { "Target: ${a.target ?: a.host}" + (a.service?.let { s -> " · Service: $s" } ?: "") + "\n\n" + it }
        fun action(act: String, label: String) = NotificationCompat.Action.Builder(0, label,
            PendingIntent.getBroadcast(ctx, id * 2 + if (act == "approve") 0 else 1,
                Intent(ctx, ActionReceiver::class.java).setAction(act).putExtra("command_id", a.id).putExtra("notif_id", id),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
            .setAuthenticationRequired(true) // device must be unlocked to approve or deny
            .build()
        val n = base(ctx, CH_APPROVAL)
            .setContentTitle(if (a.dryRun) "Syndex repair dry run" else if (a.planSummary != null) "$agentName repair plan" else "$agentName wants to run on ${a.host}")
            .setContentText(if (a.planSummary != null) "Open Syndex to review the plan" else a.command)
            .setStyle(NotificationCompat.BigTextStyle().bigText(planText ?: "$ ${a.command}\n\nFlagged: ${a.reason ?: "dangerous pattern"}"))
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(base(ctx, CH_APPROVAL).setContentTitle("Command approval needed").build())
            .setContentIntent(openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS, Nav.FOCUS to "appr:${a.id}"))
            .apply {
                if (a.planSummary == null && !a.dryRun) {
                    addAction(action("approve", "Approve & run"))
                    addAction(action("deny", "Deny"))
                }
            }
            .apply { a.expiresAt(timeoutMin)?.let { setTimeoutAfter((it - System.currentTimeMillis()).coerceAtLeast(60_000)) } }
            .build()
        post(ctx, id, n)
    }

    fun cancel(ctx: Context, id: Int) = NotificationManagerCompat.from(ctx).cancel(id)

    fun attention(ctx: Context, x: Attention, agentName: String) {
        val id = 200_000 + (x.key.hashCode() and 0xffff)
        val d = describe(x)
        val n = base(ctx, CH_INBOX)
            .setContentTitle("$agentName: ${short(x.title, 80)}")
            .setContentText(short(d.need, 140))
            .setStyle(NotificationCompat.BigTextStyle().bigText(d.need + (d.suggestion?.let { "\n\nSuggested: $it" } ?: "")))
            .setWhen(x.at ?: System.currentTimeMillis())
            .setContentIntent(openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS, Nav.FOCUS to x.key))
            .build()
        post(ctx, id, n)
    }

    fun attentionSummary(ctx: Context, items: List<Attention>, name: (String) -> String) {
        val id = 299_999
        val findings = items.sumOf { if (it.isBundle) it.count.toInt() else 1 }
        val style = NotificationCompat.InboxStyle()
        items.take(6).forEach { style.addLine("${name(it.slug)}: ${short(it.title, 70)}") }
        if (items.size > 6) style.setSummaryText("+${items.size - 6} more")
        val n = base(ctx, CH_INBOX)
            .setContentTitle("$findings new item${if (findings == 1) "" else "s"} need you")
            .setContentText(items.take(3).joinToString(" · ") { short(it.title, 40) })
            .setStyle(style)
            .setNumber(findings)
            .setContentIntent(openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS))
            .build()
        post(ctx, id, n)
    }

    fun dispatch(ctx: Context, d: Dispatch) {
        val id = 300_000 + (d.id.toIntOrNull() ?: d.id.hashCode() and 0xffff)
        val head = dispatchHealthLine(d) ?: when {
            d.status == "failed" -> "Dispatcher failed"
            d.fixStatus == "fixed" -> "Dispatcher fixed it"
            else -> "Dispatcher reported"
        }
        val tap = if (d.execId != null) openIntent(ctx, id, Nav.EXTRA to Nav.RUN, Nav.SLUG to "dispatcher", Nav.ID to d.execId)
                  else openIntent(ctx, id, Nav.EXTRA to Nav.NEEDS)
        val n = base(ctx, CH_DISPATCH)
            .setContentTitle("$head: ${short(d.title, 70)}")
            .setContentText(short(d.summary, 140))
            .setStyle(NotificationCompat.BigTextStyle().bigText(d.summary.orEmpty()))
            .setContentIntent(tap)
            .build()
        post(ctx, id, n)
    }

    fun failed(ctx: Context, r: RecentRun, agentName: String) {
        val id = 400_000 + ("${r.slug}:${r.id}".hashCode() and 0xffff)
        val n = base(ctx, CH_FAIL)
            .setContentTitle("$agentName run failed")
            .setContentText(r.errorNode?.let { "in $it: ${short(r.error, 120)}" } ?: short(r.error, 120))
            .setStyle(NotificationCompat.BigTextStyle().bigText("Failed${r.errorNode?.let { " in $it" } ?: ""}\n${r.error ?: ""}\n\nTrigger: ${short(r.trigger, 200)}"))
            .setContentIntent(openIntent(ctx, id, Nav.EXTRA to Nav.RUN, Nav.SLUG to r.slug, Nav.ID to r.id))
            .build()
        post(ctx, id, n)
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
