package dk.tdgs.agents.notify

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import dk.tdgs.agents.MainActivity
import dk.tdgs.agents.R
import dk.tdgs.agents.data.ago

/** What the home-screen widget shows, stored by the Poller after every good poll. Pure state, unit-tested via [widgetLine]. */
data class WidgetState(val needs: Int, val approvals: Int, val down: Int, val degraded: Int, val running: Int, val at: Long)

/** Headline + sub line + tone ("crit" | "warn" | "ok" | "stale") for a widget state. */
fun widgetLine(s: WidgetState?, now: Long, staleMs: Long = 30 * 60_000L): Triple<String, String, String> = when {
    s == null -> Triple("Syndex", "Open the app to sign in", "stale")
    now - s.at > staleMs -> Triple("Syndex", "Last update ${ago(s.at, now)} (off your network?)", "stale")
    s.down > 0 -> Triple("${s.down} down", listOfNotNull(
        if (s.needs > 0) "${s.needs} need you" else null, if (s.degraded > 0) "${s.degraded} degraded" else null, "updated ${ago(s.at, now)}",
    ).joinToString(" · "), "crit")
    s.approvals > 0 -> Triple("${s.approvals} to approve", "${s.needs} need you · updated ${ago(s.at, now)}", "crit")
    s.needs > 0 || s.degraded > 0 -> Triple(if (s.needs > 0) "${s.needs} need you" else "${s.degraded} degraded",
        listOfNotNull(if (s.needs > 0 && s.degraded > 0) "${s.degraded} degraded" else null, "updated ${ago(s.at, now)}").joinToString(" · "), "warn")
    else -> Triple("All clear", (if (s.running > 0) "${s.running} agent${if (s.running > 1) "s" else ""} working · " else "") + "updated ${ago(s.at, now)}", "ok")
}

class SyndexWidget : AppWidgetProvider() {
    override fun onUpdate(ctx: Context, mgr: AppWidgetManager, ids: IntArray) = draw(ctx, mgr, ids)

    companion object {
        private const val P = "widget"

        fun store(ctx: Context, s: WidgetState) {
            ctx.getSharedPreferences(P, Context.MODE_PRIVATE).edit()
                .putInt("needs", s.needs).putInt("approvals", s.approvals).putInt("down", s.down)
                .putInt("degraded", s.degraded).putInt("running", s.running).putLong("at", s.at).apply()
            refresh(ctx)
        }

        private fun load(ctx: Context): WidgetState? {
            val p = ctx.getSharedPreferences(P, Context.MODE_PRIVATE)
            if (!p.contains("at")) return null
            return WidgetState(p.getInt("needs", 0), p.getInt("approvals", 0), p.getInt("down", 0), p.getInt("degraded", 0), p.getInt("running", 0), p.getLong("at", 0))
        }

        fun refresh(ctx: Context) {
            val mgr = AppWidgetManager.getInstance(ctx)
            draw(ctx, mgr, mgr.getAppWidgetIds(ComponentName(ctx, SyndexWidget::class.java)))
        }

        private fun draw(ctx: Context, mgr: AppWidgetManager, ids: IntArray) {
            if (ids.isEmpty()) return
            val (title, sub, tone) = widgetLine(load(ctx), System.currentTimeMillis())
            val color = ctx.getColor(when (tone) { "crit" -> R.color.widget_crit; "warn" -> R.color.widget_warn; "ok" -> R.color.widget_ok; else -> R.color.widget_muted })
            val tap = PendingIntent.getActivity(ctx, 7, Intent(ctx, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP).putExtra(Nav.EXTRA, Nav.NEEDS),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val v = RemoteViews(ctx.packageName, R.layout.widget).apply {
                setTextViewText(R.id.w_title, title)
                setTextViewText(R.id.w_sub, sub)
                setInt(R.id.w_dot, "setColorFilter", color)
                setTextColor(R.id.w_title, if (tone == "ok" || tone == "stale") ctx.getColor(R.color.widget_ink) else color)
                setOnClickPendingIntent(R.id.w_root, tap)
            }
            mgr.updateAppWidget(ids, v)
        }
    }
}
