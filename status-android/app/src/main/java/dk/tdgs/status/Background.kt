package dk.tdgs.status

import android.Manifest
import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.widget.RemoteViews
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

class StatusApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifier.channels(this)
        PollWorker.schedule(this)
    }
}

/** Every 15 minutes (WorkManager's minimum): poll, notify about incident changes, refresh the widget. */
class PollWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try { Poll.run(applicationContext); Result.success() } catch (e: Exception) { Result.success() }

    companion object {
        fun schedule(ctx: Context) {
            val req = PeriodicWorkRequestBuilder<PollWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("status-poll", ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}

object Notifier {
    private const val CH = "incidents"

    fun channels(ctx: Context) {
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CH, "Incidents", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "An incident was opened, its cause found, or it was resolved"
            })
    }

    fun allowed(ctx: Context) = Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun incident(ctx: Context, c: Change) {
        if (!allowed(ctx)) return
        val i = c.incident
        val title = changeTitle(c)
        val text = i.updates.firstOrNull()?.text ?: i.components.joinToString(", ")
        // the affected services once, not again when the update names them
        val affects = i.components.filterNot { it in title || it in text }
        val open = PendingIntent.getActivity(ctx, i.id.toInt(), Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val n = NotificationCompat.Builder(ctx, CH)
            .setSmallIcon(R.drawable.ic_notif)
            .setColor(if (c.kind == "resolved") 0xFF12B76A.toInt() else if (i.impact == "major") 0xFFEF4444.toInt() else 0xFFF5A524.toInt())
            .setContentTitle(title).setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text + if (affects.isEmpty()) "" else "\n\nAlso affects: " + affects.joinToString(", ")))
            .setContentIntent(open).setAutoCancel(true)
            .setGroup("incident-${i.id}")
            .build()
        try { NotificationManagerCompat.from(ctx).notify(i.id.toInt(), n) } catch (_: SecurityException) {}
    }
}

/** Home screen widget: overall state, what is affected, when it was checked. Draws the last stored snapshot. */
class StatusWidget : AppWidgetProvider() {
    override fun onUpdate(ctx: Context, mgr: AppWidgetManager, ids: IntArray) {
        draw(ctx, mgr, ids)
        PollWorker.schedule(ctx)
    }

    companion object {
        fun refresh(ctx: Context) {
            val mgr = AppWidgetManager.getInstance(ctx)
            draw(ctx, mgr, mgr.getAppWidgetIds(ComponentName(ctx, StatusWidget::class.java)))
        }

        private fun draw(ctx: Context, mgr: AppWidgetManager, ids: IntArray) {
            if (ids.isEmpty()) return
            val p = Prefs.get(ctx)
            val st = p.last
            val stale = p.lastOk > 0 && System.currentTimeMillis() - p.lastOk > 45 * 60_000L
            val color = when {
                st == null || stale -> 0xFF7A8B9C.toInt()
                st.overall == "ok" -> 0xFF12B76A.toInt()
                st.overall == "major" -> 0xFFEF4444.toInt()
                else -> 0xFFF5A524.toInt()
            }
            val title = st?.headline ?: "example.net status"
            val sub = when {
                st == null -> "Open the app to load"
                stale -> "Not checked for ${ago(p.lastOk)} (off your network?)"
                st.overall == "ok" -> "${st.components.size} systems up · checked ${ago(p.lastOk)} ago"
                else -> "${st.bad.joinToString(", ") { it.name }} · ${ago(p.lastOk)} ago"
            }
            val tap = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            val v = RemoteViews(ctx.packageName, R.layout.widget).apply {
                setTextViewText(R.id.w_title, title)
                setTextViewText(R.id.w_sub, sub)
                setInt(R.id.w_dot, "setColorFilter", color)
                setOnClickPendingIntent(R.id.w_root, tap)
            }
            mgr.updateAppWidget(ids, v)
        }
    }
}
