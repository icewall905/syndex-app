package dk.tdgs.agents.notify

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.Constraints
import androidx.work.NetworkType
import dk.tdgs.agents.data.Prefs
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.TimeUnit

/** Foreground watcher: polls the hub every N seconds so approvals reach the phone before they expire. */
class AlertService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var started = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Notifier.channels(this)
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        try {
            ServiceCompat.startForeground(this, Notifier.SERVICE_ID, Notifier.service(this, "Starting…"), type)
        } catch (e: Exception) {
            stopSelf(); return START_NOT_STICKY
        }
        if (!started) {
            started = true
            scope.launch {
                val p = Prefs.get(this@AlertService)
                while (isActive && p.liveAlerts && p.configured) {
                    val ov = Poller.poll(this@AlertService)
                    val t = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date())
                    val text = if (ov != null) {
                        val n = ov.needsYou
                        (if (n > 0) "$n need you · " else "All quiet · ") + "checked $t"
                    } else "Hub unreachable at $t: ${p.lastPollError}"
                    if (Notifier.allowed(this@AlertService)) try {
                        androidx.core.app.NotificationManagerCompat.from(this@AlertService)
                            .notify(Notifier.SERVICE_ID, Notifier.service(this@AlertService, text))
                    } catch (_: SecurityException) {}
                    delay(p.pollSeconds * 1000L)
                }
                stopSelf()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() { scope.cancel(); super.onDestroy() }

    companion object {
        /** Start or stop the watcher to match the settings; always keep the 15-min WorkManager fallback. */
        fun sync(ctx: Context) {
            val p = Prefs.get(ctx)
            PollWorker.schedule(ctx, p.configured)
            val i = Intent(ctx, AlertService::class.java)
            if (p.liveAlerts && p.configured) {
                try { ContextCompat.startForegroundService(ctx, i) } catch (_: Exception) { /* background start not allowed: worker covers it */ }
            } else ctx.stopService(i)
        }
    }
}

/** Fallback poll every 15 minutes (Android's minimum), e.g. when the watcher was killed or is off. */
class PollWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        Notifier.channels(applicationContext)
        Poller.poll(applicationContext)
        // the system may have killed the watcher: bring it back while we're allowed to run
        val p = Prefs.get(applicationContext)
        if (p.liveAlerts && p.configured) try {
            ContextCompat.startForegroundService(applicationContext, Intent(applicationContext, AlertService::class.java))
        } catch (_: Exception) {}
        return Result.success()
    }

    companion object {
        fun schedule(ctx: Context, on: Boolean) {
            val wm = WorkManager.getInstance(ctx)
            if (!on) { wm.cancelUniqueWork("poll"); return }
            val req = PeriodicWorkRequestBuilder<PollWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            wm.enqueueUniquePeriodicWork("poll", ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}
