package dk.tdgs.agents.notify

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import dk.tdgs.agents.R
import dk.tdgs.agents.data.Api
import dk.tdgs.agents.data.Prefs
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The buttons in a notification: approve or deny a command, send an agent at an outage or snooze it (the device must be unlocked). */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        val act = intent.action ?: return
        val cid = intent.getStringExtra("command_id")
        val ref = intent.getStringExtra("ref")
        val key = intent.getStringExtra("key")
        val body: Array<Pair<String, Any?>> = when {
            cid != null && (act == "approve" || act == "deny") -> arrayOf("action" to "kuma_$act", "command_id" to cid, "note" to "")
            ref != null && act == "health_dispatch" -> arrayOf("action" to "dispatch", "slug" to "health", "ref" to ref, "instructions" to "")
            ref != null && act == "health_snooze" -> arrayOf("action" to "health_snooze", "id" to ref, "days" to 1)
            else -> return
        }
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            var ok = true
            val msg = try {
                Api(Prefs.get(ctx)).act(*body)
                when (act) {
                    "approve" -> "Approved - the agent runs it within 15 s"
                    "deny" -> "Denied - the agent has been told"
                    "health_dispatch" -> "Agent sent - it reports in a few minutes"
                    else -> "Snoozed for 1 day"
                }
            } catch (e: Exception) { ok = false; "Failed: ${e.message}" }
            withContext(Dispatchers.Main) {
                if (cid != null) {
                    val nid = intent.getStringExtra("notif_id")?.toIntOrNull() ?: 0
                    if (ok) Notifier.cancel(ctx, nid)
                    else if (Notifier.allowed(ctx)) try {
                        NotificationManagerCompat.from(ctx).notify(nid, NotificationCompat.Builder(ctx, Notifier.CH_APPROVAL)
                            .setSmallIcon(R.drawable.ic_notif).setContentTitle("Approval not sent").setContentText(msg)
                            .setContentIntent(Notifier.openIntent(ctx, nid, Nav.EXTRA to Nav.NEEDS)).setAutoCancel(true).build())
                    } catch (_: SecurityException) {}
                } else if (ok && act == "health_snooze" && key != null) Notifier.cancelItem(ctx, key)
                Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
                pending.finish()
            }
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) AlertService.sync(ctx)
    }
}
