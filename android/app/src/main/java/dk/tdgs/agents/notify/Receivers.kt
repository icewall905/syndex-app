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

/** Approve / Deny straight from the approval notification (the device must be unlocked). */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        val act = intent.action ?: return
        val cid = intent.getStringExtra("command_id") ?: return
        val nid = intent.getIntExtra("notif_id", 0)
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            val msg = try {
                Api(Prefs.get(ctx)).act("action" to "kuma_$act", "command_id" to cid, "note" to "")
                if (act == "approve") "Approved - the agent runs it within 15 s" else "Denied - the agent has been told"
            } catch (e: Exception) { "Failed: ${e.message}" }
            withContext(Dispatchers.Main) {
                val ok = !msg.startsWith("Failed")
                if (ok) NotificationManagerCompat.from(ctx).cancel(nid)
                else if (Notifier.allowed(ctx)) try {
                    NotificationManagerCompat.from(ctx).notify(nid, NotificationCompat.Builder(ctx, Notifier.CH_APPROVAL)
                        .setSmallIcon(R.drawable.ic_notif).setContentTitle("Approval not sent").setContentText(msg)
                        .setContentIntent(Notifier.openIntent(ctx, nid, Nav.EXTRA to Nav.NEEDS)).setAutoCancel(true).build())
                } catch (_: SecurityException) {}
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
