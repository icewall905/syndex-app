package dk.tdgs.agents

import android.Manifest
import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import dk.tdgs.agents.notify.AlertService
import dk.tdgs.agents.notify.Nav
import dk.tdgs.agents.notify.Notifier
import dk.tdgs.agents.ui.AgentsApp as AgentsUi
import dk.tdgs.agents.ui.SyndexTheme
import dk.tdgs.agents.ui.AppVm
import dk.tdgs.agents.ui.Screen
import dk.tdgs.agents.ui.Tab

class AgentsApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifier.channels(this)
    }
}

class MainActivity : ComponentActivity() {
    private val vm: AppVm by viewModels()
    private val askNotif = registerForActivityResult(ActivityResultContracts.RequestPermission()) { AlertService.sync(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) handle(intent)
        setContent { SyndexTheme(vm.prefs) { AgentsUi(vm, onConfigured = ::afterConfigured) } }
        lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) { vm.startAuto() }
            override fun onStop(owner: LifecycleOwner) { vm.stopAuto() }
        })
        if (vm.prefs.configured) afterConfigured()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun afterConfigured() {
        if (Build.VERSION.SDK_INT >= 33 && !Notifier.allowed(this)) askNotif.launch(Manifest.permission.POST_NOTIFICATIONS)
        else AlertService.sync(this)
    }

    /** Notification taps land here. */
    private fun handle(i: Intent?) {
        if (i?.action == Intent.ACTION_VIEW) {
            val uri = i.data ?: return
            if (uri.scheme == "https" && uri.host == Uri.parse(BuildConfig.DEFAULT_URL).host &&
                uri.path in setOf("/app/inbox", "/app/inbox/approvals")) {
                vm.home(Tab.Needs)
                vm.refresh(true)
            }
            return
        }
        when (i?.getStringExtra(Nav.EXTRA)) {
            Nav.NEEDS -> vm.home(Tab.Needs, i.getStringExtra(Nav.FOCUS))
            Nav.RUN -> {
                val slug = i.getStringExtra(Nav.SLUG) ?: return
                val id = i.getStringExtra(Nav.ID) ?: return
                vm.home(Tab.Activity); vm.go(Screen.RunS(slug, id))
            }
            else -> return
        }
        i.removeExtra(Nav.EXTRA) // not again on rotation
        vm.refresh(true)
    }
}
