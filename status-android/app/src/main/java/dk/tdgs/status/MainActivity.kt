package dk.tdgs.status

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val askNotify = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33 && !Notifier.allowed(this)) askNotify.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent { StatusTheme { StatusScreen() } }
    }
}

class StatusVm(app: android.app.Application) : androidx.lifecycle.AndroidViewModel(app) {
    val prefs = Prefs.get(app)
    private val _st = MutableStateFlow(prefs.last)
    val status = _st.asStateFlow()
    private val _err = MutableStateFlow<String?>(null)
    val error = _err.asStateFlow()
    private val _busy = MutableStateFlow(false)
    val busy = _busy.asStateFlow()

    fun refresh() = viewModelScope.launch {
        _busy.value = true
        try { _st.value = Poll.run(getApplication()); _err.value = null }
        catch (e: Exception) { _err.value = e.message ?: e.javaClass.simpleName }
        _busy.value = false
    }
}

/** Colours of the web status page (hub/static/status.css). */
data class Pal(val ok: Color, val warn: Color, val bad: Color, val none: Color, val brand: Color, val muted: Color, val line: Color, val dark: Boolean)
val LocalPal = staticCompositionLocalOf { Pal(Color(0xFF12B76A), Color(0xFFF5A524), Color(0xFFEF4444), Color(0xFFE3E8EE), Color(0xFF0F9AA6), Color(0xFF7A8B9C), Color(0x14142334), false) }

@Composable
fun StatusTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val scheme = if (dark) darkColorScheme(
        primary = Color(0xFF3EE0DC), onPrimary = Color(0xFF00363A), background = Color(0xFF0B141C), onBackground = Color(0xFFEEF4F8),
        surface = Color(0xFF0B141C), onSurface = Color(0xFFEEF4F8), surfaceContainerLow = Color(0xFF111D27), surfaceContainer = Color(0xFF16242F),
        surfaceContainerHigh = Color(0xFF1C2B37), onSurfaceVariant = Color(0xFFB3C3D0), outline = Color(0xFF3A4D5C), outlineVariant = Color(0xFF22323F))
    else lightColorScheme(
        primary = Color(0xFF0F9AA6), onPrimary = Color.White, background = Color(0xFFF5F7FA), onBackground = Color(0xFF101C28),
        surface = Color(0xFFF5F7FA), onSurface = Color(0xFF101C28), surfaceContainerLow = Color(0xFFFFFFFF), surfaceContainer = Color(0xFFF1F4F8),
        surfaceContainerHigh = Color(0xFFE8EDF2), onSurfaceVariant = Color(0xFF44566A), outline = Color(0xFFB8C4CF), outlineVariant = Color(0xFFE3E8EE))
    val pal = if (dark) Pal(Color(0xFF34D399), Color(0xFFFBBF24), Color(0xFFF87171), Color(0xFF22323F), Color(0xFF3EE0DC), Color(0xFF7F93A3), Color(0x0FFFFFFF), true)
              else Pal(Color(0xFF12B76A), Color(0xFFF5A524), Color(0xFFEF4444), Color(0xFFE3E8EE), Color(0xFF0F9AA6), Color(0xFF7A8B9C), Color(0x14142334), false)
    CompositionLocalProvider(LocalPal provides pal) { MaterialTheme(colorScheme = scheme, content = content) }
}
