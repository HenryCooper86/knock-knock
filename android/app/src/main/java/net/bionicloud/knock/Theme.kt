package net.bionicloud.knock

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/** The colours of the dashboard on a computer, so that both look like one product. */
data class Palette(
    val bg: Color, val panel: Color, val raised: Color, val line: Color,
    val ink: Color, val bright: Color, val soft: Color, val faint: Color,
    /** [sel] is what is selected or stands out; [fill] is amber, for the main button only, with [onFill] on it. */
    val sel: Color, val fill: Color, val onFill: Color,
    val ok: Color, val warn: Color, val bad: Color,
)

val Dark = Palette(
    bg = Color(0xFF121315), panel = Color(0xFF18191C), raised = Color(0xFF212327), line = Color(0xFF303339),
    ink = Color(0xFFE2E3E6), bright = Color(0xFFFFFFFF), soft = Color(0xFF9DA1A9), faint = Color(0xFF757981),
    sel = Color(0xFFD5D7DC), fill = Color(0xFFFFB84D), onFill = Color(0xFF1A1204),
    ok = Color(0xFF6FD3A8), warn = Color(0xFFFF9F6B), bad = Color(0xFFFF6B6B),
)

val Light = Palette(
    bg = Color(0xFFF6F6F5), panel = Color(0xFFFFFFFF), raised = Color(0xFFEEEEEC), line = Color(0xFFD0D0CC),
    ink = Color(0xFF1C1D1F), bright = Color(0xFF0E0F11), soft = Color(0xFF565960), faint = Color(0xFF74777D),
    sel = Color(0xFF35373C), fill = Color(0xFFFFB84D), onFill = Color(0xFF1A1204),
    ok = Color(0xFF0F7A52), warn = Color(0xFFA5540A), bad = Color(0xFFC62F2F),
)

val LocalPalette = staticCompositionLocalOf { Dark }

@Composable
fun KnockTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val p = if (dark) Dark else Light
    val scheme = if (dark) {
        darkColorScheme(primary = p.fill, onPrimary = p.onFill, background = p.bg, onBackground = p.ink, surface = p.panel, onSurface = p.ink, surfaceVariant = p.raised, onSurfaceVariant = p.soft, outline = p.line, error = p.bad)
    } else {
        lightColorScheme(primary = p.fill, onPrimary = p.onFill, background = p.bg, onBackground = p.ink, surface = p.panel, onSurface = p.ink, surfaceVariant = p.raised, onSurfaceVariant = p.soft, outline = p.line, error = p.bad)
    }
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}
