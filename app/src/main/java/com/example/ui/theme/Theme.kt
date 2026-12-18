package com.example.ui.theme

import android.os.Build
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

private val AetherDarkColorScheme = darkColorScheme(
    primary = SignalCobaltBright,
    onPrimary = Color.White,
    primaryContainer = SignalCobaltContainer,
    onPrimaryContainer = Color(0xFFD6E4FF),
    secondary = JamiTeal,
    onSecondary = SignalBg,
    secondaryContainer = JamiTealContainer,
    onSecondaryContainer = JamiTeal,
    tertiary = TorViolet,
    onTertiary = Color.White,
    tertiaryContainer = TorVioletContainer,
    onTertiaryContainer = Color(0xFFE9D5FF),
    background = SignalBg,
    onBackground = TextPrimary,
    surface = SignalSurface,
    onSurface = TextPrimary,
    surfaceVariant = SignalSurfaceVariant,
    onSurfaceVariant = TextSecondary,
    surfaceContainerHigh = SignalSurfaceHigh,
    outline = SignalOutline,
    error = CrimsonAlert,
    onError = Color.White
)

private val AetherLightColorScheme = lightColorScheme(
    primary = LightCobaltPrimary,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE7FF),
    onPrimaryContainer = Color(0xFF092154),
    secondary = LightEmeraldSecondary,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFC7F9EB),
    onSecondaryContainer = Color(0xFF002117),
    tertiary = LightVioletTertiary,
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFF3E8FF),
    onTertiaryContainer = Color(0xFF2E1065),
    background = LightBg,
    onBackground = Color(0xFF0F172A),
    surface = LightSurface,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = Color(0xFF475569),
    outline = LightOutline,
    error = Color(0xFFBA1A1A),
    onError = Color.White
)

val AetherShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun AetherMeshTheme(
    darkTheme: Boolean = true,
    dynamicColor: Boolean = false,
    torModeActive: Boolean = false,
    content: @Composable () -> Unit
) {
    val baseScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> AetherDarkColorScheme
        else -> AetherLightColorScheme
    }

    val colorScheme = if (torModeActive && darkTheme) {
        baseScheme.copy(
            primary = TorViolet,
            primaryContainer = TorVioletContainer,
            onPrimaryContainer = Color(0xFFE9D5FF),
            onPrimary = Color.White
        )
    } else {
        baseScheme
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        shapes = AetherShapes,
        content = content
    )
}
