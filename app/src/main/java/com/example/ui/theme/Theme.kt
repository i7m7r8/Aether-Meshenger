package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/**
 * Signal cobalt (#2C6BED) primary + Jami teal (#00D09C) secondary in both
 * schemes. Dynamic color is intentionally off: the brand identity should not
 * change with the user's wallpaper.
 */
private val AetherDarkColorScheme = darkColorScheme(
    primary = SignalCobaltBright,
    onPrimary = Color.White,
    primaryContainer = SignalCobaltContainer,
    onPrimaryContainer = Color(0xFFD6E4FF),
    secondary = JamiTeal,
    onSecondary = Color(0xFF00382A),
    secondaryContainer = JamiTealContainer,
    onSecondaryContainer = Color(0xFF8CF5D2),
    tertiary = TorViolet,
    onTertiary = Color(0xFF2A0A54),
    tertiaryContainer = TorVioletContainer,
    onTertiaryContainer = Color(0xFFE9D5FF),
    background = SignalBg,
    onBackground = TextPrimary,
    surface = SignalSurface,
    onSurface = TextPrimary,
    surfaceVariant = SignalSurfaceVariant,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = Color(0xFF0A0D11),
    surfaceContainerLow = Color(0xFF12161D),
    surfaceContainer = SignalSurface,
    surfaceContainerHigh = SignalSurfaceHigh,
    surfaceContainerHighest = Color(0xFF2E3746),
    outline = SignalOutline,
    outlineVariant = Color(0xFF2A323F),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    scrim = Color.Black
)

private val AetherLightColorScheme = lightColorScheme(
    primary = SignalCobalt,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE7FF),
    onPrimaryContainer = Color(0xFF0A2A6B),
    secondary = JamiTealDark,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFC7F9EB),
    onSecondaryContainer = Color(0xFF002117),
    tertiary = LightVioletTertiary,
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFF3E8FF),
    onTertiaryContainer = Color(0xFF2E1065),
    background = LightBg,
    onBackground = Color(0xFF14181F),
    surface = LightSurface,
    onSurface = Color(0xFF14181F),
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = Color(0xFF4A5262),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFFBFCFD),
    surfaceContainer = LightSurfaceContainer,
    surfaceContainerHigh = Color(0xFFE9ECF1),
    surfaceContainerHighest = Color(0xFFE2E6EC),
    outline = LightOutline,
    outlineVariant = Color(0xFFD8DEE7),
    error = Color(0xFFBA1A1A),
    onError = Color.White,
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    scrim = Color.Black
)

val AetherShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

/**
 * @param darkTheme pass `isSystemInDarkTheme()` (or a user setting) from the
 *   call site; defaults to the system setting.
 * @param dynamicColor kept for call-site compatibility; ignored on purpose so
 *   the Signal/Jami brand palette is always used.
 * @param torModeActive swaps the primary to Tor violet in both schemes.
 */
@Composable
fun AetherMeshTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    torModeActive: Boolean = false,
    content: @Composable () -> Unit
) {
    val baseScheme = if (darkTheme) AetherDarkColorScheme else AetherLightColorScheme

    val colorScheme = if (torModeActive) {
        if (darkTheme) {
            baseScheme.copy(
                primary = TorViolet,
                onPrimary = Color(0xFF2A0A54),
                primaryContainer = TorVioletContainer,
                onPrimaryContainer = Color(0xFFE9D5FF)
            )
        } else {
            baseScheme.copy(
                primary = LightVioletTertiary,
                onPrimary = Color.White,
                primaryContainer = Color(0xFFF3E8FF),
                onPrimaryContainer = Color(0xFF2E1065)
            )
        }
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
