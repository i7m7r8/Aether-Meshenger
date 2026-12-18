package com.example.ui.theme

import androidx.compose.ui.graphics.Color

/**
 * Aether-Meshenger brand palette: Signal cobalt + Jami teal.
 *
 * Screens must read colors from `MaterialTheme.colorScheme` so light and dark
 * both work. The named constants below exist for the theme definition itself
 * and for compatibility with screens that still reference them directly.
 */

// Brand
val SignalCobalt = Color(0xFF2C6BED)
val SignalCobaltBright = Color(0xFF5B8DEF)
val SignalCobaltContainer = Color(0xFF17326B)
val JamiTeal = Color(0xFF00D09C)
val JamiTealDark = Color(0xFF00795C)
val JamiTealContainer = Color(0xFF06382B)

// Dark scheme surfaces (true dark, slightly blue-black like Signal dark)
val SignalBg = Color(0xFF0E1116)
val SignalSurface = Color(0xFF151A21)
val SignalSurfaceVariant = Color(0xFF1E242E)
val SignalSurfaceHigh = Color(0xFF262E3A)
val SignalOutline = Color(0xFF3A4454)
val SignalBubbleOutgoing = SignalCobalt
val SignalBubbleIncoming = SignalSurfaceVariant

// Light scheme surfaces (clean white / soft gray like Signal light)
val LightBg = Color(0xFFF6F7F9)
val LightSurface = Color(0xFFFFFFFF)
val LightSurfaceVariant = Color(0xFFE8EBF0)
val LightSurfaceContainer = Color(0xFFF0F2F5)
val LightOutline = Color(0xFFC3CAD4)
val LightCobaltPrimary = SignalCobalt
val LightEmeraldSecondary = JamiTealDark
val LightVioletTertiary = Color(0xFF6B21A8)

// Accents
val QuantumCyan = Color(0xFF00B8D9)
val QuantumCyanDark = Color(0xFF0088A3)
val QuantumCyanContainer = Color(0xFF0A3242)
val MeshEmerald = JamiTeal
val MeshEmeraldContainer = JamiTealContainer
val TorViolet = Color(0xFF9D6BFF)
val TorVioletContainer = Color(0xFF31144D)
val AmberAlert = Color(0xFFFFB020)
val CrimsonAlert = Color(0xFFFF4D6D)

// Legacy aliases kept for screens that still reference the old names.
val ObsidianBg = SignalBg
val ObsidianSurface = SignalSurface
val ObsidianSurfaceVariant = SignalSurfaceVariant
val ObsidianSurfaceHigh = SignalSurfaceHigh
val ObsidianOutline = SignalOutline

val TextPrimary = Color(0xFFF3F6FC)
val TextSecondary = Color(0xFF9BA7BC)
val TextMuted = Color(0xFF6B778D)
