package com.mycelium.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

@Immutable
data class MyceliumColors(
    val isDark: Boolean,
    val canvas: Color,
    val subtle: Color,
    val elevated: Color,
    val hairline: Color,
    val inkPrimary: Color,
    val inkSecondary: Color,
    val inkTertiary: Color,
    val brandPrimary: Color,
    val brandPrimaryHover: Color,
    val brandTint: Color,
    val likeRose: Color,
    val repostEmerald: Color,
    val onlineGreen: Color,
    val addressBg: Color,
    val addressInk: Color,
)

val LightMyceliumColors = MyceliumColors(
    isDark = false,
    canvas = Color(0xFFFFFFFF),
    subtle = Color(0xFFF7F9FB),
    elevated = Color(0xFFFFFFFF),
    hairline = Color(0xFFEFF3F4),
    inkPrimary = Color(0xFF0F1419),
    inkSecondary = Color(0xFF536471),
    inkTertiary = Color(0xFF8B98A5),
    brandPrimary = Color(0xFF1185FE),
    brandPrimaryHover = Color(0xFF0070E0),
    brandTint = Color(0xFFE8F3FF),
    likeRose = Color(0xFFF91880),
    repostEmerald = Color(0xFF00BA7C),
    onlineGreen = Color(0xFF16A34A),
    addressBg = Color(0xFFE7F7EF),
    addressInk = Color(0xFF0F7A4A),
)

val DarkMyceliumColors = MyceliumColors(
    isDark = true,
    canvas = Color(0xFF15202B),
    subtle = Color(0xFF1C2732),
    elevated = Color(0xFF1E2732),
    hairline = Color(0xFF2F3B47),
    inkPrimary = Color(0xFFF7F9F9),
    inkSecondary = Color(0xFF8B98A5),
    inkTertiary = Color(0xFF6B7B8A),
    brandPrimary = Color(0xFF1D9BF0),
    brandPrimaryHover = Color(0xFF38A8F5),
    brandTint = Color(0xFF152D44),
    likeRose = Color(0xFFF91880),
    repostEmerald = Color(0xFF00BA7C),
    onlineGreen = Color(0xFF22C55E),
    addressBg = Color(0xFF103326),
    addressInk = Color(0xFF4ADE80),
)

val LocalMyceliumColors = staticCompositionLocalOf { LightMyceliumColors }

val MyceliumTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 19.sp,
        lineHeight = 24.sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 18.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 13.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
    ),
)

@Composable
fun MyceliumTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit,
) {
    val colors = if (darkTheme) DarkMyceliumColors else LightMyceliumColors

    val materialScheme = if (darkTheme) {
        darkColorScheme(
            primary = colors.brandPrimary,
            onPrimary = Color.White,
            primaryContainer = colors.brandTint,
            onPrimaryContainer = colors.brandPrimary,
            secondary = colors.repostEmerald,
            onSecondary = Color.White,
            background = colors.canvas,
            onBackground = colors.inkPrimary,
            surface = colors.canvas,
            onSurface = colors.inkPrimary,
            surfaceVariant = colors.subtle,
            onSurfaceVariant = colors.inkSecondary,
            outline = colors.hairline,
            outlineVariant = colors.hairline,
        )
    } else {
        lightColorScheme(
            primary = colors.brandPrimary,
            onPrimary = Color.White,
            primaryContainer = colors.brandTint,
            onPrimaryContainer = colors.brandPrimary,
            secondary = colors.repostEmerald,
            onSecondary = Color.White,
            background = colors.canvas,
            onBackground = colors.inkPrimary,
            surface = colors.canvas,
            onSurface = colors.inkPrimary,
            surfaceVariant = colors.subtle,
            onSurfaceVariant = colors.inkSecondary,
            outline = colors.hairline,
            outlineVariant = colors.hairline,
        )
    }

    CompositionLocalProvider(LocalMyceliumColors provides colors) {
        MaterialTheme(
            colorScheme = materialScheme,
            typography = MyceliumTypography,
            content = content,
        )
    }
}
