# Aether-Meshenger R8 rules. Native/JNI libraries keep their entry points;
# everything else is shrunk/obfuscated.

# WebRTC JNI
-keep class org.webrtc.** { *; }
-keep interface org.webrtc.** { *; }

# LibVLC JNI
-keep class org.videolan.** { *; }

# kmp-tor (executes bundled tor binary, reflection on resource loaders)
-keep class io.matthewnelson.** { *; }

# BouncyCastle lightweight crypto (provider/service lookups)
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# ML Kit barcode + Play services internals
-keep class com.google.mlkit.** { *; }
-keep class com.google.android.gms.** { *; }
-dontwarn com.google.mlkit.**
-dontwarn com.google.android.gms.**

# CameraX
-keep class androidx.camera.** { *; }
-dontwarn androidx.camera.**

# ZXing
-keep class com.google.zxing.** { *; }

# Room: generated DAOs/databases + entities referenced by name in queries
-keep class com.example.data.local.** { *; }
-keep class * extends androidx.room.RoomDatabase { *; }
-dontwarn androidx.room.**

# Kotlin coroutines / serialization-free JSON (org.json is framework)
-keepattributes Signature, InnerClasses, EnclosingMethod
-keepattributes RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations
-dontwarn kotlinx.coroutines.**
-dontwarn okhttp3.**
-dontwarn okio.**

# kmp-tor process helpers reference desktop JVM management APIs (guarded at
# runtime, absent on Android).
-dontwarn java.lang.management.**
