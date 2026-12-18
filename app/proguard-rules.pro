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

# WebRTC: native JNI_OnLoad resolves org.jni_zero by name; the webrtc-sdk AAR
# ships no consumer rules. Without this keep, R8 renames/removes
# org.jni_zero.JniInit and libjingle_peerconnection_so aborts in JNI_OnLoad
# (native crash on open, no Java dialog) — root cause of the run #44
# arm64 auto-close. Eager at startup via ViewModel -> WebRtcCallEngine.
-keep class org.jni_zero.** { *; }
-dontwarn org.jni_zero.**
-keepclasseswithmembers,includedescriptorclasses,allowaccessmodification,allowoptimization class ** {
    @org.jni_zero.CalledByNative <methods>;
}
-keepclasseswithmembers,allowaccessmodification class ** {
    @org.jni_zero.AccessedByNative <fields>;
}

# ML Kit / Firebase component discovery: MlKitInitProvider runs before
# Application.onCreate; firebase-components 16.1.0 (via play-services-mlkit)
# ships only a bare keep, which AGP 9 strict full mode no longer extends
# to <init>().
-keep class * implements com.google.firebase.components.ComponentRegistrar { <init>(); }
-keep class com.google.firebase.components.** { *; }
-keep class com.google.android.datatransport.** { *; }
-dontwarn com.google.firebase.components.**
-dontwarn com.google.android.datatransport.**

# App Startup initializers are instantiated reflectively from merged-manifest
# meta-data, which R8 does not treat as references.
-keep class * extends androidx.startup.Initializer { <init>(); }
-keep class androidx.startup.** { *; }
-keep class androidx.profileinstaller.** { *; }
-keep class androidx.emoji2.** { *; }

# Retrace readability
-keepattributes SourceFile,LineNumberTable

# Defensive jni_zero/WebRTC rules (Chromium upstream). Redundant while the
# blanket org.webrtc/org.jni_zero keeps above exist, but they protect the
# 112 classes using org.webrtc.CalledByNative if keeps are ever narrowed.
-dontwarn org.webrtc.**
-keepattributes RuntimeInvisibleAnnotations,RuntimeVisibleAnnotations
-keepclasseswithmembers,includedescriptorclasses,allowaccessmodification,allowoptimization class ** {
    @org.webrtc.CalledByNative <methods>;
}
-keepclasseswithmembers,includedescriptorclasses,allowaccessmodification,allowoptimization class ** {
    @org.jni_zero.CalledByNativeUnchecked <methods>;
}
-keepclasseswithmembers,includedescriptorclasses,allowaccessmodification,allowoptimization class ** {
    @org.webrtc.CalledByNativeUnchecked <methods>;
}
-keepclasseswithmembernames,includedescriptorclasses,allowaccessmodification class ** {
    native <methods>;
}

# Diagnosability (v1.1.2): keep app media classes and every WebRTC
# observer/sink implementation unrenamed, so a crash stack trace from a
# release build names the real class/method instead of an obfuscated one.
# R8 shrinking/optimization stays ON; this only pins names in this slice.
-keep class com.example.media.** { *; }
-keep class ** implements org.webrtc.PeerConnection$Observer { *; }
-keep class ** implements org.webrtc.SdpObserver { *; }
-keep class ** implements org.webrtc.VideoSink { *; }
-keep class ** implements org.webrtc.CameraVideoCapturer$CameraEventsHandler { *; }
