# Release-only stripping: no log capture in shipped builds.
# Removes android.util.Log calls (and their argument construction where R8
# can prove it side-effect free) from the release APK. Debug builds keep
# full logging + ICE diagnostics for support.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static int println(...);
}
# NOTE: no PrintStream/PrintWriter rule — P2P protocol framing uses
# writer.println(frame); a broad println strip would break messaging.
# No source file / line numbers in release stack traces.
-renamesourcefileattribute SourceFile
