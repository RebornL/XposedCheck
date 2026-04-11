# Add project specific ProGuard rules here.

# Keep Android entry points and framework-required classes
-keep class com.example.xposedcheck.ui.MainActivity { *; }

# Keep public API of detection classes (called from MainActivity)
-keepclassmembers class com.example.xposedcheck.detection.PatchDetector {
    public static <methods>;
}
-keepclassmembers class com.example.xposedcheck.detection.PatchDetector$DetectionResult {
    public <fields>;
}
-keepclassmembers class com.example.xposedcheck.utils.ApkSignatureReader {
    public static <methods>;
    public static class * { *; }
}
-keepclassmembers class com.example.xposedcheck.utils.ApkSignatureReader$SignatureInfo {
    public <fields>;
}

# Keep AndroidX and Material components
-keep class androidx.** { *; }
-keep class com.google.android.material.** { *; }
-keep class androidx.constraintlayout.** { *; }

# Keep R class references
-keepclassmembers class **.R$* { *; }

# Keep native methods
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Keep enum classes
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Keep Parcelable implementations
-keep class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}

# Keep Serializable implementations
-keepclassmembers class * implements java.io.Serializable {
    static final long serialVersionUID;
    private static final java.io.ObjectStreamField[] serialPersistentFields;
    private void writeObject(java.io.ObjectOutputStream);
    private void readObject(java.io.ObjectInputStream);
}

# Suppress warnings for optional dependencies
-dontwarn org.conscrypt.**