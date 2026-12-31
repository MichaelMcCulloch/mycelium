# Keep JNI native bridge signatures intact
-keep class com.mycelium.app.nativebridge.MyceliumNativeBridge { *; }
-keepclassmembers class com.mycelium.app.nativebridge.MyceliumNativeBridge {
    native <methods>;
}
# Keep UnifiedPush receiver, APK install receiver & security enums
-keep class com.mycelium.app.security.MyceliumUnifiedPushReceiver { *; }
-keep class com.mycelium.app.security.ApkInstallResultReceiver { *; }
-keep enum com.mycelium.app.security.HardwareSecurityTier { *; }
