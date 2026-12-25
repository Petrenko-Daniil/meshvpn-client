# Keep gomobile-generated classes and JNI entry points intact when shrinking is enabled later.
-keep class go.** { *; }
-keep class org.meshvpn.core.** { *; }
