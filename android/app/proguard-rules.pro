# UniFFI generated Kotlin bindings and native JNA callbacks
-keep class uniffi.nitrokey_wallet_core.** { *; }

# JNA native bridge & structures (16 KB aligned libjnidispatch.so in JNA 5.16.0@aar)
-keep class com.sun.jna.** { *; }
-dontwarn java.awt.**
-keep class * implements com.sun.jna.Structure$ByValue { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * implements com.sun.jna.Callback { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
}

# Preserve annotations for kotlinx.serialization & Parcelize
-keepattributes *Annotation*, InnerClasses, Signature
-keepclassmembers class kotlinx.serialization.json.** { *; }
-keep,includedescriptorclasses class com.nitrokey.wallet.data.**$$serializer { *; }
-keepclassmembers class com.nitrokey.wallet.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.nitrokey.wallet.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
