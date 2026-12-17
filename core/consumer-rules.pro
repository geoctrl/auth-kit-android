# kotlinx.serialization models in dev.authkit.core
-keepclassmembers class dev.authkit.core.** {
    *** Companion;
}
-keepclasseswithmembers class dev.authkit.core.** {
    kotlinx.serialization.KSerializer serializer(...);
}
