package dev.authkit.sample

import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.edit
import java.security.MessageDigest
import java.util.Base64

/** What the harness lets you change at runtime, kept in prefs. */
data class SampleSettings(val authUrl: String, val origin: String, val googleClientId: String) {
    fun save(context: Context) {
        prefs(context).edit {
            putString("authUrl", authUrl)
            putString("origin", origin)
            putString("googleClientId", googleClientId)
        }
    }

    companion object {
        const val REDIRECT_URI = "authkit-dev://auth/callback"

        fun load(context: Context): SampleSettings {
            val prefs = prefs(context)
            return SampleSettings(
                authUrl = prefs.getString("authUrl", null) ?: BuildConfig.DEFAULT_AUTH_URL,
                origin = prefs.getString("origin", null).orEmpty(),
                googleClientId = prefs.getString("googleClientId", null).orEmpty()
            )
        }

        private fun prefs(context: Context) = context.getSharedPreferences("sample", Context.MODE_PRIVATE)
    }
}

/** This build's signing certificate, as the server and assetlinks.json want it. */
data class SigningIdentity(val apkKeyHash: String, val sha256Fingerprint: String) {
    companion object {
        fun of(context: Context): SigningIdentity {
            val info = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES
            )
            val cert = info.signingInfo!!.apkContentsSigners.first().toByteArray()
            val digest = MessageDigest.getInstance("SHA-256").digest(cert)
            return SigningIdentity(
                apkKeyHash = "android:apk-key-hash:" + Base64.getUrlEncoder().withoutPadding().encodeToString(digest),
                sha256Fingerprint = digest.joinToString(":") { "%02X".format(it) }
            )
        }
    }
}
