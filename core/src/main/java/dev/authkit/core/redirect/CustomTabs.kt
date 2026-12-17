package dev.authkit.core.redirect

import android.content.Context
import android.content.Intent
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.net.toUri
import okhttp3.HttpUrl

/** Opens a redirect sign-in URL (from `AuthClient.startRedirectSignIn`) in a Custom Tab. */
public object CustomTabs {
    public fun open(context: Context, url: HttpUrl) {
        val intent = CustomTabsIntent.Builder().setShowTitle(true).build()
        if (context !is android.app.Activity) intent.intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        intent.launchUrl(context, url.toString().toUri())
    }
}
