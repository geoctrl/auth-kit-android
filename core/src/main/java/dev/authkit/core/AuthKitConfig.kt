package dev.authkit.core

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl

/**
 * What an app tells the client about its auth server.
 *
 * @property authUrl the auth service origin, e.g. `https://auth.fullplate.app`
 *   (`http://10.0.2.2:3140` from the emulator in dev).
 * @property redirectUri the app link the server sends redirect sign-ins back to.
 *   It must be listed in the server's `NATIVE_REDIRECT_URLS`. Null turns redirect
 *   sign-in off.
 * @property googleServerClientId the Google *web* client ID (first entry of the
 *   server's `GOOGLE_CLIENT_IDS`). Credential Manager mints ID tokens for it.
 * @param origin the `Origin` sent on passkey verify calls. Defaults to [authUrl]'s origin. Set it
 *   to the server's `BETTER_AUTH_URL` origin when the app reaches the server under another name,
 *   e.g. `http://localhost:3140` while the emulator calls `http://10.0.2.2:3140`.
 * @property magicLinkUrl the server's `MAGIC_LINK_URL`: the App Link that emailed sign-in links
 *   open. [AuthClient.handle] signs in from it.
 * @property resetPasswordUrl the server's `RESET_PASSWORD_URL`. [AuthClient.handle] returns its token.
 * @property verifyEmailUrl the server's `VERIFY_EMAIL_URL`. [AuthClient.handle] verifies the email.
 */
public class AuthKitConfig(
    authUrl: String,
    public val redirectUri: String? = null,
    public val googleServerClientId: String? = null,
    origin: String? = null,
    public val magicLinkUrl: String? = null,
    public val resetPasswordUrl: String? = null,
    public val verifyEmailUrl: String? = null
) {
    public val authUrl: HttpUrl = authUrl.trimEnd('/').toHttpUrl()

    /** `scheme://host[:port]`, sent as `Origin` on passkey verify calls (the server's docs/contract.md, native client notes). */
    public val origin: String = origin?.trimEnd('/') ?: run {
        val default = HttpUrl.defaultPort(this.authUrl.scheme)
        val port = if (this.authUrl.port == default) "" else ":${this.authUrl.port}"
        "${this.authUrl.scheme}://${this.authUrl.host}$port"
    }

    internal fun api(path: String): HttpUrl = authUrl.newBuilder()
        .encodedPath("/api/auth/${path.trimStart('/')}")
        .build()

    internal fun kit(path: String): HttpUrl = authUrl.newBuilder()
        .encodedPath("/api/auth-kit/${path.trimStart('/')}")
        .build()

    public companion object {
        /** Server versions this release is tested against. */
        public const val SUPPORTED_SERVER: String = ">=0.1.4 <0.2.0"
    }
}
