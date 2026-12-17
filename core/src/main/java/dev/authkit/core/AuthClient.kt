package dev.authkit.core

import dev.authkit.core.internal.AuthHttp
import dev.authkit.core.internal.AuthJson
import dev.authkit.core.internal.HttpResult
import dev.authkit.core.internal.Pkce
import dev.authkit.core.internal.TokenCache
import dev.authkit.core.okhttp.AuthKitInterceptor
import dev.authkit.core.passkey.PasskeyAuthenticator
import dev.authkit.core.passkey.PasskeyJson
import dev.authkit.core.storage.SessionStore
import java.net.URI
import java.net.URLDecoder
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.OkHttpClient

/**
 * The auth-kit client: signs in against the auth service, keeps the session token in a
 * [SessionStore], exposes [state], and mints JWTs for the app's backend.
 *
 * One instance per app (hold it in your DI container or Application). Call [restore] once at
 * launch. Every function is main-safe; failures throw [AuthKitException].
 *
 * @param httpClient a base client to share connection pools and timeouts with; the auth client
 *   derives its own from it (its cookie jar is replaced).
 * @param clockMillis wall clock, replaceable in tests.
 */
public class AuthClient(
    public val config: AuthKitConfig,
    private val store: SessionStore,
    httpClient: OkHttpClient = OkHttpClient(),
    private val clockMillis: () -> Long = System::currentTimeMillis
) {
    private val http = AuthHttp(config, httpClient)
    private val mutableState = MutableStateFlow<AuthState>(AuthState.Unknown)
    private val tokens = TokenCache(clockSeconds = { clockMillis() / 1000 }) { fetchJwt() }

    /** [AuthState.Unknown] until [restore]; then signed in or out. */
    public val state: StateFlow<AuthState> = mutableState.asStateFlow()

    /** The signed-in user, or null. */
    public val currentUser: User? get() = (state.value as? AuthState.SignedIn)?.user

    /**
     * Reads the stored session, publishes it, then checks it with the server. Offline, the stored
     * session stands; a session the server no longer knows signs the user out.
     */
    public suspend fun restore() {
        val stored = readStored()
        if (stored == null) {
            mutableState.value = AuthState.SignedOut
            return
        }
        mutableState.value = AuthState.SignedIn(stored.user)
        try {
            refreshSession()
        } catch (_: AuthKitException.Network) {
            // Keep the stored session; the next call retries.
        }
    }

    /** Fetches the session from the server. Returns null (and signs out locally) if it's gone. */
    public suspend fun refreshSession(): User? {
        val stored = readStored() ?: return null.also { signOutLocally() }
        val result = try {
            http.get(config.api("get-session"), bearer = stored.token)
        } catch (e: AuthKitException.Server) {
            if (e.status == HTTP_UNAUTHORIZED) return null.also { signOutLocally() }
            throw e
        }
        val body = result.body.trim()
        if (body.isEmpty() || body == "null") return null.also { signOutLocally() }
        val parsed = decode<SignInBody>(body)
        val user = parsed.user ?: return null.also { signOutLocally() }
        saveSession(result.authToken ?: stored.token, user, clearJwt = false)
        return user
    }

    // Email code

    /** Emails a 6-digit sign-in code. The server only says yes; it never reveals whether the email exists. */
    public suspend fun sendEmailCode(email: String) {
        http.post(config.api("email-otp/send-verification-otp"), encode(EmailBody(email.trim())))
    }

    /**
     * Signs in (or up) with the emailed code. A gated sign-up fails with
     * [AuthKitException.SIGN_UP_NOT_ALLOWED].
     */
    public suspend fun verifyEmailCode(email: String, code: String): User = completeSignIn(
        http.post(config.api("sign-in/email-otp"), encode(EmailOtpBody(email.trim(), code.trim())))
    )

    // Social with an ID token (Google via Credential Manager, or any provider with a native SDK)

    /** Signs in with a provider's ID token, e.g. from [dev.authkit.core.google.GoogleSignIn]. */
    public suspend fun signInWithIdToken(
        provider: String,
        idToken: String,
        nonce: String? = null,
        accessToken: String? = null
    ): User = completeSignIn(
        http.post(
            config.api("sign-in/social"),
            encode(SocialSignInBody(provider, IdTokenPayload(idToken, nonce, accessToken)))
        )
    )

    // Redirect sign-in (Apple on Android, and any provider without a native SDK)

    /**
     * Returns the URL to open in a Custom Tab ([dev.authkit.core.redirect.CustomTabs]) and marks a
     * redirect sign-in as pending. Hand the app link it ends at to [completeRedirectSignIn].
     */
    public fun startRedirectSignIn(provider: String): HttpUrl {
        val redirect = config.redirectUri ?: throw AuthKitException.Unexpected("AuthKitConfig.redirectUri is not set")
        store.remove(KEY_LINK)
        store.put(KEY_REDIRECT, "$provider|${clockMillis()}")
        return config.kit("native/start").newBuilder()
            .addQueryParameter("provider", provider)
            .addQueryParameter("redirect", redirect)
            .build()
    }

    /** True when [url] is our redirect URI (query ignored). Use it to route app links. */
    public fun isRedirect(url: String): Boolean {
        val expected = config.redirectUri ?: return false
        return withoutQuery(url).equals(withoutQuery(expected), ignoreCase = true)
    }

    /**
     * Finishes a redirect sign-in from the app link the server sent back
     * (`<redirectUri>?token=<one-time token>`). Refuses links when no sign-in is pending, so a
     * link from elsewhere can't sign the user into someone else's account.
     */
    public suspend fun completeRedirectSignIn(url: String): User {
        if (!isRedirect(url)) throw AuthKitException.Unexpected("Not this app's redirect URI")
        val pending = startedRecently(KEY_REDIRECT)
        store.remove(KEY_REDIRECT)
        if (!pending) throw AuthKitException.Unexpected("No redirect sign-in pending")
        val params = query(url)
        params["error"]?.let { throw AuthKitException.Server(HTTP_BAD_REQUEST, it, params["message"] ?: it) }
        val token = params["token"]?.takeIf { it.isNotBlank() }
            ?: throw AuthKitException.Unexpected("Redirect has no token")
        return completeSignIn(http.post(config.api("one-time-token/verify"), encode(TokenBody(token))))
    }

    /**
     * Which browser flow the next app link to [AuthKitConfig.redirectUri] belongs to, or null if
     * none started in the last 10 minutes. Route the link to [completeRedirectSignIn] or
     * [completeRedirectLink] accordingly.
     */
    public fun pendingRedirect(): RedirectKind? = when {
        startedRecently(KEY_LINK) -> RedirectKind.Link
        startedRecently(KEY_REDIRECT) -> RedirectKind.SignIn
        else -> null
    }

    // Linking a redirect-only provider (Apple on Android) to the signed-in user

    /**
     * Asks the server for a one-time link URL (`/api/auth-kit/native/link-intent`, server 0.1.3+)
     * and marks a link as pending. Open the URL in a Custom Tab (it keeps cookies across the
     * provider round trip, which the flow needs); the app link it ends at goes to
     * [completeRedirectLink]. The URL carries a single-use 3-minute code, never the session token.
     *
     * A PKCE-style verifier binds the link to this app: only its SHA-256 goes to the server, and
     * the ticket the browser brings back is worthless without it.
     */
    public suspend fun startRedirectLink(provider: String): HttpUrl {
        val redirect = config.redirectUri ?: throw AuthKitException.Unexpected("AuthKitConfig.redirectUri is not set")
        val verifier = Pkce.newVerifier()
        val result = http.post(
            config.kit("native/link-intent"),
            encode(LinkIntentBody(provider, redirect, Pkce.challenge(verifier))),
            bearer = requireToken()
        )
        val url = decode<LinkIntentResponse>(result.body).url.toHttpUrlOrNull()
            ?: throw AuthKitException.Unexpected("Link intent returned no URL")
        // Only ever open a page on our own auth server.
        if (url.host != config.authUrl.host || url.scheme != config.authUrl.scheme) {
            throw AuthKitException.Unexpected("Link URL is not on the auth server")
        }
        store.remove(KEY_REDIRECT)
        // Encrypted like the session: Android often kills the app while the Custom Tab is open.
        store.put(KEY_LINK, "$provider|${clockMillis()}|$verifier")
        return url
    }

    /**
     * Finishes a link from the app link and returns the linked accounts, fetched fresh.
     * - `?result=pending&ticket=…`: confirms with `/native/link-confirm` and the verifier.
     * - `?result=linked`: the provider was already linked to this user.
     * - `?error=<code>`: throws [AuthKitException.Server] with the code, e.g.
     *   `unable_to_link_account` or `account_already_linked_to_different_user`.
     * Confirm errors: `INVALID_TICKET`, `INVALID_CODE_VERIFIER`, `USER_MISMATCH`,
     * `ACCOUNT_ALREADY_LINKED`. Only a link this app started is confirmed.
     */
    public suspend fun completeRedirectLink(url: String): List<LinkedAccount> {
        if (!isRedirect(url)) throw AuthKitException.Unexpected("Not this app's redirect URI")
        val pending = store.get(KEY_LINK)
        val verifier = pending?.split('|')?.getOrNull(2)
        val started = startedRecently(KEY_LINK)
        store.remove(KEY_LINK)
        if (!started || verifier == null) throw AuthKitException.Unexpected("No link pending")
        val params = query(url)
        params["error"]?.let { throw AuthKitException.Server(HTTP_BAD_REQUEST, it, params["message"] ?: it) }
        when (params["result"]) {
            "pending" -> {
                val ticket = params["ticket"]?.takeIf { it.isNotBlank() }
                    ?: throw AuthKitException.Unexpected("Link redirect has no ticket")
                http.post(
                    config.kit("native/link-confirm"),
                    encode(LinkConfirmBody(ticket, verifier)),
                    bearer = requireToken()
                )
            }
            "linked" -> Unit
            else -> throw AuthKitException.Unexpected("Link redirect has no result")
        }
        return listAccounts()
    }

    // Passkeys

    /** Creates a passkey for the signed-in user. [name] labels it in the account screen. */
    public suspend fun registerPasskey(authenticator: PasskeyAuthenticator, name: String? = null): Passkey {
        val token = requireToken()
        val options = http.get(config.api("passkey/generate-register-options"), bearer = token).body
        val response = authenticator.create(PasskeyJson.creationRequest(options))
        val result = http.post(
            config.api("passkey/verify-registration"),
            PasskeyJson.registrationBody(response, name),
            bearer = token,
            withOrigin = true
        )
        return decode(result.body)
    }

    /** Signs in with a passkey already on the device or in the user's password manager. */
    public suspend fun signInWithPasskey(authenticator: PasskeyAuthenticator): User {
        val options = http.get(config.api("passkey/generate-authenticate-options")).body
        val response = authenticator.get(PasskeyJson.assertionRequest(options))
        return completeSignIn(
            http.post(
                config.api("passkey/verify-authentication"),
                PasskeyJson.authenticationBody(response),
                withOrigin = true
            )
        )
    }

    public suspend fun listPasskeys(): List<Passkey> =
        decode(http.get(config.api("passkey/list-user-passkeys"), bearer = requireToken()).body)

    public suspend fun deletePasskey(id: String) {
        http.post(config.api("passkey/delete-passkey"), encode(IdBody(id)), bearer = requireToken())
    }

    // Linked sign-in methods

    public suspend fun listAccounts(): List<LinkedAccount> =
        decode(http.get(config.api("list-accounts"), bearer = requireToken()).body)

    /** Links another provider by ID token (e.g. Google). The provider must confirm the email. */
    public suspend fun linkWithIdToken(provider: String, idToken: String, nonce: String? = null) {
        http.post(
            config.api("link-social"),
            encode(SocialSignInBody(provider, IdTokenPayload(idToken, nonce))),
            bearer = requireToken()
        )
    }

    /**
     * Unlinks by [LinkedAccount.id] (not the provider id). The server refuses to remove the last
     * method, and needs a session from the last day: on [needsFreshSignIn], sign in again and retry.
     */
    public suspend fun unlinkAccount(accountId: String) {
        http.post(config.api("unlink-account"), encode(UnlinkBody(accountId)), bearer = requireToken())
    }

    // Sign out and delete

    /** Ends the session on the server (best effort) and forgets it locally. Never throws. */
    public suspend fun signOut() {
        val token = readStored()?.token
        signOutLocally()
        if (token != null) runCatching { http.post(config.api("sign-out"), "{}", bearer = token) }
    }

    /**
     * Deletes the account. Depending on the server's config it's immediate, or the server emails a
     * confirmation link. A session older than a day fails with [needsFreshSignIn] true:
     * have the user sign in again, then retry.
     */
    public suspend fun deleteAccount(): DeleteAccountResult {
        val result = http.post(config.api("delete-user"), "{}", bearer = requireToken())
        val body = runCatching { decode<SuccessBody>(result.body) }.getOrNull()
        if (body?.message?.contains("email", ignoreCase = true) ==
            true
        ) {
            return DeleteAccountResult.ConfirmationEmailSent
        }
        signOutLocally()
        return DeleteAccountResult.Deleted
    }

    // JWT for the app's backend

    /**
     * A JWT for the app's backend, cached and refreshed when under 60 s remain. Pass the JWT the
     * backend just rejected as [rejected] to force a new one. Concurrent calls share one request.
     */
    public suspend fun backendToken(rejected: String? = null): BackendToken {
        requireToken()
        return tokens.get(rejected)
    }

    /** An OkHttp interceptor for the app's backend client: bearer JWT, one retry on 401. */
    public fun backendInterceptor(): Interceptor = AuthKitInterceptor(this)

    // Internals

    private suspend fun fetchJwt(): String {
        val token = requireToken()
        val result = try {
            http.get(config.api("token"), bearer = token)
        } catch (e: AuthKitException.Server) {
            if (e.status == HTTP_UNAUTHORIZED) {
                signOutLocally()
                throw AuthKitException.NotSignedIn()
            }
            throw e
        }
        result.authToken?.let { updateToken(it) }
        return decode<TokenBody>(result.body).token
    }

    private suspend fun completeSignIn(result: HttpResult): User {
        val body = decode<SignInBody>(result.body)
        val token = result.authToken ?: body.token ?: body.session?.token
            ?: throw AuthKitException.Unexpected("Sign-in response has no session token")
        val user = body.user ?: run {
            val session = http.get(config.api("get-session"), bearer = token)
            decode<SignInBody>(session.body).user
        } ?: throw AuthKitException.Unexpected("Sign-in response has no user")
        saveSession(token, user, clearJwt = true)
        return user
    }

    private fun startedRecently(key: String): Boolean {
        val startedAt = store.get(key)?.split('|')?.getOrNull(1)?.toLongOrNull() ?: return false
        return clockMillis() - startedAt <= REDIRECT_MAX_AGE_MS
    }

    private fun requireToken(): String = readStored()?.token ?: throw AuthKitException.NotSignedIn()

    @Synchronized
    private fun saveSession(token: String, user: User, clearJwt: Boolean) {
        if (clearJwt) tokens.clear()
        store.put(KEY_SESSION, AuthJson.encodeToString(StoredSession(token, user)))
        mutableState.value = AuthState.SignedIn(user)
    }

    @Synchronized
    private fun updateToken(token: String) {
        val stored = readStored() ?: return
        if (stored.token != token) store.put(KEY_SESSION, AuthJson.encodeToString(stored.copy(token = token)))
    }

    @Synchronized
    private fun signOutLocally() {
        tokens.clear()
        store.remove(KEY_SESSION)
        mutableState.value = AuthState.SignedOut
    }

    private fun readStored(): StoredSession? = store.get(KEY_SESSION)?.let {
        runCatching { AuthJson.decodeFromString<StoredSession>(it) }.getOrNull()
    }

    private inline fun <reified T> encode(value: T): String = AuthJson.encodeToString(value)

    private inline fun <reified T> decode(body: String): T = try {
        AuthJson.decodeFromString<T>(body)
    } catch (e: IllegalArgumentException) {
        throw AuthKitException.Unexpected("Unexpected response from the auth service", e)
    }

    private fun withoutQuery(url: String): String = url.substringBefore('#').substringBefore('?').trimEnd('/')

    private fun query(url: String): Map<String, String> {
        val raw = runCatching { URI(url).rawQuery }.getOrNull() ?: return emptyMap()
        return raw.split('&').filter { it.isNotEmpty() }.associate { pair ->
            val key = pair.substringBefore('=')
            val value = pair.substringAfter('=', "")
            URLDecoder.decode(key, "UTF-8") to URLDecoder.decode(value, "UTF-8")
        }
    }

    private companion object {
        const val KEY_SESSION = "session"
        const val KEY_REDIRECT = "redirect"
        const val KEY_LINK = "link"
        const val REDIRECT_MAX_AGE_MS = 10 * 60 * 1000L
        const val HTTP_UNAUTHORIZED = 401
        const val HTTP_BAD_REQUEST = 400
    }
}
