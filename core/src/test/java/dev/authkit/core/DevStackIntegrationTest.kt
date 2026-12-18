package dev.authkit.core

import dev.authkit.core.storage.InMemorySessionStore
import java.util.UUID
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Against the server's dev stack (compose.yaml). Skipped unless AUTHKIT_AUTH_URL and
 * AUTHKIT_BACKEND_URL are set, e.g. http://localhost:3140 and http://localhost:3240.
 * Expects every sign-in method on (the dev stack's default) and the email-link pages set as
 * scripts/dev-stack.sh sets them (MAGIC_LINK_URL=https://localhost/auth/magic-link and so on).
 */
class DevStackIntegrationTest {
    private val authUrl = System.getenv("AUTHKIT_AUTH_URL")
    private val backendUrl = System.getenv("AUTHKIT_BACKEND_URL")
    private val http = OkHttpClient()

    private fun backend(method: String, path: String, body: String? = null): String {
        val builder = Request.Builder().url("$backendUrl$path")
        if (body != null) builder.method(method, body.toRequestBody("application/json".toMediaType()))
        return http.newCall(builder.build()).execute().use { it.body!!.string() }
    }

    private fun latestCode(email: String): String {
        val emails = Json.parseToJsonElement(backend("GET", "/test/emails?to=$email")).jsonObject["emails"]!!.jsonArray
        val data = emails.first().jsonObject["data"]!!.jsonObject
        return data["code"]!!.jsonPrimitive.content
    }

    private fun latestLink(email: String, type: String): String {
        val emails = Json.parseToJsonElement(backend("GET", "/test/emails?to=$email")).jsonObject["emails"]!!.jsonArray
        val mail = emails.first { it.jsonObject["type"]!!.jsonPrimitive.content == type }
        return mail.jsonObject["data"]!!.jsonObject["url"]!!.jsonPrimitive.content
    }

    private fun linkClient() = AuthClient(
        AuthKitConfig(
            authUrl!!,
            magicLinkUrl = "https://localhost/auth/magic-link",
            resetPasswordUrl = "https://localhost/auth/reset-password",
            verifyEmailUrl = "https://localhost/auth/verify-email"
        ),
        InMemorySessionStore()
    )

    @Test fun configListsTheDevStacksMethods() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val config = linkClient().fetchConfig()
        assertEquals("0.1.4", config.version)
        for (m in listOf(
            SignInMethod.EMAIL_PASSWORD,
            SignInMethod.EMAIL_OTP,
            SignInMethod.MAGIC_LINK,
            SignInMethod.PASSKEY
        )) {
            assertTrue("$m in ${config.methods}", config.has(m))
        }
    }

    @Test fun passwordSignUpVerifySignInChangeAndReset() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val client = linkClient()
        val email = "password-${UUID.randomUUID()}@example.com"

        val short = runCatching { client.signUpWithEmail(email, "short", "Pat") }.exceptionOrNull()
        assertTrue("$short", short!!.hasAuthCode(AuthKitException.PASSWORD_TOO_SHORT))
        assertEquals(SignUpResult.CheckEmail, client.signUpWithEmail(email, "password-one", "Pat"))
        // A taken email gets the same answer.
        assertEquals(SignUpResult.CheckEmail, client.signUpWithEmail(email, "password-two", "Pat"))

        val unverified = runCatching { client.signInWithEmail(email, "password-one") }.exceptionOrNull()
        assertTrue("$unverified", unverified!!.hasAuthCode(AuthKitException.EMAIL_NOT_VERIFIED))
        client.resendVerificationEmail(email)

        assertEquals(IncomingLink.EmailVerified, client.handle(latestLink(email, "verify-email")))
        assertEquals(AuthState.Unknown, client.state.value) // verifying doesn't sign in

        val wrong = runCatching { client.signInWithEmail(email, "not-the-password") }.exceptionOrNull()
        assertTrue("$wrong", wrong!!.hasAuthCode(AuthKitException.INVALID_EMAIL_OR_PASSWORD))
        val user = client.signInWithEmail(email, "password-one")
        assertTrue(user.emailVerified)
        assertEquals(user.id, client.backendToken().claims["sub"])

        val badCurrent = runCatching { client.changePassword("nope-nope", "password-two") }.exceptionOrNull()
        assertTrue("$badCurrent", badCurrent!!.hasAuthCode(AuthKitException.INVALID_PASSWORD))
        client.changePassword("password-one", "password-two", revokeOtherSessions = true)
        // The new token from set-auth-token works.
        assertEquals(user.id, client.refreshSession()?.id)

        client.requestPasswordReset(email)
        val reset = client.handle(latestLink(email, "reset-password")) as IncomingLink.ResetPassword
        client.resetPassword(reset.token, "password-three")
        assertEquals(AuthState.SignedOut, client.state.value)
        val reused = runCatching { client.resetPassword(reset.token, "password-four") }.exceptionOrNull()
        assertTrue("$reused", reused!!.hasAuthCode(AuthKitException.INVALID_TOKEN))
        assertEquals(user.id, client.signInWithEmail(email, "password-three").id)
        client.deleteAccount()
        Unit
    }

    @Test fun magicLinkSignsInOnceThroughHandle() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val client = linkClient()
        val email = "magic-${UUID.randomUUID()}@example.com"
        client.sendMagicLink(email, name = "Mags")
        val link = latestLink(email, "magic-link")
        assertTrue(link, link.startsWith("https://localhost/auth/magic-link?token="))

        val signedIn = client.handle(link) as IncomingLink.SignedIn
        assertEquals(email, signedIn.user.email)
        assertTrue(signedIn.user.emailVerified)
        assertEquals(signedIn.user.id, client.backendToken().claims["sub"])

        val again = runCatching { linkClient().handle(link) }.exceptionOrNull()
        assertTrue("$again", again!!.hasAuthCode(AuthKitException.INVALID_TOKEN))
        client.deleteAccount()
        Unit
    }

    @Test fun serverVersionIsSupported() {
        assumeTrue(authUrl != null && backendUrl != null)
        val health = http.newCall(Request.Builder().url("$authUrl/health").build()).execute().use { it.body!!.string() }
        val version = Json.parseToJsonElement(health).jsonObject["version"]!!.jsonPrimitive.content
        assertTrue(version, version.startsWith("0.1."))
        // AuthKitConfig.SUPPORTED_SERVER is ">=0.1.4 <0.2.0" (sign-in methods, /config).
        assertTrue(version, (version.substringAfterLast('.').toIntOrNull() ?: 0) >= 4)
    }

    @Test fun emailCodeSignInTokenAccountsAndDelete() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val client = AuthClient(AuthKitConfig(authUrl!!), InMemorySessionStore())
        val email = "android-${UUID.randomUUID()}@example.com"

        client.sendEmailCode(email)
        val user = client.verifyEmailCode(email, latestCode(email))
        assertEquals(email, user.email)
        assertTrue(client.state.value is AuthState.SignedIn)

        val token = client.backendToken()
        assertEquals(user.id, token.claims["sub"])
        assertEquals(email, token.claims["email"])
        assertEquals(true, token.claims["email_verified"])
        assertTrue(token.expiresAtEpochSeconds > System.currentTimeMillis() / 1000 + 800)
        assertEquals(token, client.backendToken())

        assertEquals(user.id, client.refreshSession()?.id)
        // Email-code users have no provider account rows (server 0.1.1).
        assertEquals(emptyList<LinkedAccount>(), client.listAccounts())

        assertEquals(DeleteAccountResult.Deleted, client.deleteAccount())
        assertEquals(AuthState.SignedOut, client.state.value)
    }

    @Test fun passkeyRegisterSignOutAndSignInWithTheAndroidOrigin() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val client = AuthClient(AuthKitConfig(authUrl!!), InMemorySessionStore())
        val email = "passkey-${UUID.randomUUID()}@example.com"
        client.sendEmailCode(email)
        val user = client.verifyEmailCode(email, latestCode(email))

        // The dev stack trusts this test origin (PASSKEY_ORIGINS in compose.yaml).
        val authenticator = SoftwarePasskey("android:apk-key-hash:authkit-contract-test")
        val passkey = client.registerPasskey(authenticator, name = "Software")
        assertEquals("Software", passkey.name)
        assertEquals(listOf(passkey.id), client.listPasskeys().map { it.id })

        client.signOut()
        assertEquals(AuthState.SignedOut, client.state.value)

        assertEquals(user.id, client.signInWithPasskey(authenticator).id)
        assertEquals(user.id, client.backendToken().claims["sub"])

        // An origin the server doesn't trust is refused.
        val stranger = AuthClient(AuthKitConfig(authUrl), InMemorySessionStore())
        val refused = runCatching { stranger.signInWithPasskey(SoftwarePasskey("android:apk-key-hash:not-ours")) }
        assertTrue("${refused.exceptionOrNull()}", refused.exceptionOrNull() is AuthKitException.Server)

        client.deleteAccount()
        Unit
    }

    @Test fun redirectLinkIntentValidatesAndItsUrlCarriesNoCredentials() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val redirect = "authkit-dev://auth/callback" // in the dev stack's NATIVE_REDIRECT_URLS
        val store = InMemorySessionStore()
        val client = AuthClient(AuthKitConfig(authUrl!!, redirectUri = redirect), store)
        val email = "link-${UUID.randomUUID()}@example.com"
        client.sendEmailCode(email)
        client.verifyEmailCode(email, latestCode(email))

        // Unknown provider.
        val unknown = runCatching { client.startRedirectLink("github") }.exceptionOrNull()
        assertEquals("$unknown", "PROVIDER_NOT_FOUND", (unknown as AuthKitException.Server).code)

        // A redirect the server doesn't allow (same session, another config).
        val evil = AuthClient(AuthKitConfig(authUrl, redirectUri = "https://evil.example/cb"), store)
        val badRedirect = runCatching { evil.startRedirectLink("google") }.exceptionOrNull()
        assertEquals("$badRedirect", "INVALID_REDIRECT", (badRedirect as AuthKitException.Server).code)

        // The link URL: on the auth server, no session token anywhere.
        val url = client.startRedirectLink("google")
        assertEquals(RedirectKind.Link, client.pendingRedirect())
        assertEquals("/api/auth-kit/native/link", url.encodedPath)
        val sessionToken = Json.parseToJsonElement(store.get("session")!!).jsonObject["token"]!!.jsonPrimitive.content
        assertTrue(url.toString().contains(sessionToken.substringBefore('.')).not())

        // Opened like a browser would (no cookies, no bearer): off to Google, no session cookie.
        val browser = OkHttpClient.Builder().followRedirects(false).build()
        browser.newCall(Request.Builder().url(url).build()).execute().use {
            assertEquals(302, it.code)
            assertTrue(it.header("Location")!!.startsWith("https://accounts.google.com/"))
            assertTrue(it.headers("Set-Cookie").none { c -> c.contains("session_token") })
        }
        // Single use: the second open ends at the app link with invalid_link_code, which the
        // client reports as that error.
        val location = browser.newCall(Request.Builder().url(url).build()).execute().use { it.header("Location")!! }
        assertTrue(location, location.startsWith(redirect))
        val error = runCatching { client.completeRedirectLink(location) }.exceptionOrNull()
        assertEquals("$error", AuthKitException.LINK_CODE_INVALID, (error as AuthKitException.Server).code)

        // 0.1.3: a ticket must be confirmed with this link's verifier. A made-up ticket is refused
        // by the real link-confirm (JSON body, bearer, no Origin).
        client.startRedirectLink("google")
        val bogus = runCatching { client.completeRedirectLink("$redirect?result=pending&ticket=not-a-ticket") }
            .exceptionOrNull()
        assertEquals("$bogus", AuthKitException.INVALID_TICKET, (bogus as AuthKitException.Server).code)
        // And with no link pending, a ticket is never even sent.
        val unsolicited = runCatching { client.completeRedirectLink("$redirect?result=pending&ticket=x") }
            .exceptionOrNull()
        assertTrue("$unsolicited", unsolicited is AuthKitException.Unexpected)

        client.deleteAccount()
        Unit
    }

    @Test fun signUpGateDenialSurfacesTheBackendsMessage() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val client = AuthClient(AuthKitConfig(authUrl!!), InMemorySessionStore())
        val email = "denied-${UUID.randomUUID()}@example.com"
        backend("POST", "/test/deny", """{"deny":true,"message":"Invite only."}""")
        try {
            client.sendEmailCode(email)
            val code = latestCode(email)
            val error = runCatching { client.verifyEmailCode(email, code) }.exceptionOrNull()
            assertTrue("$error", error is AuthKitException.Server)
            error as AuthKitException.Server
            assertEquals(AuthKitException.SIGN_UP_NOT_ALLOWED, error.code)
            assertEquals(403, error.status)
            assertEquals("Invite only.", error.serverMessage)
        } finally {
            backend("POST", "/test/deny", """{"deny":false}""")
        }
        assertEquals(AuthState.Unknown, client.state.value)
        Unit
    }
}
