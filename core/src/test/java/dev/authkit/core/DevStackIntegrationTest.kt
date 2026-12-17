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
 * The stack rate-limits sign-in codes to 3 a minute per IP, so this sends two.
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

    @Test fun serverVersionIsSupported() {
        assumeTrue(authUrl != null && backendUrl != null)
        val health = http.newCall(Request.Builder().url("$authUrl/health").build()).execute().use { it.body!!.string() }
        val version = Json.parseToJsonElement(health).jsonObject["version"]!!.jsonPrimitive.content
        // AuthKitConfig.SUPPORTED_SERVER is ">=0.1.0 <0.2.0".
        assertTrue(version, version.startsWith("0.1."))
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
