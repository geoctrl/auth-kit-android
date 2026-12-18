package dev.authkit.core

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.authkit.core.storage.KeystoreSessionStore
import java.util.UUID
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Email-code sign-in against the server's dev stack, from the emulator, with the real Keystore.
 * Skipped unless run with
 * `-Pandroid.testInstrumentationRunnerArguments.authkitAuthUrl=http://10.0.2.2:3140`
 * `-Pandroid.testInstrumentationRunnerArguments.authkitBackendUrl=http://10.0.2.2:3240`.
 */
@RunWith(AndroidJUnit4::class)
class DevStackOnDeviceTest {
    private val args = InstrumentationRegistry.getArguments()
    private val authUrl: String? = args.getString("authkitAuthUrl")
    private val backendUrl: String? = args.getString("authkitBackendUrl")

    @Test fun emailCodeSignInSurvivesRestartAndMintsAJwt() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val store = KeystoreSessionStore(ApplicationProvider.getApplicationContext(), "dev.authkit.devstack")
        val config = AuthKitConfig(authUrl!!, origin = args.getString("authkitOrigin"))
        val email = "emulator-${UUID.randomUUID()}@example.com"
        val client = AuthClient(config, store)

        client.sendEmailCode(email)
        val body = OkHttpClient().newCall(Request.Builder().url("$backendUrl/test/emails?to=$email").build())
            .execute().use { it.body!!.string() }
        val code = JSONObject(body).getJSONArray("emails").getJSONObject(0).getJSONObject("data").getString("code")
        val user = client.verifyEmailCode(email, code)

        val restarted = AuthClient(config, store)
        restarted.restore()
        assertEquals(AuthState.SignedIn(user), restarted.state.value)
        val jwt = restarted.backendToken()
        assertEquals(user.id, jwt.claims["sub"])
        assertTrue(jwt.jwt.count { it == '.' } == 2)

        assertEquals(DeleteAccountResult.Deleted, restarted.deleteAccount())
        assertEquals(null, store.get("session"))
    }

    private fun latestLink(email: String, type: String): String {
        val body = OkHttpClient().newCall(Request.Builder().url("$backendUrl/test/emails?to=$email").build())
            .execute().use { it.body!!.string() }
        val emails = JSONObject(body).getJSONArray("emails")
        for (i in 0 until emails.length()) {
            val mail = emails.getJSONObject(i)
            if (mail.getString("type") == type) return mail.getJSONObject("data").getString("url")
        }
        error("No $type email for $email")
    }

    /** Password sign-up, verify, sign-in and magic link through handle(), as scripts/dev-stack.sh sets the links. */
    @Test fun passwordAndMagicLinkThroughHandle() = runBlocking {
        assumeTrue(authUrl != null && backendUrl != null)
        val store = KeystoreSessionStore(ApplicationProvider.getApplicationContext(), "dev.authkit.devstack.links")
        val config = AuthKitConfig(
            authUrl!!,
            origin = args.getString("authkitOrigin"),
            magicLinkUrl = "https://localhost/auth/magic-link",
            verifyEmailUrl = "https://localhost/auth/verify-email"
        )
        val client = AuthClient(config, store)
        assertTrue(client.fetchConfig().has(SignInMethod.EMAIL_PASSWORD))
        val email = "emulator-pw-${UUID.randomUUID()}@example.com"

        assertEquals(SignUpResult.CheckEmail, client.signUpWithEmail(email, "password-one", "Emu"))
        assertEquals(IncomingLink.EmailVerified, client.handle(latestLink(email, "verify-email")))
        val user = client.signInWithEmail(email, "password-one")
        client.signOut()

        client.sendMagicLink(email)
        val signedIn = client.handle(latestLink(email, "magic-link")) as IncomingLink.SignedIn
        assertEquals(user.id, signedIn.user.id)
        val restarted = AuthClient(config, store)
        restarted.restore()
        assertEquals(user.id, restarted.backendToken().claims["sub"])
        restarted.deleteAccount()
        Unit
    }
}
