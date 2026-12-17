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
}
