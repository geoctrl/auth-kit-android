package dev.authkit.core

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.authkit.core.storage.KeystoreSessionStore
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The client with the real Keystore store: a session survives a restart. */
@RunWith(AndroidJUnit4::class)
class AuthClientOnDeviceTest {
    private val server = MockWebServer().also { it.start() }
    private val store = KeystoreSessionStore(ApplicationProvider.getApplicationContext(), "dev.authkit.devicetest")

    @After fun tearDown() {
        store.remove("session")
        server.shutdown()
    }

    @Test fun sessionSurvivesARestart() = runTest {
        val config = AuthKitConfig(server.url("/").toString())
        val user = """{"id":"u1","email":"a@b.com","name":"Ann","emailVerified":true}"""
        server.enqueue(MockResponse().setHeader("set-auth-token", "s1").setBody("""{"token":"s1","user":$user}"""))
        AuthClient(config, store).verifyEmailCode("a@b.com", "123456")

        server.enqueue(MockResponse().setBody("""{"session":{"token":"s1"},"user":$user}"""))
        val restarted = AuthClient(config, store)
        restarted.restore()
        assertTrue(restarted.state.value is AuthState.SignedIn)
        server.takeRequest()
        assertEquals("Bearer s1", server.takeRequest().getHeader("Authorization"))
    }
}
