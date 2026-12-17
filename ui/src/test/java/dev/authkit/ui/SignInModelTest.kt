package dev.authkit.ui

import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthKitException
import dev.authkit.core.AuthState
import dev.authkit.core.google.GoogleIdToken
import dev.authkit.core.storage.InMemorySessionStore
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

internal const val USER = """{"id":"u1","email":"a@b.com","name":"Ann","emailVerified":true}"""

internal fun ok(body: String) = MockResponse().setHeader("Content-Type", "application/json").setBody(body)

internal fun err(code: Int, errorCode: String, message: String = "x") = ok(
    """{"code":"$errorCode","message":"$message"}"""
)
    .setResponseCode(code)

class SignInModelTest {
    private val server = MockWebServer().also { it.start() }
    private val client = AuthClient(
        AuthKitConfig(server.url("/").toString(), redirectUri = "authkit-dev://auth/callback"),
        InMemorySessionStore()
    )
    private val model = SignInModel(client)

    @After fun tearDown() = server.shutdown()

    @Test fun `invalid email is caught before any request`() = runTest {
        model.onEmailChange("not-an-email")
        model.sendCode()
        assertEquals(AuthKitStrings().errorInvalidEmail, model.state.value.error)
        assertEquals(0, server.requestCount)
    }

    @Test fun `email then code signs in`() = runTest {
        model.onEmailChange(" a@b.com ")
        server.enqueue(ok("""{"success":true}"""))
        model.sendCode()
        assertEquals("a@b.com", model.state.value.codeSentTo)

        model.onCodeChange("12 34-56789")
        assertEquals("123456", model.state.value.code)
        server.enqueue(ok("""{"token":"s","user":$USER}""").setHeader("set-auth-token", "s"))
        val user = model.verifyCode()
        assertEquals("u1", user?.id)
        assertTrue(client.state.value is AuthState.SignedIn)
        assertFalse(model.state.value.busy)
    }

    @Test fun `short code is refused locally`() = runTest {
        model.onEmailChange("a@b.com")
        server.enqueue(ok("{}"))
        model.sendCode()
        model.onCodeChange("123")
        assertNull(model.verifyCode())
        assertEquals(AuthKitStrings().errorInvalidCode, model.state.value.error)
        assertEquals(1, server.requestCount)
    }

    @Test fun `server errors map to strings`() = runTest {
        model.onEmailChange("a@b.com")
        server.enqueue(ok("{}"))
        model.sendCode()
        model.onCodeChange("123456")

        server.enqueue(err(400, "INVALID_OTP"))
        model.verifyCode()
        assertEquals(AuthKitStrings().errorInvalidCode, model.state.value.error)

        server.enqueue(err(403, "SIGN_UP_NOT_ALLOWED", "Invite only."))
        model.verifyCode()
        assertEquals("Invite only.", model.state.value.error)

        server.enqueue(err(429, "TOO_MANY_REQUESTS"))
        model.verifyCode()
        assertEquals(AuthKitStrings().errorRateLimited, model.state.value.error)
    }

    @Test fun `typing clears the error`() = runTest {
        model.onEmailChange("bad")
        model.sendCode()
        model.onEmailChange("a@b.com")
        assertNull(model.state.value.error)
    }

    @Test fun `use a different email goes back`() = runTest {
        model.onEmailChange("a@b.com")
        server.enqueue(ok("{}"))
        model.sendCode()
        model.useDifferentEmail()
        assertNull(model.state.value.codeSentTo)
    }

    @Test fun `google passes token and nonce`() = runTest {
        server.enqueue(ok("""{"token":"s","user":$USER}"""))
        model.signInWithGoogle { GoogleIdToken("id-token", "nonce-1") }
        val body = server.takeRequest(1, TimeUnit.SECONDS)!!.body.readUtf8()
        assertTrue(body.contains("\"token\":\"id-token\"") && body.contains("\"nonce\":\"nonce-1\""))
    }

    @Test fun `cancelling shows nothing`() = runTest {
        model.signInWithGoogle { throw AuthKitException.Cancelled() }
        assertNull(model.state.value.error)
        assertFalse(model.state.value.busy)
    }

    @Test fun `no credential has its own message`() = runTest {
        model.signInWithGoogle { throw AuthKitException.NoCredential() }
        assertEquals(AuthKitStrings().errorNoCredential, model.state.value.error)
    }

    @Test fun `start redirect returns the native start URL`() {
        val url = model.startRedirect("apple")!!
        assertEquals("/api/auth-kit/native/start", url.encodedPath)
    }

    @Test fun `apps can replace the strings`() = runTest {
        val custom = SignInModel(client, AuthKitStrings(errorInvalidEmail = "Nope"))
        custom.onEmailChange("x")
        custom.sendCode()
        assertEquals("Nope", custom.state.value.error)
    }
}
