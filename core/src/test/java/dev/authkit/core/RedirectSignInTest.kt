package dev.authkit.core

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RedirectSignInTest {
    private val h = Harness()
    private val redirect = "dev.authkit.sample://auth/callback"

    @After fun tearDown() = h.close()

    @Test fun `start builds the native start URL`() {
        val url = h.client.startRedirectSignIn("apple")
        assertEquals("/api/auth-kit/native/start", url.encodedPath)
        assertEquals("apple", url.queryParameter("provider"))
        assertEquals(redirect, url.queryParameter("redirect"))
    }

    @Test fun `isRedirect ignores the query`() {
        assertTrue(h.client.isRedirect("$redirect?token=abc"))
        assertFalse(h.client.isRedirect("dev.authkit.sample://other?token=abc"))
    }

    @Test fun `complete swaps the one-time token for a session`() = runTest {
        h.client.startRedirectSignIn("apple")
        h.server.enqueue(
            json("""{"session":{"token":"sess-apple"},"user":$USER_JSON}""").setHeader("set-auth-token", "sess-apple")
        )
        val user = h.client.completeRedirectSignIn("$redirect?token=one%2Btime")
        val req = h.server.next()
        assertEquals("/api/auth/one-time-token/verify", req.path)
        assertEquals("""{"token":"one+time"}""", req.body.readUtf8())
        assertEquals(AuthState.SignedIn(user), h.client.state.value)
    }

    @Test fun `complete refuses a link when nothing is pending`() = runTest {
        try {
            h.client.completeRedirectSignIn("$redirect?token=planted")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
        assertEquals(0, h.server.requestCount)
    }

    @Test fun `complete refuses a stale pending sign-in`() = runTest {
        h.client.startRedirectSignIn("apple")
        h.nowMillis += 11 * 60 * 1000
        try {
            h.client.completeRedirectSignIn("$redirect?token=t")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `pending is single use`() = runTest {
        h.client.startRedirectSignIn("apple")
        h.server.enqueue(signInResponse())
        h.client.completeRedirectSignIn("$redirect?token=t")
        try {
            h.client.completeRedirectSignIn("$redirect?token=t2")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `an error in the redirect surfaces as a server error`() = runTest {
        h.client.startRedirectSignIn("apple")
        try {
            h.client.completeRedirectSignIn("$redirect?error=SIGN_UP_NOT_ALLOWED&message=Invite%20only")
            fail()
        } catch (e: AuthKitException.Server) {
            assertEquals("SIGN_UP_NOT_ALLOWED", e.code)
        }
    }

    @Test fun `start without a redirect URI configured fails`() {
        val h2 = Harness(redirectUri = null)
        try {
            h2.client.startRedirectSignIn("apple")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        } finally {
            h2.close()
        }
    }
}
