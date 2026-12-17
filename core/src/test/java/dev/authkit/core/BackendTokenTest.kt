package dev.authkit.core

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class BackendTokenTest {
    private val h = Harness()

    @After fun tearDown() = h.close()

    @Test fun `fetches from token with the session and caches`() = runTest {
        h.signIn("s1")
        val jwt = jwt(h.nowSeconds + 900)
        h.server.enqueue(json("""{"token":"$jwt"}"""))
        assertEquals(jwt, h.client.backendToken().jwt)
        assertEquals(jwt, h.client.backendToken().jwt)
        val req = h.server.next()
        assertEquals("/api/auth/token", req.path)
        assertEquals("Bearer s1", req.getHeader("Authorization"))
        assertEquals(2, h.server.requestCount) // sign-in + one /token
    }

    @Test fun `concurrent callers make one request`() = runTest {
        h.signIn()
        h.server.enqueue(
            json(
                """{"token":"${jwt(h.nowSeconds + 900)}"}"""
            ).setBodyDelay(200, java.util.concurrent.TimeUnit.MILLISECONDS)
        )
        val tokens = (1..10).map { async(kotlinx.coroutines.Dispatchers.IO) { h.client.backendToken().jwt } }.awaitAll()
        assertEquals(1, tokens.toSet().size)
        assertEquals(2, h.server.requestCount)
    }

    @Test fun `refreshes when under a minute is left`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"token":"${jwt(h.nowSeconds + 900)}"}"""))
        h.client.backendToken()
        h.nowMillis += 850_000
        val second = jwt(h.nowSeconds + 900, sub = "u2")
        h.server.enqueue(json("""{"token":"$second"}"""))
        assertEquals(second, h.client.backendToken().jwt)
    }

    @Test fun `a new sign-in drops the cached JWT`() = runTest {
        h.signIn("s1")
        h.server.enqueue(json("""{"token":"${jwt(h.nowSeconds + 900)}"}"""))
        h.client.backendToken()
        h.signIn("s2")
        val second = jwt(h.nowSeconds + 900, sub = "u2")
        h.server.enqueue(json("""{"token":"$second"}"""))
        assertEquals(second, h.client.backendToken().jwt)
    }

    @Test fun `401 from token means the session is gone`() = runTest {
        h.signIn()
        h.server.enqueue(MockResponse().setResponseCode(401).setBody("""{"code":"UNAUTHORIZED","message":"no"}"""))
        try {
            h.client.backendToken()
            fail()
        } catch (_: AuthKitException.NotSignedIn) {
        }
        assertEquals(AuthState.SignedOut, h.client.state.value)
    }

    @Test fun `signed out has no token`() = runTest {
        try {
            h.client.backendToken()
            fail()
        } catch (_: AuthKitException.NotSignedIn) {
        }
    }
}
