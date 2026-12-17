package dev.authkit.core

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RedirectLinkTest {
    private val h = Harness()
    private val redirect = "dev.authkit.sample://auth/callback"
    private val apple = """{"id":"a2","providerId":"apple","accountId":"ap1","userId":"u1","scopes":[]}"""

    @After fun tearDown() = h.close()

    private suspend fun startLink(): okhttp3.HttpUrl {
        h.server.enqueue(json("""{"url":"${h.server.url("/api/auth-kit/native/link?code=c1")}","expiresIn":180}"""))
        return h.client.startRedirectLink("apple")
    }

    @Test fun `link intent posts provider and redirect with the session`() = runTest {
        h.signIn("s1")
        val url = startLink()
        val req = h.server.next()
        assertEquals("/api/auth-kit/native/link-intent", req.path)
        assertEquals("Bearer s1", req.getHeader("Authorization"))
        assertEquals("""{"provider":"apple","redirect":"$redirect"}""", req.body.readUtf8())
        assertNull(req.getHeader("Origin"))
        assertEquals("/api/auth-kit/native/link", url.encodedPath)
        assertEquals(RedirectKind.Link, h.client.pendingRedirect())
    }

    @Test fun `link needs a session`() = runTest {
        try {
            h.client.startRedirectLink("apple")
            fail()
        } catch (_: AuthKitException.NotSignedIn) {
        }
        assertEquals(0, h.server.requestCount)
    }

    @Test fun `link intent errors carry the server code`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"code":"INVALID_REDIRECT","message":"redirect not allowed"}""", 400))
        try {
            h.client.startRedirectLink("apple")
            fail()
        } catch (e: AuthKitException.Server) {
            assertEquals("INVALID_REDIRECT", e.code)
        }
        assertNull(h.client.pendingRedirect())
    }

    @Test fun `a link URL on another host is refused`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"url":"https://evil.example/api/auth-kit/native/link?code=c","expiresIn":180}"""))
        try {
            h.client.startRedirectLink("apple")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `result linked refreshes the accounts`() = runTest {
        h.signIn("s1")
        startLink()
        h.server.next()
        h.server.enqueue(json("[$apple]"))
        val accounts = h.client.completeRedirectLink("$redirect?result=linked")
        assertEquals(listOf("apple"), accounts.map { it.providerId })
        val list = h.server.next()
        assertEquals("/api/auth/list-accounts", list.path)
        assertEquals("Bearer s1", list.getHeader("Authorization"))
        assertNull(h.client.pendingRedirect())
    }

    @Test fun `link errors surface their code`() = runTest {
        h.signIn()
        for (code in listOf(AuthKitException.LINK_EMAIL_UNVERIFIED, AuthKitException.LINK_ALREADY_LINKED_ELSEWHERE)) {
            startLink()
            try {
                h.client.completeRedirectLink("$redirect?error=$code")
                fail(code)
            } catch (e: AuthKitException.Server) {
                assertEquals(code, e.code)
            }
        }
    }

    @Test fun `session_expired asks for a fresh sign-in`() = runTest {
        h.signIn()
        startLink()
        val e = runCatching { h.client.completeRedirectLink("$redirect?error=session_expired") }.exceptionOrNull()
        assertTrue(e!!.needsFreshSignIn())
    }

    @Test fun `a link result with nothing pending is refused`() = runTest {
        h.signIn()
        try {
            h.client.completeRedirectLink("$redirect?result=linked")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `starting a sign-in cancels a pending link and the other way round`() = runTest {
        h.signIn()
        startLink()
        h.client.startRedirectSignIn("apple")
        assertEquals(RedirectKind.SignIn, h.client.pendingRedirect())
        startLink()
        assertEquals(RedirectKind.Link, h.client.pendingRedirect())
        try {
            h.client.completeRedirectSignIn("$redirect?token=t")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `pending link expires after ten minutes`() = runTest {
        h.signIn()
        startLink()
        h.nowMillis += 11 * 60 * 1000
        assertNull(h.client.pendingRedirect())
    }
}
