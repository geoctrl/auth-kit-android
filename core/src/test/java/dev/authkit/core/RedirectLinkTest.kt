package dev.authkit.core

import java.security.MessageDigest
import java.util.Base64
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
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

    /** Starts a link and returns the codeChallenge the client sent. */
    private suspend fun startLink(): String {
        h.server.enqueue(json("""{"url":"${h.server.url("/api/auth-kit/native/link?code=c1")}","expiresIn":180}"""))
        h.client.startRedirectLink("apple")
        val body = Json.parseToJsonElement(h.server.next().body.readUtf8()).jsonObject
        return body["codeChallenge"]!!.jsonPrimitive.content
    }

    private fun s256(verifier: String) = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))

    @Test fun `link intent posts provider, redirect and an S256 challenge as JSON without Origin`() = runTest {
        h.signIn("s1")
        h.server.enqueue(json("""{"url":"${h.server.url("/api/auth-kit/native/link?code=c1")}","expiresIn":180}"""))
        val url = h.client.startRedirectLink("apple")
        val req = h.server.next()
        assertEquals("/api/auth-kit/native/link-intent", req.path)
        assertEquals("Bearer s1", req.getHeader("Authorization"))
        assertTrue(req.getHeader("Content-Type")!!.startsWith("application/json"))
        assertNull(req.getHeader("Origin"))
        val body = Json.parseToJsonElement(req.body.readUtf8()).jsonObject
        assertEquals("apple", body["provider"]!!.jsonPrimitive.content)
        assertEquals(redirect, body["redirect"]!!.jsonPrimitive.content)
        assertTrue(Regex("^[A-Za-z0-9_-]{43}$").matches(body["codeChallenge"]!!.jsonPrimitive.content))
        assertEquals("/api/auth-kit/native/link", url.encodedPath)
        assertEquals(RedirectKind.Link, h.client.pendingRedirect())
    }

    @Test fun `each link gets a fresh challenge`() = runTest {
        h.signIn()
        assertTrue(startLink() != startLink())
    }

    @Test fun `pending ticket is confirmed with the verifier, then accounts refresh`() = runTest {
        h.signIn("s1")
        val challenge = startLink()
        h.server.enqueue(json("""{"linked":true,"providerId":"apple"}"""))
        h.server.enqueue(json("[$apple]"))
        val accounts = h.client.completeRedirectLink("$redirect?result=pending&ticket=t%2B1")

        val confirm = h.server.next()
        assertEquals("/api/auth-kit/native/link-confirm", confirm.path)
        assertEquals("Bearer s1", confirm.getHeader("Authorization"))
        assertTrue(confirm.getHeader("Content-Type")!!.startsWith("application/json"))
        assertNull(confirm.getHeader("Origin"))
        val body = Json.parseToJsonElement(confirm.body.readUtf8()).jsonObject
        assertEquals("t+1", body["ticket"]!!.jsonPrimitive.content)
        val verifier = body["codeVerifier"]!!.jsonPrimitive.content
        assertTrue(verifier.length in 43..128)
        assertEquals(challenge, s256(verifier))

        assertEquals("/api/auth/list-accounts", h.server.next().path)
        assertEquals(listOf("apple"), accounts.map { it.providerId })
        assertNull(h.client.pendingRedirect())
    }

    @Test fun `result linked means already linked - no confirm`() = runTest {
        h.signIn()
        startLink()
        h.server.enqueue(json("[$apple]"))
        h.client.completeRedirectLink("$redirect?result=linked")
        assertEquals("/api/auth/list-accounts", h.server.next().path)
    }

    @Test fun `confirm errors carry the server code`() = runTest {
        h.signIn()
        val cases = listOf(
            400 to AuthKitException.INVALID_TICKET,
            403 to AuthKitException.INVALID_CODE_VERIFIER,
            403 to AuthKitException.USER_MISMATCH,
            409 to AuthKitException.ACCOUNT_ALREADY_LINKED
        )
        for ((status, code) in cases) {
            startLink()
            h.server.enqueue(json("""{"code":"$code","message":"x"}""", status))
            val e = runCatching { h.client.completeRedirectLink("$redirect?result=pending&ticket=t") }.exceptionOrNull()
            assertEquals(code, (e as AuthKitException.Server).code)
            assertEquals(status, e.status)
            h.server.next()
        }
    }

    @Test fun `a ticket without a pending link is never confirmed`() = runTest {
        h.signIn()
        try {
            h.client.completeRedirectLink("$redirect?result=pending&ticket=planted")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
        assertEquals(1, h.server.requestCount) // the sign-in only
    }

    @Test fun `pending without a ticket is refused`() = runTest {
        h.signIn()
        startLink()
        val e = runCatching { h.client.completeRedirectLink("$redirect?result=pending") }.exceptionOrNull()
        assertTrue("$e", e is AuthKitException.Unexpected)
    }

    @Test fun `429 carries Retry-After`() = runTest {
        h.signIn()
        h.server.enqueue(
            json("""{"code":"TOO_MANY_REQUESTS","message":"slow down"}""", 429).setHeader("Retry-After", "42")
        )
        val e = runCatching { h.client.startRedirectLink("apple") }.exceptionOrNull() as AuthKitException.Server
        assertEquals(429, e.status)
        assertEquals(AuthKitException.TOO_MANY_REQUESTS, e.code)
        assertEquals(42L, e.retryAfterSeconds)
        assertNull(h.client.pendingRedirect())
    }

    @Test fun `link needs a session`() = runTest {
        try {
            h.client.startRedirectLink("apple")
            fail()
        } catch (_: AuthKitException.NotSignedIn) {
        }
        assertEquals(0, h.server.requestCount)
    }

    @Test fun `a link URL on another host is refused`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"url":"https://evil.example/api/auth-kit/native/link?code=c","expiresIn":180}"""))
        try {
            h.client.startRedirectLink("apple")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
        assertNull(h.client.pendingRedirect())
    }

    @Test fun `link errors from the browser surface their code`() = runTest {
        h.signIn()
        for (code in listOf(AuthKitException.LINK_EMAIL_UNVERIFIED, AuthKitException.LINK_ALREADY_LINKED_ELSEWHERE)) {
            startLink()
            val e = runCatching { h.client.completeRedirectLink("$redirect?error=$code") }.exceptionOrNull()
            assertEquals(code, (e as AuthKitException.Server).code)
        }
    }

    @Test fun `session_expired asks for a fresh sign-in`() = runTest {
        h.signIn()
        startLink()
        val e = runCatching { h.client.completeRedirectLink("$redirect?error=session_expired") }.exceptionOrNull()
        assertTrue(e!!.needsFreshSignIn())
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
        val e = runCatching { h.client.completeRedirectLink("$redirect?result=pending&ticket=t") }.exceptionOrNull()
        assertTrue("$e", e is AuthKitException.Unexpected)
    }
}
