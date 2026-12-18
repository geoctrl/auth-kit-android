package dev.authkit.core

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EmailPasswordTest {
    private val h = Harness()

    @After fun tearDown() = h.close()

    private fun body(req: okhttp3.mockwebserver.RecordedRequest) =
        Json.parseToJsonElement(req.body.readUtf8()).jsonObject

    private fun storedToken() = h.store.get("session")!!.let {
        Regex("\"token\":\"([^\"]+)\"").find(it)!!.groupValues[1]
    }

    @Test fun `config is fetched once and cached for five minutes`() = runTest {
        h.server.enqueue(json("""{"methods":["email-password","magic-link","google"],"version":"0.1.4"}"""))
        val config = h.client.fetchConfig()
        assertEquals("/api/auth-kit/config", h.server.next().path)
        assertTrue(config.has(SignInMethod.MAGIC_LINK))
        assertFalse(config.has(SignInMethod.PASSKEY))
        assertEquals(config, h.client.fetchConfig())
        assertEquals(1, h.server.requestCount)
        h.nowMillis += 5 * 60 * 1000 + 1
        h.server.enqueue(json("""{"methods":[],"version":"0.1.4"}"""))
        assertEquals(emptyList<String>(), h.client.fetchConfig().methods)
    }

    @Test fun `sign up with verification required means check your email, no session`() = runTest {
        h.server.enqueue(json("""{"token":null,"user":$USER_JSON}"""))
        val result = h.client.signUpWithEmail(" a@b.com ", "password123", "Ann")
        val req = h.server.next()
        assertEquals("/api/auth/sign-up/email", req.path)
        val b = body(req)
        assertEquals("a@b.com", b["email"]!!.jsonPrimitive.content)
        assertEquals("password123", b["password"]!!.jsonPrimitive.content)
        assertEquals("Ann", b["name"]!!.jsonPrimitive.content)
        assertEquals(SignUpResult.CheckEmail, result)
        assertEquals(AuthState.Unknown, h.client.state.value)
        assertNull(h.store.get("session"))
    }

    @Test fun `sign up without verification signs in`() = runTest {
        h.server.enqueue(signInResponse("s9"))
        val result = h.client.signUpWithEmail("a@b.com", "password123", "Ann")
        assertTrue(result is SignUpResult.SignedIn)
        assertEquals("s9", storedToken())
    }

    @Test fun `password sign in keeps the set-auth-token`() = runTest {
        h.server.enqueue(signInResponse("tok.sig"))
        h.client.signInWithEmail("a@b.com", "password123")
        val req = h.server.next()
        assertEquals("/api/auth/sign-in/email", req.path)
        assertNull(req.getHeader("Origin"))
        assertEquals("tok.sig", storedToken())
        assertTrue(h.client.state.value is AuthState.SignedIn)
    }

    @Test fun `unverified email and wrong password carry their codes`() = runTest {
        for (code in listOf(AuthKitException.EMAIL_NOT_VERIFIED, AuthKitException.INVALID_EMAIL_OR_PASSWORD)) {
            h.server.enqueue(json("""{"code":"$code","message":"x"}""", if (code.startsWith("EMAIL")) 403 else 401))
            val e = runCatching { h.client.signInWithEmail("a@b.com", "x") }.exceptionOrNull()
            assertTrue(e!!.hasAuthCode(code))
        }
    }

    @Test fun `resend and reset request post only the email`() = runTest {
        h.server.enqueue(json("""{"status":true}"""))
        h.server.enqueue(json("""{"status":true}"""))
        h.client.resendVerificationEmail("a@b.com")
        h.client.requestPasswordReset("a@b.com")
        val resend = h.server.next()
        assertEquals("/api/auth/send-verification-email", resend.path)
        assertEquals(setOf("email"), body(resend).keys)
        val reset = h.server.next()
        assertEquals("/api/auth/request-password-reset", reset.path)
        assertEquals(setOf("email"), body(reset).keys)
    }

    @Test fun `reset password posts the token and signs out locally`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"status":true}"""))
        h.client.resetPassword("rt", "newpassword1")
        val b = body(h.server.next())
        assertEquals("rt", b["token"]!!.jsonPrimitive.content)
        assertEquals("newpassword1", b["newPassword"]!!.jsonPrimitive.content)
        assertEquals(AuthState.SignedOut, h.client.state.value)
    }

    @Test fun `change password keeps the session, or takes the new token when revoking`() = runTest {
        h.signIn("s1")
        h.server.enqueue(json("""{"token":null,"user":$USER_JSON}"""))
        h.client.changePassword("old-password", "new-password")
        val req = h.server.next()
        assertEquals("Bearer s1", req.getHeader("Authorization"))
        assertFalse(body(req)["revokeOtherSessions"]!!.jsonPrimitive.boolean)
        assertEquals("s1", storedToken())

        h.server.enqueue(json("""{"token":"s2","user":$USER_JSON}""").setHeader("set-auth-token", "s2.sig"))
        h.client.changePassword("new-password", "newer-password", revokeOtherSessions = true)
        assertTrue(body(h.server.next())["revokeOtherSessions"]!!.jsonPrimitive.boolean)
        assertEquals("s2.sig", storedToken())
    }

    @Test fun `wrong current password`() = runTest {
        h.signIn()
        h.server.enqueue(json("""{"code":"INVALID_PASSWORD","message":"Invalid password"}""", 400))
        val e = runCatching { h.client.changePassword("x", "new-password") }.exceptionOrNull()
        assertTrue(e!!.hasAuthCode(AuthKitException.INVALID_PASSWORD))
    }

    @Test fun `magic link request sends email and name only`() = runTest {
        h.server.enqueue(json("""{"status":true}"""))
        h.client.sendMagicLink("a@b.com")
        val req = h.server.next()
        assertEquals("/api/auth/sign-in/magic-link", req.path)
        assertEquals(setOf("email"), body(req).keys)
    }

    @Test fun `handle signs in from a magic link`() = runTest {
        h.server.enqueue(signInResponse("m1.sig"))
        val result = h.client.handle("$MAGIC_LINK_URL?token=abc%2Fd")
        val req = h.server.next()
        assertEquals("GET", req.method)
        assertEquals("/api/auth/magic-link/verify?token=abc%2Fd", req.path)
        assertTrue(result is IncomingLink.SignedIn)
        assertEquals("m1.sig", storedToken())
    }

    @Test fun `handle surfaces a used magic link`() = runTest {
        h.server.enqueue(json("""{"code":"INVALID_TOKEN","message":"used"}""", 400))
        val e = runCatching { h.client.handle("$MAGIC_LINK_URL?token=t") }.exceptionOrNull()
        assertTrue(e!!.hasAuthCode(AuthKitException.INVALID_TOKEN))
    }

    @Test fun `handle returns the reset token without calling the server`() = runTest {
        assertEquals(IncomingLink.ResetPassword("r1"), h.client.handle("$RESET_PASSWORD_URL?token=r1"))
        assertEquals(0, h.server.requestCount)
        val e = runCatching { h.client.handle("$RESET_PASSWORD_URL?error=INVALID_TOKEN") }.exceptionOrNull()
        assertTrue(e!!.hasAuthCode(AuthKitException.INVALID_TOKEN))
    }

    @Test fun `handle verifies an email`() = runTest {
        h.server.enqueue(json("""{"status":true,"user":null}"""))
        assertEquals(IncomingLink.EmailVerified, h.client.handle("$VERIFY_EMAIL_URL/?token=v1"))
        assertEquals("/api/auth/verify-email?token=v1", h.server.next().path)
    }

    @Test fun `handle ignores other urls and lookalikes`() = runTest {
        assertNull(h.client.handle("https://app.example/other?token=x"))
        assertNull(h.client.handle("https://evil.example/auth/magic-link?token=x"))
        assertNull(h.client.handle("http://app.example/auth/magic-link?token=x"))
        assertNull(h.client.handle("https://app.example/auth/magic-link-x?token=x"))
        assertEquals(0, h.server.requestCount)
    }

    @Test fun `handle needs a token`() = runTest {
        val e = runCatching { h.client.handle(MAGIC_LINK_URL) }.exceptionOrNull()
        assertTrue("$e", e is AuthKitException.Unexpected)
    }

    @Test fun `handle routes the redirect uri to the pending flow`() = runTest {
        val e = runCatching { h.client.handle("dev.authkit.sample://auth/callback?token=t") }.exceptionOrNull()
        assertTrue("$e", e is AuthKitException.Unexpected)
        h.client.startRedirectSignIn("apple")
        h.server.enqueue(signInResponse("r1"))
        val result = h.client.handle("dev.authkit.sample://auth/callback?token=ott")
        assertEquals("/api/auth/one-time-token/verify", h.server.next().path)
        assertTrue(result is IncomingLink.SignedIn)
    }
}
