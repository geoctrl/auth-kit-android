package dev.authkit.core

import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class AuthClientTest {
    private val h = Harness()
    private val server get() = h.server
    private val client get() = h.client

    @After fun tearDown() = h.close()

    @Test fun `starts unknown, restore with nothing stored is signed out`() = runTest {
        assertEquals(AuthState.Unknown, client.state.value)
        client.restore()
        assertEquals(AuthState.SignedOut, client.state.value)
        assertEquals(0, server.requestCount)
    }

    @Test fun `send email code posts email and type, no Origin`() = runTest {
        server.enqueue(json("""{"success":true}"""))
        client.sendEmailCode("  a@b.com ")
        val req = server.next()
        assertEquals("POST", req.method)
        assertEquals("/api/auth/email-otp/send-verification-otp", req.path)
        assertEquals("""{"email":"a@b.com","type":"sign-in"}""", req.body.readUtf8())
        assertNull(req.getHeader("Origin"))
        assertNull(req.getHeader("Authorization"))
    }

    @Test fun `verify email code stores the set-auth-token session and signs in`() = runTest {
        server.enqueue(signInResponse("sess-xyz"))
        val user = client.verifyEmailCode("a@b.com", " 123456 ")
        val req = server.next()
        assertEquals("/api/auth/sign-in/email-otp", req.path)
        assertEquals("""{"email":"a@b.com","otp":"123456"}""", req.body.readUtf8())
        assertEquals("u1", user.id)
        assertEquals(AuthState.SignedIn(user), client.state.value)
        assertTrue(h.store.get("session")!!.contains("sess-xyz"))
    }

    @Test fun `token from body is used when the header is missing`() = runTest {
        server.enqueue(json("""{"session":{"token":"from-body"},"user":$USER_JSON}"""))
        client.verifyEmailCode("a@b.com", "1")
        server.next()
        assertTrue(h.store.get("session")!!.contains("from-body"))
    }

    @Test fun `server errors carry status and Better Auth code`() = runTest {
        server.enqueue(json("""{"code":"SIGN_UP_NOT_ALLOWED","message":"Invite only for now."}""", 403))
        try {
            client.verifyEmailCode("a@b.com", "1")
            fail()
        } catch (e: AuthKitException.Server) {
            assertEquals(403, e.status)
            assertEquals("SIGN_UP_NOT_ALLOWED", e.code)
            assertTrue(e.hasAuthCode(AuthKitException.SIGN_UP_NOT_ALLOWED))
            assertTrue(e.message!!.contains("Invite only"))
        }
        assertEquals(AuthState.Unknown, client.state.value)
    }

    @Test fun `network failures are Network errors`() = runTest {
        server.shutdown()
        try {
            client.sendEmailCode("a@b.com")
            fail()
        } catch (_: AuthKitException.Network) {
        }
    }

    @Test fun `restore publishes the stored user then confirms with get-session`() = runTest {
        h.signIn("sess-1")
        val again = AuthClient(h.config, h.store, clockMillis = { h.nowMillis })
        server.enqueue(json("""{"session":{"token":"sess-1"},"user":${USER_JSON.replace("Ann", "Annie")}}"""))
        again.restore()
        val req = server.next()
        assertEquals("/api/auth/get-session", req.path)
        assertEquals("Bearer sess-1", req.getHeader("Authorization"))
        assertEquals("Annie", (again.state.value as AuthState.SignedIn).user.name)
    }

    @Test fun `restore signs out when the server has no session`() = runTest {
        h.signIn()
        server.enqueue(json("null"))
        client.restore()
        assertEquals(AuthState.SignedOut, client.state.value)
        assertNull(h.store.get("session"))
    }

    @Test fun `restore keeps the session when offline`() = runTest {
        h.signIn()
        server.shutdown()
        client.restore()
        assertTrue(client.state.value.toString(), client.state.value is AuthState.SignedIn)
    }

    @Test fun `a rotated set-auth-token on get-session is stored`() = runTest {
        h.signIn("old")
        server.enqueue(json("""{"session":{},"user":$USER_JSON}""").setHeader("set-auth-token", "new"))
        client.refreshSession()
        server.next()
        assertTrue(h.store.get("session")!!.contains("\"new\""))
    }

    @Test fun `sign in with id token sends provider, token and nonce`() = runTest {
        server.enqueue(json("""{"redirect":false,"token":"s","user":$USER_JSON}"""))
        client.signInWithIdToken("google", "id.tok.en", nonce = "n1")
        val req = server.next()
        assertEquals("/api/auth/sign-in/social", req.path)
        assertEquals("""{"provider":"google","idToken":{"token":"id.tok.en","nonce":"n1"}}""", req.body.readUtf8())
    }

    @Test fun `list, link and unlink accounts use the session`() = runTest {
        h.signIn("s1")
        server.enqueue(
            json(
                """[{"id":"a1","providerId":"google","accountId":"g-123","userId":"u1",""" +
                    """"createdAt":"x","updatedAt":"x","scopes":["email"]}]"""
            )
        )
        val accounts = client.listAccounts()
        assertEquals(listOf(LinkedAccount("a1", "google", "g-123", "x", listOf("email"))), accounts)
        assertEquals("Bearer s1", server.next().getHeader("Authorization"))

        server.enqueue(json("""{"url":"","redirect":false,"status":true}"""))
        client.linkWithIdToken("google", "tok", "n")
        val link = server.next()
        assertEquals("/api/auth/link-social", link.path)
        assertEquals("""{"provider":"google","idToken":{"token":"tok","nonce":"n"}}""", link.body.readUtf8())

        server.enqueue(json("""{"status":true}"""))
        client.unlinkAccount("a1")
        val unlink = server.next()
        assertEquals("/api/auth/unlink-account", unlink.path)
        assertEquals("""{"accountId":"a1"}""", unlink.body.readUtf8())
    }

    @Test fun `calls that need a session fail fast when signed out`() = runTest {
        try {
            client.listAccounts()
            fail()
        } catch (_: AuthKitException.NotSignedIn) {
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun `sign out clears locally even when the server call fails`() = runTest {
        h.signIn("s1")
        server.enqueue(json("""{"message":"boom"}""", 500))
        client.signOut()
        val req = server.next()
        assertEquals("/api/auth/sign-out", req.path)
        assertEquals("Bearer s1", req.getHeader("Authorization"))
        assertEquals(AuthState.SignedOut, client.state.value)
        assertNull(h.store.get("session"))
    }

    @Test fun `delete account immediately signs out`() = runTest {
        h.signIn()
        server.enqueue(json("""{"success":true,"message":"User deleted"}"""))
        assertEquals(DeleteAccountResult.Deleted, client.deleteAccount())
        assertEquals("/api/auth/delete-user", server.next().path)
        assertEquals(AuthState.SignedOut, client.state.value)
    }

    @Test fun `delete account with email confirmation stays signed in`() = runTest {
        h.signIn()
        server.enqueue(json("""{"success":true,"message":"Verification email sent"}"""))
        assertEquals(DeleteAccountResult.ConfirmationEmailSent, client.deleteAccount())
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `delete account with a stale session surfaces SESSION_EXPIRED`() = runTest {
        h.signIn()
        server.enqueue(json("""{"code":"SESSION_EXPIRED","message":"Session expired."}""", 400))
        try {
            client.deleteAccount()
            fail()
        } catch (e: AuthKitException) {
            assertTrue(e.hasAuthCode(AuthKitException.SESSION_EXPIRED))
        }
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `malformed responses are Unexpected`() = runTest {
        server.enqueue(json("<html>"))
        try {
            client.verifyEmailCode("a@b.com", "1")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
        assertFalse(client.state.value is AuthState.SignedIn)
    }

    @Test fun `unlink with a stale session asks for a fresh sign-in`() = runTest {
        h.signIn()
        server.enqueue(json("""{"code":"SESSION_NOT_FRESH","message":"Session is not fresh"}""", 403))
        try {
            client.unlinkAccount("a1")
            fail()
        } catch (e: AuthKitException) {
            assertTrue(e.needsFreshSignIn())
        }
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `other errors don't ask for a fresh sign-in`() {
        assertFalse(AuthKitException.Server(400, "INVALID_OTP", "x").needsFreshSignIn())
        assertTrue(AuthKitException.Server(403, null, "x").needsFreshSignIn())
        assertFalse(AuthKitException.Server(403, AuthKitException.SIGN_UP_NOT_ALLOWED, "x").needsFreshSignIn())
    }
}
