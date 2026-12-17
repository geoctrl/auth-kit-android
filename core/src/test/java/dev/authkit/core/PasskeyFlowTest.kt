package dev.authkit.core

import dev.authkit.core.passkey.PasskeyAuthenticator
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PasskeyFlowTest {
    private val h = Harness()

    @After fun tearDown() = h.close()

    private class FakeAuthenticator(val createResponse: String = REGISTRATION, val getResponse: String = ASSERTION) :
        PasskeyAuthenticator {
        var createRequest: String? = null
        var getRequest: String? = null

        override suspend fun create(requestJson: String): String {
            createRequest = requestJson
            return createResponse
        }

        override suspend fun get(requestJson: String): String {
            getRequest = requestJson
            return getResponse
        }
    }

    @Test fun `register echoes the challenge cookie, sends Origin and the session`() = runTest {
        h.signIn("s1")
        h.server.enqueue(
            json(
                REGISTER_OPTIONS
            ).addHeader("Set-Cookie", "better-auth-passkey=signed.value; Path=/; HttpOnly; SameSite=Lax")
        )
        h.server.enqueue(json("""{"id":"pk1","name":"Pixel","deviceType":"multiDevice","backedUp":true}"""))
        val fake = FakeAuthenticator()
        val passkey = h.client.registerPasskey(fake, name = "Pixel")

        val options = h.server.next()
        assertEquals("/api/auth/passkey/generate-register-options", options.path)
        assertEquals("Bearer s1", options.getHeader("Authorization"))
        assertTrue(fake.createRequest!!.contains("\"challenge\":\"Y2hhbGxlbmdl\""))

        val verify = h.server.next()
        assertEquals("/api/auth/passkey/verify-registration", verify.path)
        assertEquals("better-auth-passkey=signed.value", verify.getHeader("Cookie"))
        assertEquals(h.config.origin, verify.getHeader("Origin"))
        assertEquals("Bearer s1", verify.getHeader("Authorization"))
        val body = verify.body.readUtf8()
        assertTrue(body.contains("\"name\":\"Pixel\""))
        assertTrue(body.contains("\"attestationObject\":\"o2NmbXQ\""))
        assertEquals("pk1", passkey.id)
    }

    @Test fun `sign in with passkey has no bearer and stores the new session`() = runTest {
        h.server.enqueue(
            json(AUTH_OPTIONS).addHeader("Set-Cookie", "better-auth-passkey=c2; Path=/; HttpOnly")
        )
        h.server.enqueue(
            json("""{"session":{"token":"pk-sess"},"user":$USER_JSON}""").setHeader("set-auth-token", "pk-sess")
        )
        val fake = FakeAuthenticator()
        val user = h.client.signInWithPasskey(fake)

        val options = h.server.next()
        assertEquals("/api/auth/passkey/generate-authenticate-options", options.path)
        assertNull(options.getHeader("Authorization"))
        val verify = h.server.next()
        assertEquals("better-auth-passkey=c2", verify.getHeader("Cookie"))
        assertEquals(h.config.origin, verify.getHeader("Origin"))
        assertTrue(verify.body.readUtf8().startsWith("""{"response":{"""))
        assertEquals(AuthState.SignedIn(user), h.client.state.value)
        assertTrue(h.store.get("session")!!.contains("pk-sess"))
    }

    @Test fun `the challenge cookie is dropped after verify`() = runTest {
        h.server.enqueue(json(AUTH_OPTIONS).addHeader("Set-Cookie", "better-auth-passkey=c3; Path=/; HttpOnly"))
        h.server.enqueue(signInResponse())
        h.client.signInWithPasskey(FakeAuthenticator())
        h.server.next()
        h.server.next()
        h.server.enqueue(json("{}"))
        h.client.signOut()
        val signOut = h.server.next()
        assertNull(signOut.getHeader("Cookie"))
        assertNull(signOut.getHeader("Origin"))
    }

    @Test fun `session cookies are never kept or sent`() = runTest {
        h.server.enqueue(json(AUTH_OPTIONS).addHeader("Set-Cookie", "better-auth.session_token=secret; Path=/"))
        h.server.enqueue(signInResponse())
        h.client.signInWithPasskey(FakeAuthenticator())
        h.server.next()
        assertNull(h.server.next().getHeader("Cookie"))
    }

    @Test fun `cancelling the sheet stops before verify`() = runTest {
        h.server.enqueue(json(AUTH_OPTIONS))
        val cancelling = object : PasskeyAuthenticator {
            override suspend fun create(requestJson: String) = throw AuthKitException.Cancelled()

            override suspend fun get(requestJson: String) = throw AuthKitException.Cancelled()
        }
        try {
            h.client.signInWithPasskey(cancelling)
            fail()
        } catch (_: AuthKitException.Cancelled) {
        }
        assertEquals(1, h.server.requestCount)
    }

    @Test fun `list and delete passkeys`() = runTest {
        h.signIn()
        h.server.enqueue(json("""[{"id":"pk1","name":"Pixel","publicKey":"x","counter":0}]"""))
        assertEquals(listOf(Passkey("pk1", "Pixel")), h.client.listPasskeys())
        assertEquals("/api/auth/passkey/list-user-passkeys", h.server.next().path)
        h.server.enqueue(json("""{"status":true}"""))
        h.client.deletePasskey("pk1")
        val req = h.server.next()
        assertEquals("/api/auth/passkey/delete-passkey", req.path)
        assertEquals("""{"id":"pk1"}""", req.body.readUtf8())
    }

    companion object {
        const val REGISTER_OPTIONS = """{"challenge":"Y2hhbGxlbmdl","rp":{"name":"Full Plate","id":"fullplate.app"},
            "user":{"id":"dXNlcg","name":"a@b.com","displayName":"a@b.com"},
            "pubKeyCredParams":[{"alg":-8,"type":"public-key"},{"alg":-7,"type":"public-key"}],
            "timeout":60000,"attestation":"none","excludeCredentials":[],
            "authenticatorSelection":{"residentKey":"preferred","userVerification":"preferred",
            "requireResidentKey":false},
            "extensions":{"credProps":true},"hints":[]}"""
        const val AUTH_OPTIONS =
            """{"challenge":"YXV0aA","timeout":60000,"userVerification":"preferred","rpId":"fullplate.app"}"""
        const val REGISTRATION = """{"id":"cred-1","rawId":"cred-1","type":"public-key",
            "response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0=","attestationObject":"o2NmbXQ=",
            "transports":["internal","hybrid"]},"authenticatorAttachment":"platform",
            "clientExtensionResults":{"credProps":{"rk":true}}}"""
        const val ASSERTION = """{"id":"cred-1","rawId":"cred-1","type":"public-key",
            "response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0","authenticatorData":"YXV0aERhdGE",
            "signature":"c2ln","userHandle":"dXNlcg"},"clientExtensionResults":{}}"""
    }
}
