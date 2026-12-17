package dev.authkit.core.passkey

import dev.authkit.core.AuthKitException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PasskeyJsonTest {
    private fun obj(s: String) = Json.parseToJsonElement(s).jsonObject

    @Test fun `creation request keeps WebAuthn fields and drops nulls`() {
        val out = obj(
            PasskeyJson.creationRequest(
                """{"challenge":"c","rp":{"name":"R","id":"fullplate.app"},"user":{"id":"u","name":"n","displayName":"d"},
                "pubKeyCredParams":[{"alg":-7,"type":"public-key"}],"timeout":null,
                "excludeCredentials":[{"id":"x","type":"public-key","transports":["internal","cable","hybrid"]}]}"""
            )
        )
        assertFalse(out.containsKey("timeout"))
        assertEquals("fullplate.app", out["rp"]!!.jsonObject["id"]!!.jsonPrimitive.content)
        val transports = out["excludeCredentials"]!!.jsonArray[0].jsonObject["transports"]!!.jsonArray
        assertEquals(listOf("internal", "hybrid"), transports.map { it.jsonPrimitive.content })
    }

    @Test fun `missing excludeCredentials stays absent, null becomes empty list`() {
        val out = obj(PasskeyJson.creationRequest("""{"challenge":"c","rp":{},"user":{},"excludeCredentials":null}"""))
        assertFalse(out.containsKey("excludeCredentials"))
    }

    @Test fun `creation request without challenge is rejected`() {
        try {
            PasskeyJson.creationRequest("""{"rp":{},"user":{}}""")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `malformed options are Unexpected`() {
        try {
            PasskeyJson.assertionRequest("not json")
            fail()
        } catch (_: AuthKitException.Unexpected) {
        }
    }

    @Test fun `assertion request passes allowCredentials through`() {
        val out =
            obj(
                PasskeyJson.assertionRequest(
                    """{"challenge":"c","allowCredentials":[{"id":"a","type":"public-key"}]}"""
                )
            )
        assertEquals("a", out["allowCredentials"]!!.jsonArray[0].jsonObject["id"]!!.jsonPrimitive.content)
    }

    @Test fun `responses are normalized to unpadded base64url`() {
        val body = obj(
            PasskeyJson.registrationBody(
                """{"id":"ab+/cd==","response":{"clientDataJSON":"e30=","attestationObject":"o+/=","transports":["internal"],
                "publicKey":null}}""",
                name = null
            )
        )
        assertFalse(body.containsKey("name"))
        val cred = body["response"]!!.jsonObject
        assertEquals("ab-_cd", cred["id"]!!.jsonPrimitive.content)
        assertEquals("ab-_cd", cred["rawId"]!!.jsonPrimitive.content)
        assertEquals("public-key", cred["type"]!!.jsonPrimitive.content)
        assertEquals(JsonObject(emptyMap()), cred["clientExtensionResults"])
        val inner = cred["response"]!!.jsonObject
        assertEquals("e30", inner["clientDataJSON"]!!.jsonPrimitive.content)
        assertEquals("o-_", inner["attestationObject"]!!.jsonPrimitive.content)
        assertFalse(inner.containsKey("publicKey"))
        assertEquals("internal", inner["transports"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test fun `authentication body keeps authenticatorAttachment`() {
        val body = PasskeyJson.authenticationBody(
            """{"id":"a","rawId":"a","type":"public-key","authenticatorAttachment":"platform",
            "response":{"clientDataJSON":"x","authenticatorData":"y","signature":"z","userHandle":null}}"""
        )
        val cred = obj(body)["response"]!!.jsonObject
        assertTrue(cred.containsKey("authenticatorAttachment"))
        assertFalse(cred["response"]!!.jsonObject.containsKey("userHandle"))
    }

    @Test fun `credential without id or response is rejected`() {
        for (bad in listOf("""{"response":{}}""", """{"id":"a"}""")) {
            try {
                PasskeyJson.authenticationBody(bad)
                fail(bad)
            } catch (_: AuthKitException.Unexpected) {
            }
        }
    }
}
