package dev.authkit.core

import dev.authkit.core.passkey.PasskeyAuthenticator
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * A WebAuthn authenticator in software, answering like Credential Manager does on Android:
 * clientDataJSON carries the `android:apk-key-hash:` origin. ES256, "none" attestation.
 */
internal class SoftwarePasskey(private val origin: String) : PasskeyAuthenticator {
    private val keys: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()
    private val credentialId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
    private var counter = 0
    private var userHandle: String? = null

    override suspend fun create(requestJson: String): String {
        val options = Json.parseToJsonElement(requestJson).jsonObject
        val rpId = options["rp"]!!.jsonObject["id"]!!.jsonPrimitive.content
        userHandle = options["user"]!!.jsonObject["id"]!!.jsonPrimitive.content
        val clientData = clientData("webauthn.create", options["challenge"]!!.jsonPrimitive.content)
        val authData = sha256(rpId.toByteArray()) + byteArrayOf(0x45) + int32(counter) +
            ByteArray(16) + int16(credentialId.size) + credentialId + coseKey()
        val attestation = Cbor.map(
            listOf(
                Cbor.text("fmt") to Cbor.text("none"),
                Cbor.text("attStmt") to Cbor.map(emptyList()),
                Cbor.text("authData") to Cbor.bytes(authData)
            )
        )
        val id = b64(credentialId)
        return """{"id":"$id","rawId":"$id","type":"public-key","authenticatorAttachment":"platform",
            "response":{"clientDataJSON":"${b64(clientData)}","attestationObject":"${b64(attestation)}",
            "transports":["internal","hybrid"]},"clientExtensionResults":{}}"""
    }

    override suspend fun get(requestJson: String): String {
        val options = Json.parseToJsonElement(requestJson).jsonObject
        val rpId = options["rpId"]!!.jsonPrimitive.content
        val clientData = clientData("webauthn.get", options["challenge"]!!.jsonPrimitive.content)
        counter++
        val authData = sha256(rpId.toByteArray()) + byteArrayOf(0x05) + int32(counter)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(authData + sha256(clientData))
            sign()
        }
        val id = b64(credentialId)
        return """{"id":"$id","rawId":"$id","type":"public-key","authenticatorAttachment":"platform",
            "response":{"clientDataJSON":"${b64(clientData)}","authenticatorData":"${b64(authData)}",
            "signature":"${b64(signature)}","userHandle":"$userHandle"},"clientExtensionResults":{}}"""
    }

    private fun clientData(type: String, challenge: String): ByteArray =
        """{"type":"$type","challenge":"$challenge","origin":"$origin","crossOrigin":false}""".toByteArray()

    private fun coseKey(): ByteArray {
        val point = (keys.public as ECPublicKey).w
        return Cbor.map(
            listOf(
                Cbor.int(1) to Cbor.int(2),
                Cbor.int(3) to Cbor.int(-7),
                Cbor.int(-1) to Cbor.int(1),
                Cbor.int(-2) to Cbor.bytes(fixed32(point.affineX)),
                Cbor.int(-3) to Cbor.bytes(fixed32(point.affineY))
            )
        )
    }

    private fun fixed32(n: BigInteger): ByteArray {
        val raw = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - raw.size) + raw
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun int32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun int16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())

    private fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Just enough CBOR for an attestation object and a COSE key. */
    private object Cbor {
        private fun head(major: Int, value: Long): ByteArray = when {
            value < 24 -> byteArrayOf(((major shl 5) or value.toInt()).toByte())
            value < 256 -> byteArrayOf(((major shl 5) or 24).toByte(), value.toByte())
            else -> byteArrayOf(((major shl 5) or 25).toByte(), (value ushr 8).toByte(), value.toByte())
        }

        fun int(v: Int): ByteArray = if (v >= 0) head(0, v.toLong()) else head(1, (-1 - v).toLong())

        fun bytes(b: ByteArray): ByteArray = head(2, b.size.toLong()) + b

        fun text(s: String): ByteArray = s.toByteArray().let { head(3, it.size.toLong()) + it }

        fun map(entries: List<Pair<ByteArray, ByteArray>>): ByteArray = ByteArrayOutputStream().apply {
            write(head(5, entries.size.toLong()))
            entries.forEach { (k, v) ->
                write(k)
                write(v)
            }
        }.toByteArray()
    }
}
