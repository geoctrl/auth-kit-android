package dev.authkit.core.internal

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** The verifier/challenge pair for native linking (same shape as OAuth PKCE, S256). */
internal object Pkce {
    private val random = SecureRandom()
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    /** 32 random bytes, base64url: 43 chars of `[A-Za-z0-9-_]`. */
    fun newVerifier(): String = encoder.encodeToString(ByteArray(32).also(random::nextBytes))

    fun challenge(verifier: String): String =
        encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
}
