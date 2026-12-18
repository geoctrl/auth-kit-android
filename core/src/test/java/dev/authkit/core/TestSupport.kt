package dev.authkit.core

import dev.authkit.core.storage.InMemorySessionStore
import java.util.Base64
import java.util.concurrent.TimeUnit
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest

internal fun jwt(exp: Long, sub: String = "u1", extra: String = ""): String {
    val enc = Base64.getUrlEncoder().withoutPadding()
    val header = enc.encodeToString("""{"alg":"ES256","kid":"k1"}""".toByteArray())
    val payload = enc.encodeToString(
        """{"sub":"$sub","exp":$exp,"iat":${exp - 900},"email":"a@b.com","email_verified":true,"name":null$extra}"""
            .toByteArray()
    )
    return "$header.$payload.c2ln"
}

internal const val USER_JSON =
    """{"id":"u1","email":"a@b.com","name":"Ann","emailVerified":true,"createdAt":"2026-12-17T00:00:00.000Z"}"""

internal fun json(body: String, code: Int = 200) = MockResponse()
    .setResponseCode(code)
    .setHeader("Content-Type", "application/json")
    .setBody(body)

internal fun signInResponse(token: String = "sess-1") = json("""{"token":"$token","user":$USER_JSON}""")
    .setHeader("set-auth-token", token)

internal fun MockWebServer.next(): RecordedRequest = takeRequest(2, TimeUnit.SECONDS)
    ?: error("No request arrived")

internal class Harness(
    val server: MockWebServer = MockWebServer().also { it.start() },
    val store: InMemorySessionStore = InMemorySessionStore(),
    var nowMillis: Long = 1_800_000_000_000L,
    redirectUri: String? = "dev.authkit.sample://auth/callback"
) {
    val config = AuthKitConfig(
        server.url("/").toString(),
        redirectUri = redirectUri,
        magicLinkUrl = MAGIC_LINK_URL,
        resetPasswordUrl = RESET_PASSWORD_URL,
        verifyEmailUrl = VERIFY_EMAIL_URL
    )
    val client = AuthClient(config, store, clockMillis = { nowMillis })
    val nowSeconds get() = nowMillis / 1000

    suspend fun signIn(token: String = "sess-1") {
        server.enqueue(signInResponse(token))
        client.verifyEmailCode("a@b.com", "123456")
        server.next()
    }

    fun close() = server.shutdown()
}

internal const val MAGIC_LINK_URL = "https://app.example/auth/magic-link"
internal const val RESET_PASSWORD_URL = "https://app.example/auth/reset-password"
internal const val VERIFY_EMAIL_URL = "https://app.example/auth/verify-email"
