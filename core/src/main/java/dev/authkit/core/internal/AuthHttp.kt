package dev.authkit.core.internal

import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthKitException
import dev.authkit.core.ErrorBody
import java.io.IOException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response

internal val AuthJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    encodeDefaults = true
}

internal class HttpResult(val status: Int, val body: String, val authToken: String?)

/**
 * The raw calls to the auth service. Adds the bearer session token when given, `Origin` on
 * passkey verify calls, and keeps the passkey challenge cookie between the options and verify calls.
 */
internal class AuthHttp(private val config: AuthKitConfig, baseClient: OkHttpClient) {
    private val cookies = ChallengeCookieJar()
    private val client: OkHttpClient = baseClient.newBuilder()
        .cookieJar(cookies)
        .build()

    suspend fun get(url: HttpUrl, bearer: String? = null): HttpResult = execute(request(url, bearer).get().build())

    /**
     * [withOrigin] for POSTs that carry the challenge cookie: Better Auth then checks `Origin`
     * against its own URL and trusted origins. Plain bearer POSTs send none, so a client reaching
     * the server under another name (the emulator's 10.0.2.2, a proxy) isn't refused.
     */
    suspend fun post(url: HttpUrl, json: String, bearer: String? = null, withOrigin: Boolean = false): HttpResult {
        val request = request(url, bearer)
            .apply { if (withOrigin || cookies.holdsAny()) header("Origin", config.origin) }
            .post(json.toRequestBody(JSON))
            .build()
        return try {
            execute(request)
        } finally {
            // The challenge is single use: drop it so later POSTs carry no cookie.
            if (withOrigin) cookies.clear()
        }
    }

    private fun request(url: HttpUrl, bearer: String?): Request.Builder = Request.Builder().url(url).apply {
        header("Accept", "application/json")
        if (bearer != null) header("Authorization", "Bearer $bearer")
    }

    private suspend fun execute(request: Request): HttpResult {
        val response = try {
            client.newCall(request).await()
        } catch (e: IOException) {
            throw AuthKitException.Network(e)
        }
        return response.use {
            val body = try {
                it.body?.string().orEmpty()
            } catch (e: IOException) {
                throw AuthKitException.Network(e)
            }
            if (!it.isSuccessful) throw serverError(it.code, body, it.header("Retry-After"))
            HttpResult(it.code, body, it.header("set-auth-token"))
        }
    }

    /**
     * Only Better Auth's passkey challenge cookie (`better-auth-passkey`, `__Secure-` prefixed
     * on https). Session cookies are dropped: native clients authenticate with the bearer token.
     */
    private class ChallengeCookieJar : CookieJar {
        private val cookies = mutableMapOf<String, Cookie>()

        @Synchronized
        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            cookies.filter { it.name.endsWith(CHALLENGE_COOKIE) }.forEach { this.cookies[it.name] = it }
        }

        @Synchronized
        fun holdsAny(): Boolean = cookies.values.any { it.expiresAt >= System.currentTimeMillis() }

        @Synchronized
        fun clear() = cookies.clear()

        @Synchronized
        override fun loadForRequest(url: HttpUrl): List<Cookie> {
            val now = System.currentTimeMillis()
            cookies.values.removeAll { it.expiresAt < now }
            return cookies.values.filter { it.matches(url) }
        }
    }

    companion object {
        const val CHALLENGE_COOKIE = "better-auth-passkey"
        private val JSON = "application/json; charset=utf-8".toMediaType()

        fun serverError(status: Int, body: String, retryAfter: String? = null): AuthKitException.Server {
            val parsed = runCatching { AuthJson.decodeFromString<ErrorBody>(body) }.getOrNull()
            val message = parsed?.message?.takeIf { it.isNotBlank() } ?: body.take(200).ifBlank { "HTTP $status" }
            // Retry-After is seconds here; an HTTP date isn't worth parsing for a hint.
            return AuthKitException.Server(status, parsed?.code, message, retryAfter?.trim()?.toLongOrNull())
        }
    }
}

internal suspend fun Call.await(): Response = suspendCancellableCoroutine { cont ->
    enqueue(
        object : Callback {
            override fun onResponse(call: Call, response: Response) {
                cont.resume(response)
            }

            override fun onFailure(call: Call, e: IOException) {
                cont.resumeWithException(e)
            }
        }
    )
    cont.invokeOnCancellation { runCatching { cancel() } }
}
