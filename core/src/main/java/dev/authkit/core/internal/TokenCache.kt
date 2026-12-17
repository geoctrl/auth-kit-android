package dev.authkit.core.internal

import dev.authkit.core.BackendToken
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Caches the backend JWT. Fetches a new one when none is cached, when under [refreshMarginSeconds]
 * remain, or when the caller says the cached one was rejected. Callers that arrive while a
 * fetch is running wait for it and share its result, so N concurrent calls make one request.
 */
internal class TokenCache(
    private val clockSeconds: () -> Long,
    private val refreshMarginSeconds: Long = 60,
    private val fetch: suspend () -> String
) {
    private val mutex = Mutex()

    @Volatile private var cached: BackendToken? = null

    @Volatile private var generation = 0L

    suspend fun get(rejected: String? = null): BackendToken {
        cached?.takeIf { usable(it, rejected) }?.let { return it }
        return mutex.withLock {
            cached?.takeIf { usable(it, rejected) }?.let { return it }
            val startedAt = generation
            val jwt = fetch()
            val claims = Jwt.claims(jwt)
            val token = BackendToken(jwt, claims, Jwt.expiry(claims))
            // A sign-out during the fetch wins: don't cache a token for a gone session.
            if (startedAt == generation) cached = token
            token
        }
    }

    fun clear() {
        generation++
        cached = null
    }

    private fun usable(token: BackendToken, rejected: String?): Boolean =
        token.jwt != rejected && token.expiresAtEpochSeconds - clockSeconds() > refreshMarginSeconds
}
