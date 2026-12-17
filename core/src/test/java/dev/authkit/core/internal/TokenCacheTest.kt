package dev.authkit.core.internal

import dev.authkit.core.jwt
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class TokenCacheTest {
    private var now = 1_000_000L
    private val fetches = AtomicInteger()
    private val cache = TokenCache(clockSeconds = { now }) {
        jwt(exp = now + 900, sub = "u${fetches.incrementAndGet()}")
    }

    @Test fun `caches until under 60 seconds remain`() = runTest {
        val first = cache.get()
        assertEquals(first, cache.get())
        now += 839 // 61 s left
        assertEquals(first, cache.get())
        now += 1 // 60 s left: refresh
        assertNotEquals(first.jwt, cache.get().jwt)
        assertEquals(2, fetches.get())
    }

    @Test fun `decodes claims and expiry`() = runTest {
        val token = cache.get()
        assertEquals("u1", token.claims["sub"])
        assertEquals(true, token.claims["email_verified"])
        assertEquals(now + 900, token.expiresAtEpochSeconds)
    }

    @Test fun `a rejected token forces one refresh`() = runTest {
        val first = cache.get()
        val second = cache.get(rejected = first.jwt)
        assertNotEquals(first.jwt, second.jwt)
        // A caller that saw the old token rejected now gets the new one without another fetch.
        assertEquals(second, cache.get(rejected = first.jwt))
        assertEquals(2, fetches.get())
    }

    @Test fun `concurrent calls share one fetch`() = runTest {
        val gate = CompletableDeferred<Unit>()
        val slow = TokenCache(clockSeconds = { now }) {
            gate.await()
            jwt(exp = now + 900, sub = "u${fetches.incrementAndGet()}")
        }
        val calls = (1..20).map { async { slow.get() } }
        gate.complete(Unit)
        val results = calls.awaitAll()
        assertEquals(1, fetches.get())
        assertEquals(1, results.map { it.jwt }.toSet().size)
    }

    @Test fun `clear during a fetch drops its result`() = runTest {
        val gate = CompletableDeferred<Unit>()
        lateinit var slow: TokenCache
        slow = TokenCache(clockSeconds = { now }) {
            gate.await()
            jwt(exp = now + 900, sub = "u${fetches.incrementAndGet()}")
        }
        val pending = async { slow.get() }
        testScheduler.runCurrent()
        slow.clear()
        gate.complete(Unit)
        pending.await()
        slow.get()
        assertEquals(2, fetches.get())
    }
}
