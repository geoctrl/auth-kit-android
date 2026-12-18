package dev.authkit.core.internal

import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.storage.InMemorySessionStore
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.EventListener
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The response body is read on OkHttp's thread, never the caller's. Callers are often on the
 * main thread, where Android refuses network: a body that hadn't fully arrived when the
 * coroutine resumed used to fail with NetworkOnMainThreadException on slow devices.
 */
class AuthHttpThreadTest {
    private val server = MockWebServer().also { it.start() }

    @After fun tearDown() = server.shutdown()

    @Test fun `the body is read off the calling thread, even when it arrives slowly`() {
        val readOn = AtomicReference<String?>()
        val listener = object : EventListener() {
            override fun responseBodyEnd(call: Call, byteCount: Long) {
                readOn.set(Thread.currentThread().name)
            }
        }
        val client = AuthClient(
            AuthKitConfig(server.url("/").toString()),
            InMemorySessionStore(),
            httpClient = OkHttpClient.Builder().eventListener(listener).build()
        )
        server.enqueue(
            MockResponse()
                .setHeader("Content-Type", "application/json")
                .setBody("""{"methods":["email-password"],"version":"0.1.4"}""")
                .throttleBody(8, 50, TimeUnit.MILLISECONDS)
        )
        val caller = Executors.newSingleThreadExecutor { Thread(it, "caller") }
        try {
            val methods = runBlocking {
                withContext(caller.asCoroutineDispatcher()) { client.fetchConfig().methods }
            }
            assertEquals(listOf("email-password"), methods)
            val thread = readOn.get()
            assertTrue("body read on $thread", thread != null && !thread.startsWith("caller"))
        } finally {
            caller.shutdown()
        }
    }
}
