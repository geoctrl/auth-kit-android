package dev.authkit.core.okhttp

import dev.authkit.core.Harness
import dev.authkit.core.json
import dev.authkit.core.jwt
import dev.authkit.core.next
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AuthKitInterceptorTest {
    private val auth = Harness()
    private val backend = MockWebServer().also { it.start() }
    private val api = OkHttpClient.Builder().addInterceptor(auth.client.backendInterceptor()).build()

    @After fun tearDown() {
        auth.close()
        backend.shutdown()
    }

    private fun call(path: String = "/me") = api.newCall(Request.Builder().url(backend.url(path)).build()).execute()

    @Test fun `adds the bearer JWT`() = runTest {
        auth.signIn()
        val token = jwt(auth.nowSeconds + 900)
        auth.server.enqueue(json("""{"token":"$token"}"""))
        backend.enqueue(MockResponse().setBody("ok"))
        call().use { assertEquals(200, it.code) }
        assertEquals("Bearer $token", backend.next().getHeader("Authorization"))
    }

    @Test fun `retries once with a fresh JWT on 401`() = runTest {
        auth.signIn()
        val first = jwt(auth.nowSeconds + 900, sub = "a")
        val second = jwt(auth.nowSeconds + 900, sub = "b")
        auth.server.enqueue(json("""{"token":"$first"}"""))
        auth.server.enqueue(json("""{"token":"$second"}"""))
        backend.enqueue(MockResponse().setResponseCode(401))
        backend.enqueue(MockResponse().setBody("ok"))
        call().use { assertEquals(200, it.code) }
        assertEquals("Bearer $first", backend.next().getHeader("Authorization"))
        assertEquals("Bearer $second", backend.next().getHeader("Authorization"))
    }

    @Test fun `gives up after one retry`() = runTest {
        auth.signIn()
        auth.server.enqueue(json("""{"token":"${jwt(auth.nowSeconds + 900, sub = "a")}"}"""))
        auth.server.enqueue(json("""{"token":"${jwt(auth.nowSeconds + 900, sub = "b")}"}"""))
        backend.enqueue(MockResponse().setResponseCode(401))
        backend.enqueue(MockResponse().setResponseCode(401))
        call().use { assertEquals(401, it.code) }
        assertEquals(2, backend.requestCount)
    }

    @Test fun `signed out passes through without a header`() {
        backend.enqueue(MockResponse().setBody("ok"))
        call().use { assertEquals(200, it.code) }
        assertNull(backend.next().getHeader("Authorization"))
    }

    @Test fun `an explicit Authorization header is left alone`() = runTest {
        auth.signIn()
        backend.enqueue(MockResponse().setBody("ok"))
        api.newCall(
            Request.Builder().url(backend.url("/x")).header("Authorization", "Basic abc").build()
        ).execute().close()
        assertEquals("Basic abc", backend.next().getHeader("Authorization"))
    }
}
