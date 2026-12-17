package dev.authkit.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthState
import dev.authkit.core.storage.InMemorySessionStore
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ScreensTest {
    @get:Rule val compose = createComposeRule()

    private val server = MockWebServer().also { it.start() }
    private val client = AuthClient(AuthKitConfig(server.url("/").toString()), InMemorySessionStore())
    private val user = """{"id":"u1","email":"a@b.com","name":"Ann","emailVerified":true}"""

    private fun ok(body: String) = MockResponse().setHeader("Content-Type", "application/json").setBody(body)

    @After fun tearDown() = server.shutdown()

    @Test fun signInWithEmailCode() {
        compose.setContent { MaterialTheme { SignInScreen(client, options = SignInOptions(passkeys = true)) } }
        compose.onNodeWithTag("authkit.passkey").assertIsDisplayed()
        compose.onNodeWithTag("authkit.email").performTextInput("a@b.com")
        server.enqueue(ok("""{"success":true}"""))
        compose.onNodeWithTag("authkit.sendCode").performClick()
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(hasTag("authkit.code")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("We sent a 6-digit code to a@b.com.").assertIsDisplayed()

        compose.onNodeWithTag("authkit.code").performTextInput("123456")
        server.enqueue(ok("""{"token":"s","user":$user}""").setHeader("set-auth-token", "s"))
        compose.onNodeWithTag("authkit.verifyCode").performClick()
        compose.waitUntil(TIMEOUT) { client.state.value is AuthState.SignedIn }
    }

    @Test fun wrongCodeShowsTheAppsCopy() {
        val strings = AuthKitStrings(errorInvalidCode = "Hmm, that code isn't right.")
        compose.setContent { MaterialTheme { SignInScreen(client, strings = strings) } }
        compose.onNodeWithTag("authkit.email").performTextInput("a@b.com")
        server.enqueue(ok("{}"))
        compose.onNodeWithTag("authkit.sendCode").performClick()
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(hasTag("authkit.code")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("authkit.code").performTextInput("000000")
        server.enqueue(ok("""{"code":"INVALID_OTP","message":"Invalid OTP"}""").setResponseCode(400))
        compose.onNodeWithTag("authkit.verifyCode").performClick()
        compose.waitUntil(TIMEOUT) { compose.onAllNodes(hasTag("authkit.error")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("Hmm, that code isn't right.").assertExists()
    }

    @Test fun accountScreenDeletesAfterConfirming() {
        server.enqueue(ok("""{"token":"s","user":$user}"""))
        runBlocking { client.verifyEmailCode("a@b.com", "123456") }
        server.enqueue(ok("""[{"id":"a1","providerId":"google","accountId":"g","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        compose.setContent { MaterialTheme { AccountScreen(client) } }
        compose.waitUntil(TIMEOUT) {
            compose.onAllNodes(hasTag("authkit.account.google")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("Signed in as a@b.com").assertIsDisplayed()

        compose.onNodeWithTag("authkit.deleteAccount").performClick()
        compose.onNodeWithText("Delete your account?").assertIsDisplayed()
        server.enqueue(ok("""{"success":true}"""))
        compose.onNodeWithTag("authkit.confirmDelete").performClick()
        compose.waitUntil(TIMEOUT) { client.state.value == AuthState.SignedOut }
        assertEquals(AuthState.SignedOut, client.state.value)
        assertTrue(server.requestCount >= 4)
    }

    @Test fun accountScreenOffersToConnectUnlinkedRedirectProviders() {
        server.enqueue(ok("""{"token":"s","user":$user}"""))
        runBlocking { client.verifyEmailCode("a@b.com", "123456") }
        server.enqueue(ok("""[{"id":"a1","providerId":"google","accountId":"g","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        compose.setContent { MaterialTheme { AccountScreen(client, linkProviders = listOf("apple", "google")) } }
        compose.waitUntil(TIMEOUT) {
            compose.onAllNodes(hasTag("authkit.account.google")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("Connect Apple").assertExists()
        assertTrue(compose.onAllNodes(hasTag("authkit.connect.google")).fetchSemanticsNodes().isEmpty())
    }

    private fun hasTag(tag: String) = androidx.compose.ui.test.hasTestTag(tag)

    private companion object {
        const val TIMEOUT = 20_000L
    }
}
