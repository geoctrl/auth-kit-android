package dev.authkit.ui

import android.util.Log
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.printToLog
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthState
import dev.authkit.core.storage.InMemorySessionStore
import java.util.concurrent.TimeUnit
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
        compose.setContent {
            MaterialTheme { SignInScreen(client, options = SignInOptions(methods = listOf("email-otp", "passkey"))) }
        }
        awaitTag("authkit.passkey")
        compose.onNodeWithTag("authkit.passkey").assertIsDisplayed()
        compose.onNodeWithTag("authkit.email").performTextInput("a@b.com")
        server.enqueue(ok("""{"success":true}"""))
        compose.onNodeWithTag("authkit.sendCode").performClick()
        waitOrDump { compose.onAllNodes(hasTag("authkit.code")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("We sent a 6-digit code to a@b.com.").assertIsDisplayed()

        compose.onNodeWithTag("authkit.code").performTextInput("123456")
        server.enqueue(ok("""{"token":"s","user":$user}""").setHeader("set-auth-token", "s"))
        compose.onNodeWithTag("authkit.verifyCode").performClick()
        waitOrDump { client.state.value is AuthState.SignedIn }
    }

    @Test fun wrongCodeShowsTheAppsCopy() {
        val strings = AuthKitStrings(errorInvalidCode = "Hmm, that code isn't right.")
        compose.setContent {
            MaterialTheme {
                SignInScreen(client, options = SignInOptions(methods = listOf("email-otp")), strings = strings)
            }
        }
        awaitTag("authkit.email")
        compose.onNodeWithTag("authkit.email").performTextInput("a@b.com")
        server.enqueue(ok("{}"))
        compose.onNodeWithTag("authkit.sendCode").performClick()
        waitOrDump { compose.onAllNodes(hasTag("authkit.code")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("authkit.code").performTextInput("000000")
        server.enqueue(ok("""{"code":"INVALID_OTP","message":"Invalid OTP"}""").setResponseCode(400))
        compose.onNodeWithTag("authkit.verifyCode").performClick()
        waitOrDump { compose.onAllNodes(hasTag("authkit.error")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("authkit.error").assertTextEquals("Hmm, that code isn't right.")
    }

    @Test fun accountScreenDeletesAfterConfirming() {
        server.enqueue(ok("""{"token":"s","user":$user}"""))
        runBlocking { client.verifyEmailCode("a@b.com", "123456") }
        server.enqueue(ok("""[{"id":"a1","providerId":"google","accountId":"g","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        compose.setContent { MaterialTheme { AccountScreen(client, methods = listOf("email-otp")) } }
        waitOrDump {
            compose.onAllNodes(hasTag("authkit.account.google")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("Signed in as a@b.com").assertIsDisplayed()

        compose.onNodeWithTag("authkit.deleteAccount").performClick()
        compose.onNodeWithText("Delete your account?").assertIsDisplayed()
        server.enqueue(ok("""{"success":true}"""))
        compose.onNodeWithTag("authkit.confirmDelete").performClick()
        waitOrDump { client.state.value == AuthState.SignedOut }
        assertEquals(AuthState.SignedOut, client.state.value)
        assertTrue(server.requestCount >= 4)
    }

    @Test fun accountScreenOffersToConnectUnlinkedRedirectProviders() {
        server.enqueue(ok("""{"token":"s","user":$user}"""))
        runBlocking { client.verifyEmailCode("a@b.com", "123456") }
        server.enqueue(ok("""[{"id":"a1","providerId":"google","accountId":"g","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        compose.setContent {
            MaterialTheme {
                AccountScreen(client, linkProviders = listOf("apple", "google"), methods = listOf("google", "apple"))
            }
        }
        waitOrDump {
            compose.onAllNodes(hasTag("authkit.account.google")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("Connect Apple").assertExists()
        assertTrue(compose.onAllNodes(hasTag("authkit.connect.google")).fetchSemanticsNodes().isEmpty())
    }

    @Test fun methodsComeFromTheServer_passwordSignInAndUnverifiedEmail() {
        server.enqueue(ok("""{"methods":["email-password","magic-link","google"],"version":"0.1.4"}"""))
        compose.setContent { MaterialTheme { SignInScreen(client) } }
        waitOrDump { compose.onAllNodes(hasTag("authkit.password")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("authkit.sendMagicLink").assertExists()
        assertTrue(compose.onAllNodes(hasTag("authkit.sendCode")).fetchSemanticsNodes().isEmpty())
        assertTrue(compose.onAllNodes(hasTag("authkit.passkey")).fetchSemanticsNodes().isEmpty())
        // No googleServerClientId in this config, so no Google button.
        assertTrue(compose.onAllNodes(hasTag("authkit.google")).fetchSemanticsNodes().isEmpty())

        compose.onNodeWithTag("authkit.email").performTextInput("a@b.com")
        compose.onNodeWithTag("authkit.password").performTextInput("password123")
        server.enqueue(ok("""{"code":"EMAIL_NOT_VERIFIED","message":"x"}""").setResponseCode(403))
        compose.onNodeWithTag("authkit.signInPassword").performClick()
        waitOrDump {
            compose.onAllNodes(hasTag("authkit.checkEmail")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText("Confirm your email: we sent a link to a@b.com. Then sign in.").assertExists()

        compose.onNodeWithTag("authkit.back").performClick()
        compose.onNodeWithTag("authkit.password").performTextInput("password123")
        server.enqueue(ok("""{"token":"s","user":$user}""").setHeader("set-auth-token", "s"))
        compose.onNodeWithTag("authkit.signInPassword").performClick()
        waitOrDump { client.state.value is AuthState.SignedIn }
    }

    @Test fun resetLinkShowsTheResetScreen() {
        val linkClient = AuthClient(
            AuthKitConfig(server.url("/").toString(), resetPasswordUrl = "https://app.example/auth/reset-password"),
            InMemorySessionStore()
        )
        val model = SignInModel(linkClient)
        compose.setContent {
            MaterialTheme {
                SignInScreen(linkClient, options = SignInOptions(methods = listOf("email-password")), model = model)
            }
        }
        runBlocking { model.handleLink("https://app.example/auth/reset-password?token=r1") }
        waitOrDump {
            compose.onAllNodes(hasTag("authkit.newPassword")).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithTag("authkit.newPassword").performTextInput("password123")
        compose.onNodeWithTag("authkit.confirmPassword").performTextInput("password123")
        server.enqueue(ok("""{"status":true}"""))
        compose.onNodeWithTag("authkit.savePassword").performClick()
        waitOrDump { compose.onAllNodes(hasTag("authkit.notice")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("Your password is changed. Sign in with it.").assertExists()
    }

    @Test fun accountScreenChangesThePassword() {
        server.enqueue(ok("""{"token":"s","user":$user}"""))
        runBlocking { client.verifyEmailCode("a@b.com", "123456") }
        server.enqueue(ok("""[{"id":"a1","providerId":"credential","accountId":"u1","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        compose.setContent { MaterialTheme { AccountScreen(client, methods = listOf("email-password")) } }
        waitOrDump {
            compose.onAllNodes(hasTag("authkit.changePassword")).fetchSemanticsNodes().isNotEmpty()
        }
        assertTrue(compose.onAllNodes(hasTag("authkit.account.email")).fetchSemanticsNodes().isEmpty())
        assertTrue(compose.onAllNodes(hasTag("authkit.addPasskey")).fetchSemanticsNodes().isEmpty())
        compose.onNodeWithTag("authkit.changePassword").performClick()
        compose.onNodeWithTag("authkit.currentPassword").performTextInput("password123")
        compose.onNodeWithTag("authkit.newPassword").performTextInput("password456")
        server.enqueue(ok("""{"token":"s2","user":$user}""").setHeader("set-auth-token", "s2.sig"))
        compose.onNodeWithTag("authkit.savePassword").performClick()
        waitOrDump { compose.onAllNodes(hasTag("authkit.notice")).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("Your password is changed.").assertExists()
    }

    /** waitUntil that, on timeout, logs what the server got and the screen showed (tag ScreensTest). */
    private fun waitOrDump(condition: () -> Boolean) {
        try {
            compose.waitUntil(TIMEOUT, condition)
        } catch (e: ComposeTimeoutException) {
            Log.e(LOG_TAG, "timed out; ${server.requestCount} requests, state ${client.state.value}")
            repeat(server.requestCount) {
                val r = server.takeRequest(1, TimeUnit.SECONDS) ?: return@repeat
                Log.e(LOG_TAG, "${r.method} ${r.path} ${r.body.readUtf8()}")
            }
            val roots = compose.onAllNodes(isRoot())
            roots.fetchSemanticsNodes().indices.forEach { roots[it].printToLog(LOG_TAG) }
            throw e
        }
    }

    private fun awaitTag(tag: String) =
        waitOrDump { compose.onAllNodes(hasTag(tag)).fetchSemanticsNodes().isNotEmpty() }

    private fun hasTag(tag: String) = androidx.compose.ui.test.hasTestTag(tag)

    private companion object {
        const val TIMEOUT = 20_000L
        const val LOG_TAG = "ScreensTest"
    }
}
