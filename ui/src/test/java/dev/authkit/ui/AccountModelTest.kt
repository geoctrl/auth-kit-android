package dev.authkit.ui

import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthState
import dev.authkit.core.storage.InMemorySessionStore
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountModelTest {
    private val server = MockWebServer().also { it.start() }
    private val client = AuthClient(AuthKitConfig(server.url("/").toString()), InMemorySessionStore())
    private val model = AccountModel(client)
    private val google =
        """{"id":"a1","providerId":"google","accountId":"g1","userId":"u1","createdAt":"x","updatedAt":"x","scopes":[]}"""

    @After fun tearDown() = server.shutdown()

    private suspend fun signIn() {
        server.enqueue(ok("""{"token":"s","user":$USER}"""))
        client.verifyEmailCode("a@b.com", "123456")
        server.takeRequest(1, TimeUnit.SECONDS)
    }

    private fun drain() {
        while (server.takeRequest(100, TimeUnit.MILLISECONDS) != null) Unit
    }

    @Test fun `loads accounts and passkeys`() = runTest {
        signIn()
        server.enqueue(ok("[$google]"))
        server.enqueue(ok("""[{"id":"pk1","name":"Pixel"}]"""))
        model.load()
        assertEquals(1, model.state.value.accounts.size)
        assertEquals("Pixel", model.state.value.passkeys.single().name)
        assertTrue(model.canUnlink(model.state.value.accounts.single()))
    }

    @Test fun `email-only users have no accounts, and missing passkeys aren't an error`() = runTest {
        signIn()
        server.enqueue(ok("[]"))
        server.enqueue(err(404, "NOT_FOUND"))
        model.load()
        assertTrue(model.state.value.accounts.isEmpty())
        assertEquals(null, model.state.value.error)
    }

    @Test fun `unlink without a fresh session asks to sign in again`() = runTest {
        signIn()
        server.enqueue(ok("[$google]"))
        server.enqueue(ok("[]"))
        model.load()
        server.enqueue(err(403, "SESSION_NOT_FRESH"))
        model.unlink(model.state.value.accounts.single())
        assertEquals(AuthKitStrings().errorSignInAgain, model.state.value.error)
        assertFalse(model.state.value.busy)
    }

    @Test fun `unlink reloads`() = runTest {
        signIn()
        server.enqueue(ok("[$google]"))
        server.enqueue(ok("[]"))
        model.load()
        server.enqueue(ok("""{"status":true}"""))
        server.enqueue(ok("[]"))
        server.enqueue(ok("[]"))
        model.unlink(model.state.value.accounts.single())
        assertTrue(model.state.value.accounts.isEmpty())
    }

    @Test fun `delete asks first, then signs out`() = runTest {
        signIn()
        model.askToDelete()
        assertTrue(model.state.value.confirmingDelete)
        model.cancelDelete()
        assertFalse(model.state.value.confirmingDelete)
        model.askToDelete()
        server.enqueue(ok("""{"success":true}"""))
        model.confirmDelete()
        assertEquals(AuthState.SignedOut, client.state.value)
    }

    @Test fun `delete with a stale session asks to sign in again`() = runTest {
        signIn()
        server.enqueue(err(400, "SESSION_EXPIRED"))
        model.confirmDelete()
        assertEquals(AuthKitStrings().errorSignInAgain, model.state.value.error)
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `delete by email confirmation shows a notice`() = runTest {
        signIn()
        server.enqueue(ok("""{"success":true,"message":"Verification email sent"}"""))
        model.confirmDelete()
        assertEquals(AuthKitStrings().deleteAccountEmailSent, model.state.value.notice)
    }

    @Test fun `sign out`() = runTest {
        signIn()
        server.enqueue(ok("{}"))
        model.signOut()
        assertEquals(AuthState.SignedOut, client.state.value)
        drain()
    }

    @Test fun `connect buttons only for providers not linked yet`() = runTest {
        signIn()
        server.enqueue(ok("[$google]"))
        server.enqueue(ok("[]"))
        model.load()
        assertEquals(listOf("apple"), model.connectable(listOf("apple", "google")))
    }

    @Test fun `link round trip shows the new provider`() = runTest {
        val linking = AccountModel(redirectClient)
        server.enqueue(ok("""{"token":"s","user":$USER}"""))
        redirectClient.verifyEmailCode("a@b.com", "123456")
        server.enqueue(ok("""{"url":"${server.url("/api/auth-kit/native/link?code=c")}","expiresIn":180}"""))
        val url = linking.startLink("apple")
        assertEquals("/api/auth-kit/native/link", url?.encodedPath)

        server.enqueue(ok("""{"linked":true,"providerId":"apple"}"""))
        server.enqueue(ok("""[{"id":"a2","providerId":"apple","accountId":"x","userId":"u1","scopes":[]}]"""))
        linking.completeLink("authkit-dev://auth/callback?result=pending&ticket=t1")
        assertEquals(listOf("apple"), linking.state.value.accounts.map { it.providerId })
        assertEquals("Apple is connected.", linking.state.value.notice)
    }

    @Test fun `link errors map to the app's strings`() = runTest {
        val linking = AccountModel(redirectClient)
        server.enqueue(ok("""{"token":"s","user":$USER}"""))
        redirectClient.verifyEmailCode("a@b.com", "123456")
        val cases = mapOf(
            "unable_to_link_account" to AuthKitStrings.Default.errorLinkEmailUnverified,
            "account_already_linked_to_different_user" to AuthKitStrings.Default.errorLinkedElsewhere,
            "invalid_link_code" to AuthKitStrings.Default.errorLinkExpired,
            "session_expired" to AuthKitStrings.Default.errorSignInAgain
        )
        for ((code, message) in cases) {
            server.enqueue(ok("""{"url":"${server.url("/api/auth-kit/native/link?code=c")}"}"""))
            linking.startLink("apple")
            linking.completeLink("authkit-dev://auth/callback?error=$code")
            assertEquals(code, message, linking.state.value.error)
        }
    }

    @Test fun `change password checks locally, then keeps the new token`() = runTest {
        signIn()
        model.startChangePassword()
        model.changePassword()
        assertEquals(AuthKitStrings.Default.errorPasswordRequired, model.state.value.error)
        model.onCurrentPasswordChange("old-password")
        model.onNewPasswordChange("short")
        model.changePassword()
        assertEquals(AuthKitStrings.Default.errorPasswordLength, model.state.value.error)

        model.onNewPasswordChange("new-password")
        server.enqueue(err(400, "INVALID_PASSWORD"))
        model.changePassword()
        assertEquals(AuthKitStrings.Default.errorWrongPassword, model.state.value.error)
        drain()

        server.enqueue(ok("""{"token":"s2","user":$USER}""").setHeader("set-auth-token", "s2.sig"))
        model.changePassword()
        val req = server.takeRequest(1, java.util.concurrent.TimeUnit.SECONDS)!!
        assertTrue(req.body.readUtf8().contains("\"revokeOtherSessions\":true"))
        assertFalse(model.state.value.changingPassword)
        assertEquals(AuthKitStrings.Default.passwordChanged, model.state.value.notice)
        server.enqueue(ok("[]"))
        client.listAccounts()
        assertEquals(
            "Bearer s2.sig",
            server.takeRequest(1, java.util.concurrent.TimeUnit.SECONDS)!!.getHeader("Authorization")
        )
    }

    @Test fun `last method can only go when an emailed sign-in is on`() = runTest {
        signIn()
        server.enqueue(ok("""[{"id":"a1","providerId":"credential","accountId":"u1","userId":"u1","scopes":[]}]"""))
        server.enqueue(ok("[]"))
        model.load()
        drain()
        val password = model.state.value.accounts.single()
        assertTrue(model.hasPassword)
        assertTrue(model.canUnlink(password)) // methods unknown
        model.loadMethods(listOf("email-password", "google"))
        assertFalse(model.canUnlink(password))
        assertFalse(model.isOn("passkey"))
        model.loadMethods(listOf("email-password", "magic-link"))
        assertTrue(model.canUnlink(password))
    }

    private val redirectClient by lazy {
        AuthClient(
            AuthKitConfig(server.url("/").toString(), redirectUri = "authkit-dev://auth/callback"),
            InMemorySessionStore()
        )
    }
}
