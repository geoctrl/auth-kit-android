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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SignInFlowsTest {
    private val server = MockWebServer().also { it.start() }
    private val client = AuthClient(
        AuthKitConfig(
            server.url("/").toString(),
            magicLinkUrl = "https://app.example/auth/magic-link",
            resetPasswordUrl = "https://app.example/auth/reset-password",
            verifyEmailUrl = "https://app.example/auth/verify-email"
        ),
        InMemorySessionStore()
    )
    private val model = SignInModel(client)
    private val strings = AuthKitStrings.Default

    @After fun tearDown() = server.shutdown()

    private fun path() = server.takeRequest(1, TimeUnit.SECONDS)!!.path

    @Test fun `methods come from the server, filtered by only`() = runTest {
        server.enqueue(ok("""{"methods":["email-password","magic-link","passkey","google"],"version":"0.1.4"}"""))
        model.loadMethods(SignInOptions(only = setOf("email-password", "magic-link", "google")))
        assertEquals(listOf("email-password", "magic-link", "google"), model.state.value.methods)
        assertEquals("/api/auth-kit/config", path())
    }

    @Test fun `app-given methods skip the server`() = runTest {
        model.loadMethods(SignInOptions(methods = listOf("email-otp")))
        assertEquals(listOf("email-otp"), model.state.value.methods)
        assertEquals(0, server.requestCount)
    }

    @Test fun `config failure shows an error and no methods`() = runTest {
        server.shutdown()
        model.loadMethods()
        assertNull(model.state.value.methods)
        assertEquals(strings.errorNetwork, model.state.value.error)
    }

    @Test fun `password sign in`() = runTest {
        model.onEmailChange("a@b.com")
        model.signInWithPassword()
        assertEquals(strings.errorPasswordRequired, model.state.value.error)
        model.onPasswordChange("password123")
        server.enqueue(ok("""{"token":"s","user":$USER}""").setHeader("set-auth-token", "s"))
        assertEquals("u1", model.signInWithPassword()?.id)
        assertEquals("/api/auth/sign-in/email", path())
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `wrong password and unverified email`() = runTest {
        model.onEmailChange("a@b.com")
        model.onPasswordChange("password123")
        server.enqueue(err(401, "INVALID_EMAIL_OR_PASSWORD"))
        model.signInWithPassword()
        assertEquals(strings.errorWrongCredentials, model.state.value.error)

        server.enqueue(err(403, "EMAIL_NOT_VERIFIED"))
        model.signInWithPassword()
        assertEquals(SignInStep.CheckEmail(EmailKind.Verify, "a@b.com"), model.state.value.step)
        assertNull(model.state.value.error)
        assertEquals("", model.state.value.password)

        server.enqueue(ok("""{"status":true}"""))
        model.resend()
        server.takeRequest(1, TimeUnit.SECONDS)
        server.takeRequest(1, TimeUnit.SECONDS)
        assertEquals("/api/auth/send-verification-email", path())
        assertEquals(strings.linkResent, model.state.value.notice)
    }

    @Test fun `sign up checks length locally, then asks to check email`() = runTest {
        model.goTo(SignInStep.SignUp)
        model.onNameChange("Ann")
        model.onEmailChange("a@b.com")
        model.onPasswordChange("short")
        model.signUp()
        assertEquals(strings.errorPasswordLength, model.state.value.error)
        assertEquals(0, server.requestCount)

        model.onPasswordChange("password123")
        server.enqueue(ok("""{"token":null,"user":$USER}"""))
        assertNull(model.signUp())
        assertEquals("/api/auth/sign-up/email", path())
        assertEquals(SignInStep.CheckEmail(EmailKind.Verify, "a@b.com"), model.state.value.step)
    }

    @Test fun `sign up refused by the gate shows the backend's words`() = runTest {
        model.onEmailChange("a@b.com")
        model.onPasswordChange("password123")
        server.enqueue(err(403, "SIGN_UP_NOT_ALLOWED", "Invite only."))
        model.signUp()
        assertEquals("Invite only.", model.state.value.error)
    }

    @Test fun `magic link goes to check your email`() = runTest {
        model.onEmailChange("a@b.com")
        server.enqueue(ok("""{"status":true}"""))
        model.sendMagicLink()
        assertEquals("/api/auth/sign-in/magic-link", path())
        assertEquals(SignInStep.CheckEmail(EmailKind.MagicLink, "a@b.com"), model.state.value.step)
    }

    @Test fun `forgot password, reset link, new password`() = runTest {
        model.goTo(SignInStep.ForgotPassword)
        model.onEmailChange("a@b.com")
        server.enqueue(ok("""{"status":true}"""))
        model.requestPasswordReset()
        assertEquals("/api/auth/request-password-reset", path())
        assertEquals(SignInStep.CheckEmail(EmailKind.Reset, "a@b.com"), model.state.value.step)

        model.handleLink("https://app.example/auth/reset-password?token=r1")
        assertEquals(SignInStep.ResetPassword("r1"), model.state.value.step)

        model.onNewPasswordChange("password123")
        model.onConfirmPasswordChange("password124")
        model.resetPassword()
        assertEquals(strings.errorPasswordsDiffer, model.state.value.error)

        model.onConfirmPasswordChange("password123")
        server.enqueue(ok("""{"status":true}"""))
        model.resetPassword()
        assertEquals("/api/auth/reset-password", path())
        assertEquals(SignInStep.Start, model.state.value.step)
        assertEquals(strings.passwordResetDone, model.state.value.notice)
    }

    @Test fun `used reset token`() = runTest {
        model.handleLink("https://app.example/auth/reset-password?token=r1")
        model.onNewPasswordChange("password123")
        model.onConfirmPasswordChange("password123")
        server.enqueue(err(400, "INVALID_TOKEN"))
        model.resetPassword()
        assertEquals(strings.errorLinkInvalid, model.state.value.error)
    }

    @Test fun `magic link and verify links through handleLink`() = runTest {
        server.enqueue(ok("""{"status":true,"user":null}"""))
        model.handleLink("https://app.example/auth/verify-email?token=v")
        assertEquals(strings.emailVerified, model.state.value.notice)

        server.enqueue(err(400, "INVALID_TOKEN"))
        assertNull(model.handleLink("https://app.example/auth/magic-link?token=old"))
        assertEquals(strings.errorLinkInvalid, model.state.value.error)

        server.enqueue(ok("""{"token":"s","user":$USER}""").setHeader("set-auth-token", "s"))
        model.handleLink("https://app.example/auth/magic-link?token=t")
        assertTrue(client.state.value is AuthState.SignedIn)
    }

    @Test fun `unknown links are ignored`() = runTest {
        assertNull(model.handleLink("https://app.example/elsewhere"))
        assertNull(model.state.value.error)
    }
}
