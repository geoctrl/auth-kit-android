package dev.authkit.ui

import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitException
import dev.authkit.core.IncomingLink
import dev.authkit.core.SignInMethod
import dev.authkit.core.SignUpResult
import dev.authkit.core.User
import dev.authkit.core.google.GoogleIdToken
import dev.authkit.core.hasAuthCode
import dev.authkit.core.passkey.PasskeyAuthenticator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import okhttp3.HttpUrl

/**
 * What the sign-in screen offers.
 *
 * @property methods the methods to show ([SignInMethod] names, in order). Null asks the server
 *   (`GET /api/auth-kit/config`) and shows what it has on, which is the usual choice.
 * @property only drop server methods this app doesn't want on this screen, e.g. hide passkeys.
 */
public data class SignInOptions(val methods: List<String>? = null, val only: Set<String>? = null)

/** Which part of the sign-in flow the screen shows. */
public sealed interface SignInStep {
    /** Email (and password) with the method buttons. */
    public data object Start : SignInStep

    /** Creating a password account. */
    public data object SignUp : SignInStep

    /** Asking for a reset link. */
    public data object ForgotPassword : SignInStep

    /** Entering the emailed 6-digit code. */
    public data class EnterCode(val email: String) : SignInStep

    /** A link went out (or, for a verification, is needed); [kind] says which. */
    public data class CheckEmail(val kind: EmailKind, val email: String) : SignInStep

    /** Choosing a new password from a reset link. */
    public data class ResetPassword(val token: String) : SignInStep
}

public enum class EmailKind {
    MagicLink,

    /** After sign-up, or a sign-in refused with `EMAIL_NOT_VERIFIED`. */
    Verify,
    Reset
}

public data class SignInUiState(
    /** The methods to show; null while they load. */
    val methods: List<String>? = null,
    val step: SignInStep = SignInStep.Start,
    val email: String = "",
    val password: String = "",
    val name: String = "",
    val newPassword: String = "",
    val confirmPassword: String = "",
    val code: String = "",
    val busy: Boolean = false,
    val notice: String? = null,
    val error: String? = null
) {
    public fun has(method: String): Boolean = methods?.contains(method) == true

    /** The address the code went to, on the code step. */
    val codeSentTo: String? get() = (step as? SignInStep.EnterCode)?.email
}

/**
 * The sign-in screen's state and actions, apart from Compose so it's testable. Actions suspend
 * until done; on success [AuthClient.state] turns signed in, which is what the app watches.
 */
public class SignInModel(private val client: AuthClient, private val strings: AuthKitStrings = AuthKitStrings.Default) {
    private val mutable = MutableStateFlow(SignInUiState())
    public val state: StateFlow<SignInUiState> = mutable.asStateFlow()

    /** Sets the methods to show: [SignInOptions.methods], or the server's, filtered by [SignInOptions.only]. */
    public suspend fun loadMethods(options: SignInOptions = SignInOptions()) {
        val methods = options.methods ?: run { client.fetchConfig().methods } ?: return
        mutable.update { s -> s.copy(methods = methods.filter { options.only == null || it in options.only }) }
    }

    public fun onEmailChange(value: String) {
        mutable.update { it.copy(email = value, error = null) }
    }

    public fun onPasswordChange(value: String) {
        mutable.update { it.copy(password = value, error = null) }
    }

    public fun onNameChange(value: String) {
        mutable.update { it.copy(name = value, error = null) }
    }

    public fun onNewPasswordChange(value: String) {
        mutable.update { it.copy(newPassword = value, error = null) }
    }

    public fun onConfirmPasswordChange(value: String) {
        mutable.update { it.copy(confirmPassword = value, error = null) }
    }

    public fun onCodeChange(value: String) {
        mutable.update { it.copy(code = value.filter(Char::isDigit).take(CODE_LENGTH), error = null) }
    }

    /** Moves to [step] (sign up, forgot password, back to start), keeping the email. */
    public fun goTo(step: SignInStep) {
        mutable.update { it.copy(step = step, error = null, notice = null, password = "", code = "") }
    }

    /** Back from the code step to the email step. */
    public fun useDifferentEmail(): Unit = goTo(SignInStep.Start)

    // Email code

    public suspend fun sendCode() {
        val email = state.value.codeSentTo ?: validEmail() ?: return
        run { client.sendEmailCode(email) }?.let {
            mutable.update { it.copy(step = SignInStep.EnterCode(email), code = "") }
        }
    }

    public suspend fun verifyCode(): User? {
        val email = state.value.codeSentTo ?: return null
        val code = state.value.code
        if (code.length != CODE_LENGTH) {
            mutable.update { it.copy(error = strings.errorInvalidCode) }
            return null
        }
        return run { client.verifyEmailCode(email, code) }
    }

    // Email and password

    /** Signs in with the password. An unverified email moves to "check your email" with a resend. */
    public suspend fun signInWithPassword(): User? {
        val email = validEmail() ?: return null
        val password = state.value.password
        if (password.isEmpty()) {
            mutable.update { it.copy(error = strings.errorPasswordRequired) }
            return null
        }
        return run(
            onError = { e ->
                val unverified = e.hasAuthCode(AuthKitException.EMAIL_NOT_VERIFIED)
                if (unverified) {
                    mutable.update { it.copy(step = SignInStep.CheckEmail(EmailKind.Verify, email), password = "") }
                }
                unverified
            }
        ) { client.signInWithEmail(email, password) }
    }

    /** Creates the account; with verification on (the default), moves to "check your email". */
    public suspend fun signUp(): User? {
        val email = validEmail() ?: return null
        val password = state.value.password
        if (!validPassword(password)) return null
        return when (val result = run { client.signUpWithEmail(email, password, state.value.name) }) {
            is SignUpResult.SignedIn -> result.user
            SignUpResult.CheckEmail -> {
                mutable.update { it.copy(step = SignInStep.CheckEmail(EmailKind.Verify, email), password = "") }
                null
            }
            null -> null
        }
    }

    public suspend fun requestPasswordReset() {
        val email = validEmail() ?: return
        run { client.requestPasswordReset(email) }?.let {
            mutable.update { it.copy(step = SignInStep.CheckEmail(EmailKind.Reset, email)) }
        }
    }

    /** Sets the new password from a reset link, then back to sign in with a notice. */
    public suspend fun resetPassword() {
        val token = (state.value.step as? SignInStep.ResetPassword)?.token ?: return
        val password = state.value.newPassword
        if (!validPassword(password)) return
        if (password != state.value.confirmPassword) {
            mutable.update { it.copy(error = strings.errorPasswordsDiffer) }
            return
        }
        run { client.resetPassword(token, password) }?.let {
            mutable.update {
                it.copy(
                    step = SignInStep.Start,
                    newPassword = "",
                    confirmPassword = "",
                    notice = strings.passwordResetDone
                )
            }
        }
    }

    // Magic link

    public suspend fun sendMagicLink() {
        val email = validEmail() ?: return
        run { client.sendMagicLink(email) }?.let {
            mutable.update { it.copy(step = SignInStep.CheckEmail(EmailKind.MagicLink, email)) }
        }
    }

    /** "Send it again" on the check-your-email step. */
    public suspend fun resend() {
        val step = state.value.step as? SignInStep.CheckEmail ?: return
        run {
            when (step.kind) {
                EmailKind.MagicLink -> client.sendMagicLink(step.email)
                EmailKind.Verify -> client.resendVerificationEmail(step.email)
                EmailKind.Reset -> client.requestPasswordReset(step.email)
            }
        }?.let { mutable.update { it.copy(notice = strings.linkResent) } }
    }

    // Other methods

    /** [idToken] shows Google's sheet, e.g. `{ GoogleSignIn(id).idToken(activity) }`. */
    public suspend fun signInWithGoogle(idToken: suspend () -> GoogleIdToken): User? = run {
        val token = idToken()
        client.signInWithIdToken("google", token.idToken, token.nonce)
    }

    public suspend fun signInWithPasskey(authenticator: PasskeyAuthenticator): User? =
        run { client.signInWithPasskey(authenticator) }

    /** The URL to open in a Custom Tab; the app link back goes to [handleLink]. */
    public fun startRedirect(provider: String): HttpUrl? = runCatching { client.startRedirectSignIn(provider) }
        .onFailure { e -> mutable.update { it.copy(error = strings.messageFor(e)) } }
        .getOrNull()

    // App links

    /**
     * Hands an incoming app link to [AuthClient.handle] and shows the outcome: signed in (the
     * client's state changes), "email verified", the reset-password step, or the error. Returns
     * what happened, or null if the link wasn't the client's or failed.
     */
    public suspend fun handleLink(url: String): IncomingLink? {
        val result = run { client.handle(url) } ?: return null
        when (result) {
            IncomingLink.EmailVerified -> mutable.update {
                it.copy(step = SignInStep.Start, notice = strings.emailVerified)
            }
            is IncomingLink.ResetPassword -> mutable.update {
                it.copy(step = SignInStep.ResetPassword(result.token), newPassword = "", confirmPassword = "")
            }
            is IncomingLink.SignedIn, is IncomingLink.Linked -> mutable.update { it.copy(step = SignInStep.Start) }
        }
        return result
    }

    /** Shows the error from a flow the app ran itself. */
    public fun showError(error: Throwable) {
        mutable.update { it.copy(error = strings.messageFor(error), busy = false) }
    }

    private fun validEmail(): String? {
        val email = state.value.email.trim()
        if (EMAIL.matches(email)) return email
        mutable.update { it.copy(error = strings.errorInvalidEmail) }
        return null
    }

    private fun validPassword(password: String): Boolean {
        if (password.length in PASSWORD_MIN..PASSWORD_MAX) return true
        mutable.update { it.copy(error = strings.errorPasswordLength) }
        return false
    }

    /** Runs [block] with busy set; on failure [onError] may handle it, else the message shows. */
    private suspend fun <T> run(onError: (Exception) -> Boolean = { false }, block: suspend () -> T): T? {
        if (state.value.busy) return null
        mutable.update { it.copy(busy = true, error = null, notice = null) }
        return try {
            block().also { mutable.update { it.copy(busy = false) } }
        } catch (e: kotlinx.coroutines.CancellationException) {
            mutable.update { it.copy(busy = false) }
            throw e
        } catch (e: Exception) {
            mutable.update { it.copy(busy = false) }
            if (!onError(e)) mutable.update { it.copy(error = strings.messageFor(e)) }
            null
        }
    }

    private companion object {
        const val CODE_LENGTH = 6
        const val PASSWORD_MIN = 8
        const val PASSWORD_MAX = 128
        val EMAIL = Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")
    }
}

/** True when [methods] includes an email-based method, so the screen needs an email field. */
internal fun List<String>.needsEmail(): Boolean =
    any { it == SignInMethod.EMAIL_PASSWORD || it == SignInMethod.EMAIL_OTP || it == SignInMethod.MAGIC_LINK }
