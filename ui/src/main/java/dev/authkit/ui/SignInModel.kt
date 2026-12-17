package dev.authkit.ui

import dev.authkit.core.AuthClient
import dev.authkit.core.User
import dev.authkit.core.google.GoogleIdToken
import dev.authkit.core.passkey.PasskeyAuthenticator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import okhttp3.HttpUrl

/** What the sign-in screen offers. Each needs its server side configured too. */
public data class SignInOptions(
    val emailCode: Boolean = true,
    val google: Boolean = false,
    val passkeys: Boolean = false,
    /** Providers signed in through the browser, e.g. `apple`. Needs `AuthKitConfig.redirectUri`. */
    val redirectProviders: List<String> = emptyList()
)

public data class SignInUiState(
    val email: String = "",
    val code: String = "",
    /** Null while entering the email; the address the code went to after. */
    val codeSentTo: String? = null,
    val busy: Boolean = false,
    val error: String? = null
)

/**
 * The sign-in screen's state and actions, apart from Compose so it's testable. Actions suspend
 * until done; on success [AuthClient.state] turns signed in, which is what the app watches.
 */
public class SignInModel(private val client: AuthClient, private val strings: AuthKitStrings = AuthKitStrings.Default) {
    private val mutable = MutableStateFlow(SignInUiState())
    public val state: StateFlow<SignInUiState> = mutable.asStateFlow()

    public fun onEmailChange(value: String) {
        mutable.update { it.copy(email = value, error = null) }
    }

    public fun onCodeChange(value: String) {
        mutable.update { it.copy(code = value.filter(Char::isDigit).take(CODE_LENGTH), error = null) }
    }

    /** Back from the code step to the email step. */
    public fun useDifferentEmail() {
        mutable.update { it.copy(codeSentTo = null, code = "", error = null) }
    }

    public suspend fun sendCode() {
        val email = state.value.codeSentTo ?: state.value.email.trim()
        if (!EMAIL.matches(email)) {
            mutable.update { it.copy(error = strings.errorInvalidEmail) }
            return
        }
        run { client.sendEmailCode(email) }?.let {
            mutable.update { it.copy(codeSentTo = email, code = "") }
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

    /** [idToken] shows Google's sheet, e.g. `{ GoogleSignIn(id).idToken(activity) }`. */
    public suspend fun signInWithGoogle(idToken: suspend () -> GoogleIdToken): User? = run {
        val token = idToken()
        client.signInWithIdToken("google", token.idToken, token.nonce)
    }

    public suspend fun signInWithPasskey(authenticator: PasskeyAuthenticator): User? =
        run { client.signInWithPasskey(authenticator) }

    /** The URL to open in a Custom Tab; the app link back goes to [AuthClient.completeRedirectSignIn]. */
    public fun startRedirect(provider: String): HttpUrl? = runCatching { client.startRedirectSignIn(provider) }
        .onFailure { e -> mutable.update { it.copy(error = strings.messageFor(e)) } }
        .getOrNull()

    /** Shows the error from finishing a redirect sign-in that the app ran. */
    public fun showError(error: Throwable) {
        mutable.update { it.copy(error = strings.messageFor(error), busy = false) }
    }

    private suspend fun <T> run(block: suspend () -> T): T? {
        if (state.value.busy) return null
        mutable.update { it.copy(busy = true, error = null) }
        return try {
            block().also { mutable.update { it.copy(busy = false) } }
        } catch (e: kotlinx.coroutines.CancellationException) {
            mutable.update { it.copy(busy = false) }
            throw e
        } catch (e: Exception) {
            mutable.update { it.copy(busy = false, error = strings.messageFor(e)) }
            null
        }
    }

    private companion object {
        const val CODE_LENGTH = 6
        val EMAIL = Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")
    }
}
