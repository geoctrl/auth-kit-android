package dev.authkit.ui

import dev.authkit.core.AuthClient
import dev.authkit.core.DeleteAccountResult
import dev.authkit.core.LinkedAccount
import dev.authkit.core.Passkey
import dev.authkit.core.SignInMethod
import dev.authkit.core.passkey.PasskeyAuthenticator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import okhttp3.HttpUrl

public data class AccountUiState(
    val accounts: List<LinkedAccount> = emptyList(),
    val passkeys: List<Passkey> = emptyList(),
    val loading: Boolean = false,
    val busy: Boolean = false,
    val confirmingDelete: Boolean = false,
    /** The server's sign-in methods; null until loaded (or if the server couldn't say). */
    val methods: List<String>? = null,
    /** The change-password form is open. */
    val changingPassword: Boolean = false,
    val currentPassword: String = "",
    val newPassword: String = "",
    val signOutOtherDevices: Boolean = true,
    val notice: String? = null,
    val error: String? = null
)

/** The account screen's state and actions: linked sign-ins, password, passkeys, sign out, delete. */
public class AccountModel(
    private val client: AuthClient,
    private val strings: AuthKitStrings = AuthKitStrings.Default
) {
    private val mutable = MutableStateFlow(AccountUiState())
    public val state: StateFlow<AccountUiState> = mutable.asStateFlow()

    public suspend fun load() {
        mutable.update { it.copy(loading = true, error = null) }
        try {
            val accounts = client.listAccounts()
            // Passkeys are optional on the server; their absence isn't an error here.
            val passkeys = runCatching { client.listPasskeys() }.getOrDefault(emptyList())
            mutable.update { it.copy(accounts = accounts, passkeys = passkeys, loading = false) }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            mutable.update { it.copy(loading = false, error = strings.messageFor(e)) }
        }
    }

    /** Which methods the server has on ([methods] if the app says), to decide what to show. */
    public suspend fun loadMethods(methods: List<String>? = null) {
        val loaded = methods ?: runCatching { client.fetchConfig().methods }.getOrNull()
        mutable.update { it.copy(methods = loaded) }
    }

    /** True when the user has a password (a `credential` account row). */
    public val hasPassword: Boolean get() = state.value.accounts.any { it.providerId == CREDENTIAL }

    /** True when [method] is on, or the methods aren't known (then the screen shows everything). */
    public fun isOn(method: String): Boolean = state.value.methods?.contains(method) ?: true

    public fun startChangePassword() {
        mutable.update {
            it.copy(changingPassword = true, currentPassword = "", newPassword = "", error = null, notice = null)
        }
    }

    public fun cancelChangePassword() {
        mutable.update { it.copy(changingPassword = false, currentPassword = "", newPassword = "", error = null) }
    }

    public fun onCurrentPasswordChange(value: String) {
        mutable.update { it.copy(currentPassword = value, error = null) }
    }

    public fun onNewPasswordChange(value: String) {
        mutable.update { it.copy(newPassword = value, error = null) }
    }

    public fun onSignOutOtherDevicesChange(value: Boolean) {
        mutable.update { it.copy(signOutOtherDevices = value) }
    }

    /**
     * Changes the password. Signing out other devices (the default) gives this device a new
     * session token, which the client keeps.
     */
    public suspend fun changePassword() {
        val s = state.value
        if (s.currentPassword.isEmpty()) {
            mutable.update { it.copy(error = strings.errorPasswordRequired) }
            return
        }
        if (s.newPassword.length !in PASSWORD_MIN..PASSWORD_MAX) {
            mutable.update { it.copy(error = strings.errorPasswordLength) }
            return
        }
        action { client.changePassword(s.currentPassword, s.newPassword, s.signOutOtherDevices) }?.let {
            mutable.update {
                it.copy(
                    changingPassword = false,
                    currentPassword = "",
                    newPassword = "",
                    notice = strings.passwordChanged
                )
            }
        }
    }

    /**
     * A linked method can go if the user keeps a way back in: another linked method, or an
     * emailed sign-in (email code or magic link) that the server has on. Server 0.1.1+ allows
     * unlinking the last provider. Needs a sign-in from the last day; otherwise the error asks
     * the user to sign in again.
     */
    public fun canUnlink(account: LinkedAccount): Boolean {
        val accounts = state.value.accounts
        if (account !in accounts) return false
        return accounts.size > 1 || isOn(SignInMethod.EMAIL_OTP) || isOn(SignInMethod.MAGIC_LINK)
    }

    public suspend fun unlink(account: LinkedAccount) {
        action { client.unlinkAccount(account.id) }?.let { load() }
    }

    /** Providers from [providers] not linked yet: the "Connect …" buttons. */
    public fun connectable(providers: List<String>): List<String> =
        providers.filter { p -> state.value.accounts.none { it.providerId == p } }

    /**
     * Starts linking a redirect provider (Apple on Android). Returns the URL to open in a Custom
     * Tab, or null after showing the error. The app link back goes to [completeLink].
     */
    public suspend fun startLink(provider: String): HttpUrl? = action { client.startRedirectLink(provider) }

    /** Finishes a link from the app link (route it here when `client.pendingRedirect()` is `Link`). */
    public suspend fun completeLink(url: String) {
        val before = state.value.accounts.map { it.providerId }.toSet()
        val accounts = action { client.completeRedirectLink(url) } ?: return
        val added = accounts.map { it.providerId }.firstOrNull { it !in before }
        mutable.update {
            it.copy(accounts = accounts, notice = added?.let { p -> strings.linked(strings.providerName(p)) })
        }
    }

    public suspend fun addPasskey(authenticator: PasskeyAuthenticator, name: String? = null) {
        action { client.registerPasskey(authenticator, name) }?.let { load() }
    }

    public suspend fun removePasskey(passkey: Passkey) {
        action { client.deletePasskey(passkey.id) }?.let { load() }
    }

    public suspend fun signOut() {
        client.signOut()
    }

    public fun askToDelete() {
        mutable.update { it.copy(confirmingDelete = true, error = null) }
    }

    public fun cancelDelete() {
        mutable.update { it.copy(confirmingDelete = false) }
    }

    public suspend fun confirmDelete() {
        mutable.update { it.copy(confirmingDelete = false) }
        when (action { client.deleteAccount() }) {
            DeleteAccountResult.ConfirmationEmailSent -> mutable.update {
                it.copy(notice = strings.deleteAccountEmailSent)
            }
            DeleteAccountResult.Deleted, null -> Unit
        }
    }

    private companion object {
        const val CREDENTIAL = "credential"
        const val PASSWORD_MIN = 8
        const val PASSWORD_MAX = 128
    }

    private suspend fun <T> action(block: suspend () -> T): T? {
        if (state.value.busy) return null
        mutable.update { it.copy(busy = true, error = null, notice = null) }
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
}
