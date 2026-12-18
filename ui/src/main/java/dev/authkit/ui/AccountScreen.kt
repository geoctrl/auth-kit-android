package dev.authkit.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.authkit.core.AuthClient
import dev.authkit.core.SignInMethod
import dev.authkit.core.passkey.CredentialManagerPasskeys
import dev.authkit.core.redirect.CustomTabs
import kotlinx.coroutines.launch

/**
 * The account screen: who's signed in, linked sign-in methods, change password (for users with
 * one), passkeys (when the server has them on), sign out and delete
 * account (required in-app by the App Store; Play expects it too).
 *
 * The screen scrolls itself: give it bounded height, not a vertically scrolling parent.
 * For [linkProviders], route the app link back to [AccountModel.completeLink] on the same [model]
 * (when `client.pendingRedirect()` is `RedirectKind.Link`).
 */
@Composable
public fun AccountScreen(
    client: AuthClient,
    modifier: Modifier = Modifier,
    strings: AuthKitStrings = AuthKitStrings.Default,
    showPasskeys: Boolean = true,
    /**
     * Redirect providers the user can connect, e.g. `listOf("apple")`. Needs `AuthKitConfig.redirectUri`.
     * Only those the server has on are shown.
     */
    linkProviders: List<String> = emptyList(),
    /** The server's methods, if the app already has them; null fetches `GET /api/auth-kit/config`. */
    methods: List<String>? = null,
    model: AccountModel = remember(client, strings) { AccountModel(client, strings) }
) {
    val state by model.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    LaunchedEffect(model, methods) {
        model.loadMethods(methods)
        model.load()
    }

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.accountTitle, style = MaterialTheme.typography.headlineMedium)
        client.currentUser?.let { Text(strings.signedInAs(it.email), style = MaterialTheme.typography.bodyMedium) }

        Text(strings.signInMethods, style = MaterialTheme.typography.titleMedium)
        // Emailed sign-ins have no account row: listed so the user sees a way back in.
        if (model.isOn(SignInMethod.EMAIL_OTP)) {
            ItemRow(label = strings.emailCodeMethod, action = null, enabled = false, tag = "authkit.account.email") {}
        }
        if (model.isOn(SignInMethod.MAGIC_LINK) && state.methods != null) {
            ItemRow(
                label = strings.magicLinkMethod,
                action = null,
                enabled = false,
                tag = "authkit.account.magicLink"
            ) {
            }
        }
        state.accounts.forEach { account ->
            ItemRow(
                label = strings.providerName(account.providerId),
                action = strings.remove.takeIf { model.canUnlink(account) },
                enabled = !state.busy,
                tag = "authkit.account.${account.providerId}"
            ) { scope.launch { model.unlink(account) } }
        }

        model.connectable(linkProviders.filter(model::isOn)).forEach { provider ->
            OutlinedButton(
                onClick = { scope.launch { model.startLink(provider)?.let { CustomTabs.open(context, it) } } },
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth().testTag("authkit.connect.$provider")
            ) { Text(strings.connectProvider(strings.providerName(provider))) }
        }

        if (model.hasPassword) {
            if (state.changingPassword) {
                Text(strings.changePassword, style = MaterialTheme.typography.titleMedium)
                PasswordField(
                    state.currentPassword,
                    model::onCurrentPasswordChange,
                    strings.currentPasswordLabel,
                    state.busy,
                    "authkit.currentPassword"
                )
                PasswordField(
                    state.newPassword,
                    model::onNewPasswordChange,
                    strings.newPasswordLabel,
                    state.busy,
                    "authkit.newPassword",
                    onDone = { scope.launch { model.changePassword() } }
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = state.signOutOtherDevices,
                        onCheckedChange = model::onSignOutOtherDevicesChange,
                        enabled = !state.busy,
                        modifier = Modifier.testTag("authkit.signOutOthers")
                    )
                    Text(strings.signOutOtherDevices, style = MaterialTheme.typography.bodyMedium)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { scope.launch { model.changePassword() } },
                        enabled = !state.busy,
                        modifier = Modifier.testTag("authkit.savePassword")
                    ) { Text(strings.savePassword) }
                    TextButton(onClick = model::cancelChangePassword, enabled = !state.busy) { Text(strings.cancel) }
                }
            } else {
                OutlinedButton(
                    onClick = model::startChangePassword,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.changePassword")
                ) { Text(strings.changePassword) }
            }
        }

        if (showPasskeys && model.isOn(SignInMethod.PASSKEY)) {
            Text(strings.passkeys, style = MaterialTheme.typography.titleMedium)
            state.passkeys.forEach { passkey ->
                ItemRow(
                    label = passkey.name ?: strings.unnamedPasskey,
                    action = strings.remove,
                    enabled = !state.busy,
                    tag = "authkit.passkey.${passkey.id}"
                ) { scope.launch { model.removePasskey(passkey) } }
            }
            OutlinedButton(
                onClick = {
                    val activity = context.findActivity() ?: return@OutlinedButton
                    scope.launch { model.addPasskey(CredentialManagerPasskeys(activity)) }
                },
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth().testTag("authkit.addPasskey")
            ) { Text(strings.addPasskey) }
        }

        state.notice?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("authkit.notice"))
        }
        state.error?.let {
            Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.testTag("authkit.error"))
        }

        OutlinedButton(
            onClick = { scope.launch { model.signOut() } },
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.signOut")
        ) { Text(strings.signOut) }
        TextButton(
            onClick = model::askToDelete,
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.deleteAccount")
        ) { Text(strings.deleteAccount, color = MaterialTheme.colorScheme.error) }
    }

    if (state.confirmingDelete) {
        AlertDialog(
            onDismissRequest = model::cancelDelete,
            title = { Text(strings.deleteAccountConfirmTitle) },
            text = { Text(strings.deleteAccountConfirmBody) },
            confirmButton = {
                TextButton(
                    onClick = { scope.launch { model.confirmDelete() } },
                    modifier = Modifier.testTag("authkit.confirmDelete")
                ) { Text(strings.deleteAccountConfirm, color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = model::cancelDelete) { Text(strings.cancel) } }
        )
    }
}

@Composable
private fun ItemRow(label: String, action: String?, enabled: Boolean, tag: String, onAction: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier.fillMaxWidth().testTag(tag)
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        if (action != null) TextButton(onClick = onAction, enabled = enabled) { Text(action) }
    }
}
