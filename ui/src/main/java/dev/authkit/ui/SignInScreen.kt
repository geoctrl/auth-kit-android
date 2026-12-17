package dev.authkit.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.authkit.core.AuthClient
import dev.authkit.core.google.GoogleSignIn
import dev.authkit.core.passkey.CredentialManagerPasskeys
import dev.authkit.core.redirect.CustomTabs
import kotlinx.coroutines.launch

/**
 * The sign-in screen: email code, plus whichever of Google, passkeys and redirect providers
 * [options] turns on. Colors and type come from the app's [MaterialTheme]; words from [strings].
 *
 * Signing in updates [AuthClient.state]; watch that to leave the screen. For redirect sign-in,
 * route the app link to [AuthClient.completeRedirectSignIn] (and errors to [SignInModel.showError]).
 *
 * The screen scrolls itself: give it bounded height (fill the screen, or `Modifier.weight(1f)`),
 * not a vertically scrolling parent.
 */
@Composable
public fun SignInScreen(
    client: AuthClient,
    modifier: Modifier = Modifier,
    options: SignInOptions = SignInOptions(),
    strings: AuthKitStrings = AuthKitStrings.Default,
    model: SignInModel = remember(client, strings) { SignInModel(client, strings) },
    header: @Composable () -> Unit = {
        Text(strings.signInTitle, style = MaterialTheme.typography.headlineMedium)
    }
) {
    val state by model.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        header()

        if (options.emailCode) {
            val sentTo = state.codeSentTo
            if (sentTo == null) {
                OutlinedTextField(
                    value = state.email,
                    onValueChange = model::onEmailChange,
                    label = { Text(strings.emailLabel) },
                    singleLine = true,
                    enabled = !state.busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { scope.launch { model.sendCode() } }),
                    modifier = Modifier.fillMaxWidth().testTag("authkit.email")
                )
                Button(
                    onClick = { scope.launch { model.sendCode() } },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.sendCode")
                ) { Text(strings.sendCode) }
            } else {
                Text(strings.codeTitle, style = MaterialTheme.typography.titleMedium)
                Text(strings.codeSentTo(sentTo), style = MaterialTheme.typography.bodyMedium)
                OutlinedTextField(
                    value = state.code,
                    onValueChange = model::onCodeChange,
                    label = { Text(strings.codeLabel) },
                    singleLine = true,
                    enabled = !state.busy,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.NumberPassword,
                        imeAction = ImeAction.Done
                    ),
                    keyboardActions = KeyboardActions(onDone = { scope.launch { model.verifyCode() } }),
                    modifier = Modifier.fillMaxWidth().testTag("authkit.code")
                )
                Button(
                    onClick = { scope.launch { model.verifyCode() } },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.verifyCode")
                ) { Text(strings.verifyCode) }
                Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                    TextButton(onClick = model::useDifferentEmail, enabled = !state.busy) {
                        Text(strings.useDifferentEmail)
                    }
                    TextButton(onClick = { scope.launch { model.sendCode() } }, enabled = !state.busy) {
                        Text(strings.resendCode)
                    }
                }
            }
        }

        val googleClientId = client.config.googleServerClientId
        val showGoogle = options.google && googleClientId != null
        val anyOther = showGoogle || options.passkeys || options.redirectProviders.isNotEmpty()
        if (options.emailCode && anyOther && state.codeSentTo == null) OrDivider(strings.or)

        if (state.codeSentTo == null) {
            if (showGoogle) {
                OutlinedButton(
                    onClick = {
                        val activity = context.findActivity() ?: return@OutlinedButton
                        scope.launch { model.signInWithGoogle { GoogleSignIn(googleClientId).idToken(activity) } }
                    },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.google")
                ) { Text(strings.continueWithGoogle) }
            }
            options.redirectProviders.forEach { provider ->
                OutlinedButton(
                    onClick = { model.startRedirect(provider)?.let { CustomTabs.open(context, it) } },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.redirect.$provider")
                ) {
                    Text(
                        if (provider ==
                            "apple"
                        ) {
                            strings.continueWithApple
                        } else {
                            strings.continueWithProvider(strings.providerName(provider))
                        }
                    )
                }
            }
            if (options.passkeys) {
                OutlinedButton(
                    onClick = {
                        val activity = context.findActivity() ?: return@OutlinedButton
                        scope.launch { model.signInWithPasskey(CredentialManagerPasskeys(activity)) }
                    },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth().testTag("authkit.passkey")
                ) { Text(strings.signInWithPasskey) }
            }
        }

        state.error?.let {
            Text(
                it,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier
                    .testTag("authkit.error")
                    .semantics { liveRegion = LiveRegionMode.Polite }
            )
        }
    }
}

@Composable
internal fun OrDivider(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        HorizontalDivider(modifier = Modifier.weight(1f))
        Text(text, modifier = Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.bodySmall)
        HorizontalDivider(modifier = Modifier.weight(1f))
    }
}

internal tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
