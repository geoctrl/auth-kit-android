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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.authkit.core.AuthClient
import dev.authkit.core.SignInMethod
import dev.authkit.core.google.GoogleSignIn
import dev.authkit.core.passkey.CredentialManagerPasskeys
import dev.authkit.core.redirect.CustomTabs
import kotlinx.coroutines.launch

/**
 * The sign-in screen. It shows the methods the server has on (`GET /api/auth-kit/config`), or
 * [SignInOptions.methods]: email and password (with sign up and forgot password), magic link,
 * email code, passkey, Google and Apple. Colors and type come from the app's [MaterialTheme];
 * words from [strings].
 *
 * Signing in updates [AuthClient.state]; watch that to leave the screen. Route incoming app links
 * (magic link, verify email, reset password, redirect sign-in) to [SignInModel.handleLink] on the
 * same [model]; a reset link shows [ResetPasswordScreen] here.
 *
 * Google needs `AuthKitConfig.googleServerClientId`, Apple `AuthKitConfig.redirectUri`.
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
    LaunchedEffect(model, options) { model.loadMethods(options) }

    Column(
        modifier = modifier
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        when (val step = state.step) {
            SignInStep.Start -> {
                header()
                StartStep(client, model, state, strings)
            }
            SignInStep.SignUp -> SignUpStep(model, state, strings)
            SignInStep.ForgotPassword -> ForgotPasswordStep(model, state, strings)
            is SignInStep.EnterCode -> CodeStep(model, state, strings, step.email)
            is SignInStep.CheckEmail -> CheckEmailStep(model, state, strings, step)
            is SignInStep.ResetPassword -> ResetPasswordScreen(model, strings = strings)
        }
        Messages(state)
    }
}

/**
 * Choosing a new password from a reset link. [SignInScreen] shows it on its own after
 * [SignInModel.handleLink] gets a reset link; use it directly to put it on a screen of your own.
 */
@Composable
public fun ResetPasswordScreen(
    model: SignInModel,
    modifier: Modifier = Modifier,
    strings: AuthKitStrings = AuthKitStrings.Default
) {
    val state by model.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(strings.resetPasswordTitle, style = MaterialTheme.typography.headlineMedium)
        PasswordField(
            state.newPassword,
            model::onNewPasswordChange,
            strings.newPasswordLabel,
            state.busy,
            "authkit.newPassword"
        )
        PasswordField(
            state.confirmPassword,
            model::onConfirmPasswordChange,
            strings.confirmPasswordLabel,
            state.busy,
            "authkit.confirmPassword",
            onDone = { scope.launch { model.resetPassword() } }
        )
        Button(
            onClick = { scope.launch { model.resetPassword() } },
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.savePassword")
        ) { Text(strings.savePassword) }
        TextButton(onClick = { model.goTo(SignInStep.Start) }, enabled = !state.busy) { Text(strings.backToSignIn) }
    }
}

@Composable
private fun StartStep(client: AuthClient, model: SignInModel, state: SignInUiState, strings: AuthKitStrings) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val methods = state.methods
    if (methods == null) {
        if (state.error == null) CircularProgressIndicator(modifier = Modifier.testTag("authkit.loading"))
        return
    }
    val password = SignInMethod.EMAIL_PASSWORD in methods
    val magicLink = SignInMethod.MAGIC_LINK in methods
    val code = SignInMethod.EMAIL_OTP in methods

    if (methods.needsEmail()) EmailField(model, state, strings, if (password) ImeAction.Next else ImeAction.Send)
    if (password) {
        PasswordField(
            state.password,
            model::onPasswordChange,
            strings.passwordLabel,
            state.busy,
            "authkit.password",
            onDone = { scope.launch { model.signInWithPassword() } }
        )
        Button(
            onClick = { scope.launch { model.signInWithPassword() } },
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.signInPassword")
        ) { Text(strings.signInWithPassword) }
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            TextButton(
                onClick = { model.goTo(SignInStep.ForgotPassword) },
                enabled = !state.busy,
                modifier = Modifier.testTag("authkit.forgotPassword")
            ) { Text(strings.forgotPassword) }
            TextButton(
                onClick = { model.goTo(SignInStep.SignUp) },
                enabled = !state.busy,
                modifier = Modifier.testTag("authkit.goSignUp")
            ) { Text(strings.noAccount) }
        }
    }
    // Without a password field, the first emailed method is the main button.
    @Composable
    fun EmailButton(text: String, tag: String, primary: Boolean, onClick: () -> Unit) {
        val m = Modifier.fillMaxWidth().testTag(tag)
        if (primary) {
            Button(onClick, m, enabled = !state.busy) {
                Text(text)
            }
        } else {
            OutlinedButton(onClick, m, enabled = !state.busy) { Text(text) }
        }
    }
    if (magicLink) {
        EmailButton(strings.sendMagicLink, "authkit.sendMagicLink", primary = !password) {
            scope.launch { model.sendMagicLink() }
        }
    }
    if (code) {
        EmailButton(strings.sendCode, "authkit.sendCode", primary = !password && !magicLink) {
            scope.launch { model.sendCode() }
        }
    }

    val googleClientId = client.config.googleServerClientId
    val showGoogle = SignInMethod.GOOGLE in methods && googleClientId != null
    val showApple = SignInMethod.APPLE in methods && client.config.redirectUri != null
    val showPasskey = SignInMethod.PASSKEY in methods
    if (methods.needsEmail() && (showGoogle || showApple || showPasskey)) OrDivider(strings.or)

    if (showGoogle) {
        OutlinedButton(
            onClick = {
                val activity = context.findActivity() ?: return@OutlinedButton
                scope.launch { model.signInWithGoogle { GoogleSignIn(googleClientId!!).idToken(activity) } }
            },
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.google")
        ) { Text(strings.continueWithGoogle) }
    }
    if (showApple) {
        OutlinedButton(
            onClick = { model.startRedirect("apple")?.let { CustomTabs.open(context, it) } },
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth().testTag("authkit.redirect.apple")
        ) { Text(strings.continueWithApple) }
    }
    if (showPasskey) {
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

@Composable
private fun SignUpStep(model: SignInModel, state: SignInUiState, strings: AuthKitStrings) {
    val scope = rememberCoroutineScope()
    Text(strings.signUpTitle, style = MaterialTheme.typography.headlineMedium)
    OutlinedTextField(
        value = state.name,
        onValueChange = model::onNameChange,
        label = { Text(strings.nameLabel) },
        singleLine = true,
        enabled = !state.busy,
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
        modifier = Modifier.fillMaxWidth().testTag("authkit.name")
    )
    EmailField(model, state, strings, ImeAction.Next)
    PasswordField(
        state.password,
        model::onPasswordChange,
        strings.passwordLabel,
        state.busy,
        "authkit.password",
        onDone = { scope.launch { model.signUp() } }
    )
    Button(
        onClick = { scope.launch { model.signUp() } },
        enabled = !state.busy,
        modifier = Modifier.fillMaxWidth().testTag("authkit.signUp")
    ) { Text(strings.signUp) }
    TextButton(onClick = { model.goTo(SignInStep.Start) }, enabled = !state.busy) { Text(strings.haveAccount) }
}

@Composable
private fun ForgotPasswordStep(model: SignInModel, state: SignInUiState, strings: AuthKitStrings) {
    val scope = rememberCoroutineScope()
    Text(strings.forgotPasswordTitle, style = MaterialTheme.typography.headlineMedium)
    Text(strings.forgotPasswordBody, style = MaterialTheme.typography.bodyMedium)
    EmailField(model, state, strings, ImeAction.Send) { scope.launch { model.requestPasswordReset() } }
    Button(
        onClick = { scope.launch { model.requestPasswordReset() } },
        enabled = !state.busy,
        modifier = Modifier.fillMaxWidth().testTag("authkit.sendReset")
    ) { Text(strings.sendResetLink) }
    TextButton(onClick = { model.goTo(SignInStep.Start) }, enabled = !state.busy) { Text(strings.backToSignIn) }
}

@Composable
private fun CodeStep(model: SignInModel, state: SignInUiState, strings: AuthKitStrings, email: String) {
    val scope = rememberCoroutineScope()
    Text(strings.codeTitle, style = MaterialTheme.typography.headlineMedium)
    Text(strings.codeSentTo(email), style = MaterialTheme.typography.bodyMedium)
    OutlinedTextField(
        value = state.code,
        onValueChange = model::onCodeChange,
        label = { Text(strings.codeLabel) },
        singleLine = true,
        enabled = !state.busy,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { scope.launch { model.verifyCode() } }),
        modifier = Modifier.fillMaxWidth().testTag("authkit.code")
    )
    Button(
        onClick = { scope.launch { model.verifyCode() } },
        enabled = !state.busy,
        modifier = Modifier.fillMaxWidth().testTag("authkit.verifyCode")
    ) { Text(strings.verifyCode) }
    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
        TextButton(onClick = model::useDifferentEmail, enabled = !state.busy) { Text(strings.useDifferentEmail) }
        TextButton(onClick = { scope.launch { model.sendCode() } }, enabled = !state.busy) { Text(strings.resendCode) }
    }
}

@Composable
private fun CheckEmailStep(
    model: SignInModel,
    state: SignInUiState,
    strings: AuthKitStrings,
    step: SignInStep.CheckEmail
) {
    val scope = rememberCoroutineScope()
    Text(strings.codeTitle, style = MaterialTheme.typography.headlineMedium)
    Text(
        when (step.kind) {
            EmailKind.MagicLink -> strings.magicLinkSentTo(step.email)
            EmailKind.Verify -> strings.verifyLinkSentTo(step.email)
            EmailKind.Reset -> strings.resetLinkSentTo(step.email)
        },
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.testTag("authkit.checkEmail")
    )
    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
        TextButton(
            onClick = { model.goTo(SignInStep.Start) },
            enabled = !state.busy,
            modifier = Modifier.testTag("authkit.back")
        ) { Text(strings.backToSignIn) }
        TextButton(
            onClick = { scope.launch { model.resend() } },
            enabled = !state.busy,
            modifier = Modifier.testTag("authkit.resend")
        ) { Text(strings.resendLink) }
    }
}

@Composable
private fun EmailField(
    model: SignInModel,
    state: SignInUiState,
    strings: AuthKitStrings,
    imeAction: ImeAction,
    onSend: () -> Unit = {}
) {
    OutlinedTextField(
        value = state.email,
        onValueChange = model::onEmailChange,
        label = { Text(strings.emailLabel) },
        singleLine = true,
        enabled = !state.busy,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = imeAction),
        keyboardActions = KeyboardActions(onSend = { onSend() }),
        modifier = Modifier.fillMaxWidth().testTag("authkit.email")
    )
}

@Composable
internal fun PasswordField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    busy: Boolean,
    tag: String,
    onDone: (() -> Unit)? = null
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        enabled = !busy,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            imeAction = if (onDone != null) ImeAction.Done else ImeAction.Next
        ),
        keyboardActions = KeyboardActions(onDone = { onDone?.invoke() }),
        modifier = Modifier.fillMaxWidth().testTag(tag)
    )
}

@Composable
private fun Messages(state: SignInUiState) {
    state.notice?.let {
        Text(
            it,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.testTag("authkit.notice").semantics { liveRegion = LiveRegionMode.Polite }
        )
    }
    state.error?.let {
        Text(
            it,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.testTag("authkit.error").semantics { liveRegion = LiveRegionMode.Polite }
        )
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
