package dev.authkit.sample

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitConfig
import dev.authkit.core.AuthState
import dev.authkit.core.RedirectKind
import dev.authkit.core.storage.KeystoreSessionStore
import dev.authkit.ui.AccountModel
import dev.authkit.ui.AccountScreen
import dev.authkit.ui.SignInModel
import dev.authkit.ui.SignInScreen
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/**
 * The sample and passkey spike harness. The sign-in screen shows what the server has on
 * (`/api/auth-kit/config`): password, magic link, email code, passkey, Google, Apple. Email links
 * open the app (see the manifest); the JWT card shows the backend token's claims.
 */
class MainActivity : ComponentActivity() {
    private val redirects = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        redirects.value = intent?.dataString
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) { Harness(redirects) }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        redirects.value = intent.dataString
    }
}

private fun clientFor(context: android.content.Context, settings: SampleSettings) = AuthClient(
    AuthKitConfig(
        authUrl = settings.authUrl,
        redirectUri = SampleSettings.REDIRECT_URI,
        googleServerClientId = settings.googleClientId.ifBlank { null },
        origin = settings.origin.ifBlank { null },
        magicLinkUrl = "${BuildConfig.LINK_BASE}/magic-link",
        resetPasswordUrl = "${BuildConfig.LINK_BASE}/reset-password",
        verifyEmailUrl = "${BuildConfig.LINK_BASE}/verify-email"
    ),
    KeystoreSessionStore(context)
)

@Composable
private fun Harness(redirects: MutableStateFlow<String?>) {
    val context = LocalContext.current
    var settings by remember { mutableStateOf(SampleSettings.load(context)) }
    val client = remember(settings) { clientFor(context, settings) }
    val signIn = remember(client) { SignInModel(client) }
    val account = remember(client) { AccountModel(client) }
    val state by client.state.collectAsStateWithLifecycle()
    val redirect by redirects.collectAsStateWithLifecycle()

    LaunchedEffect(client) { client.restore() }
    LaunchedEffect(client, redirect) {
        val url = redirect ?: return@LaunchedEffect
        redirects.value = null
        // A link finishing "Connect Apple" belongs to the account screen; everything else
        // (magic link, verify email, reset password, redirect sign-in) to the sign-in screen.
        if (client.isRedirect(url) && client.pendingRedirect() == RedirectKind.Link) {
            account.completeLink(url)
        } else {
            signIn.handleLink(url)
        }
    }

    // The auth-kit screens scroll themselves, so this column doesn't: they take the rest.
    Column(modifier = Modifier.safeDrawingPadding()) {
        ServerCard(settings) { updated ->
            updated.save(context)
            settings = updated
        }
        when (state) {
            AuthState.Unknown -> Text("Loading…", modifier = Modifier.padding(24.dp))
            AuthState.SignedOut -> SignInScreen(
                client,
                modifier = Modifier.weight(1f),
                model = signIn
            )
            is AuthState.SignedIn -> {
                JwtCard(client)
                AccountScreen(
                    client,
                    modifier = Modifier.weight(1f),
                    linkProviders = listOf("apple"),
                    model = account
                )
            }
        }
    }
}

@Composable
private fun ServerCard(settings: SampleSettings, onSave: (SampleSettings) -> Unit) {
    val context = LocalContext.current
    var editing by remember { mutableStateOf(false) }
    var authUrl by remember(settings) { mutableStateOf(settings.authUrl) }
    var origin by remember(settings) { mutableStateOf(settings.origin) }
    var google by remember(settings) { mutableStateOf(settings.googleClientId) }
    val identity = remember { SigningIdentity.of(context) }

    Card(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Server", style = MaterialTheme.typography.titleMedium)
            if (editing) {
                OutlinedTextField(authUrl, { authUrl = it.trim() }, label = { Text("Auth URL") }, singleLine = true)
                OutlinedTextField(origin, {
                    origin = it.trim()
                }, label = { Text("Origin override (optional)") }, singleLine = true)
                OutlinedTextField(google, {
                    google = it.trim()
                }, label = { Text("Google web client ID (optional)") }, singleLine = true)
                Button(onClick = {
                    editing = false
                    onSave(SampleSettings(authUrl, origin, google))
                }) { Text("Save") }
            } else {
                Text(settings.authUrl, fontFamily = FontFamily.Monospace)
                TextButton(onClick = { editing = true }) { Text("Change") }
            }
            Text("This build's passkey origin (add to PASSKEY_ORIGINS):", style = MaterialTheme.typography.bodySmall)
            SelectionContainer {
                Text(identity.apkKeyHash, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
            Text("assetlinks.json fingerprint for ${context.packageName}:", style = MaterialTheme.typography.bodySmall)
            SelectionContainer {
                Text(
                    identity.sha256Fingerprint,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun JwtCard(client: AuthClient) {
    val scope = rememberCoroutineScope()
    var claims by remember { mutableStateOf<String?>(null) }
    Card(modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Backend JWT", style = MaterialTheme.typography.titleMedium)
            Button(onClick = {
                scope.launch {
                    claims = runCatching { client.backendToken() }.fold(
                        { token -> token.claims.entries.joinToString("\n") { (k, v) -> "$k: $v" } },
                        { "Failed: ${it.message}" }
                    )
                }
            }) { Text("Get JWT claims") }
            claims?.let { SelectionContainer { Text(it, fontFamily = FontFamily.Monospace) } }
        }
    }
}
