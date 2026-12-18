# auth-kit Android client

Kotlin library for Android apps that sign in through an [auth-kit server](https://github.com/geoctrl/auth-kit-server) (Better Auth). The client contract is [docs/contract.md](https://github.com/geoctrl/auth-kit-server/blob/main/docs/contract.md) in the server repo.

- **`core`**: the API client. Email and password (sign up, verify, reset, change), magic links, email codes, Google (Credential Manager), passkeys (Credential Manager), redirect sign-in (Apple and others, via Custom Tab + one-time token), linked sign-ins, sign out, delete account. The session token is AES-GCM encrypted with an Android Keystore key. Session state is a `StateFlow`. JWTs for your backend are cached and refreshed, and an OkHttp interceptor attaches them.
- **`ui`** (optional): Compose sign-in, reset-password and account screens, showing the methods the server has on. Strings come from your app; colors and type from your `MaterialTheme`.
- **`sample`**: the passkey spike harness. Not published.

**Supported server versions:** `>=0.1.4 <0.2.0` (`AuthKitConfig.SUPPORTED_SERVER`). 0.1.4 added per-method switches (every method is off unless the server turns it on), `GET /api/auth-kit/config`, email and password, and magic links. Tests run against `ghcr.io/geoctrl/auth-kit-server:0.1.4`.
**Requires:** minSdk 28, Java 17.

## Add the dependency

From [JitPack](https://jitpack.io/#geoctrl/auth-kit-android), built from this repo's git tags. No credentials needed:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://jitpack.io")
    }
}

// app/build.gradle.kts
dependencies {
    implementation("com.github.geoctrl.auth-kit-android:core:v0.2.0")
    implementation("com.github.geoctrl.auth-kit-android:ui:v0.2.0") // optional
}
```

While changing an app and this library together, use a composite build instead: in the app's `settings.gradle.kts`, add `includeBuild("../auth-kit-android")` (your checkout of this repo). Gradle then substitutes `com.github.geoctrl.auth-kit-android:core` and `:ui` with the local modules.

The Kotlin packages are `dev.authkit.core` and `dev.authkit.ui`.

## Configure

```kotlin
val auth = AuthClient(
    AuthKitConfig(
        authUrl = "https://auth.fullplate.app",
        redirectUri = "https://fullplate.app/auth/callback", // for redirect sign-in; in the server's NATIVE_REDIRECT_URLS
        googleServerClientId = "<web client id>.apps.googleusercontent.com", // first of GOOGLE_CLIENT_IDS
        // The server's MAGIC_LINK_URL, RESET_PASSWORD_URL, VERIFY_EMAIL_URL: App Links into this app.
        magicLinkUrl = "https://fullplate.app/auth/magic-link",
        resetPasswordUrl = "https://fullplate.app/auth/reset-password",
        verifyEmailUrl = "https://fullplate.app/auth/verify-email",
    ),
    KeystoreSessionStore(applicationContext),
)
```

Make one `AuthClient` per app and keep it in your DI container or `Application`. Call `auth.restore()` once at launch.

`AuthKitConfig(origin = …)`: the `Origin` sent on passkey verify calls. It defaults to `authUrl`'s origin. Set it when the app reaches the server under another name than its `BETTER_AUTH_URL` (the emulator's `10.0.2.2`, a proxy).

### What the app supplies
- **Passkeys:** `https://<rpID>/.well-known/assetlinks.json` lists your package with `delegate_permission/common.get_login_creds` and the SHA-256 fingerprints of every signing key (debug, upload/release, Play App Signing). Serve it on the rpID domain itself: status 200, `application/json`, **no redirect**. Android's check doesn't follow redirects. Each key's `android:apk-key-hash:` origin goes into the server's `PASSKEY_ORIGINS`. `./gradlew :sample:printApkKeyHash` prints both for a keystore, and `scripts/apk-key-hash.sh <fingerprint>` converts a Play Console fingerprint.
- **Google:** an Android OAuth client in the same Google Cloud project as the web client (package + SHA-1 of each signing key). Pass the **web** client ID as `googleServerClientId`.
- **Redirect sign-in:** an intent filter for `redirectUri`, preferably a verified https app link (same `assetlinks.json`, `handle_all_urls`).
- **Email links:** the server emails `<MAGIC_LINK_URL>?token=…` (and the reset and verify pages). Make those paths verified App Links (`android:autoVerify="true"`, `handle_all_urls` in `assetlinks.json`), so the app opens them when installed and the web page handles them otherwise. The server only takes http(s) URLs there, so not a custom scheme.
- **Route every incoming link** to `auth.handle(url)` (or `signInModel.handleLink(url)` with the UI). It recognises the four URLs above and does the right step.

## Use core alone

```kotlin
// Session state
auth.state.collect { state ->
    when (state) {
        AuthState.Unknown -> {}            // before restore()
        AuthState.SignedOut -> showSignIn()
        is AuthState.SignedIn -> showHome(state.user)
    }
}

// What the server has on: show only these (cached 5 minutes)
val methods = auth.fetchConfig().methods   // e.g. ["email-password", "magic-link", "google", "apple"]

// Email and password
when (auth.signUpWithEmail(email, password, name)) {
    SignUpResult.CheckEmail -> showCheckYourEmail()  // verification on (default); same answer for a taken email
    is SignUpResult.SignedIn -> {}                  // verification off
}
auth.signInWithEmail(email, password)      // INVALID_EMAIL_OR_PASSWORD; EMAIL_NOT_VERIFIED -> offer:
auth.resendVerificationEmail(email)
auth.requestPasswordReset(email)           // always succeeds; the link comes back through handle()
auth.resetPassword(token, newPassword)     // signs out everywhere, doesn't sign in
auth.changePassword(current, new, revokeOtherSessions = true)  // keeps the new session token

// Magic link
auth.sendMagicLink(email)

// Incoming app links: magic link (signs in), verify email, reset password, redirect sign-in or link
when (val link = auth.handle(url)) {
    is IncomingLink.SignedIn -> {}                         // state is SignedIn now
    IncomingLink.EmailVerified -> showSignIn("Email confirmed")
    is IncomingLink.ResetPassword -> showNewPassword(link.token)
    is IncomingLink.Linked -> showAccounts(link.accounts)
    null -> {}                                             // not an auth link
}

// Email code
auth.sendEmailCode(email)
auth.verifyEmailCode(email, code)          // throws AuthKitException.Server(code = "SIGN_UP_NOT_ALLOWED") when gated

// Google
val google = GoogleSignIn(webClientId).idToken(activity)
auth.signInWithIdToken("google", google.idToken, google.nonce)

// Passkeys
auth.registerPasskey(CredentialManagerPasskeys(activity), name = "Pixel 9")
auth.signInWithPasskey(CredentialManagerPasskeys(activity))

// Redirect sign-in (Apple on Android)
CustomTabs.open(activity, auth.startRedirectSignIn("apple"))

// Linked sign-ins
auth.listAccounts(); auth.linkWithIdToken("google", token, nonce); auth.unlinkAccount(account.id)
// Link a redirect-only provider (Apple on Android; server 0.1.3+). The client makes a
// verifier, sends its SHA-256, and confirms the ticket the browser brings back with it.
CustomTabs.open(activity, auth.startRedirectLink("apple"))  // a Custom Tab keeps cookies, which the flow needs

// One redirect URI serves both browser flows; handle(url) routes it by what's pending
// (completeRedirectSignIn / completeRedirectLink, which confirms the ticket).

// Sign out, delete
auth.signOut()
auth.deleteAccount()                       // Deleted, or ConfirmationEmailSent if the server emails a link
```

**Your backend:** add the interceptor to the OkHttp client that calls it. It sends `Authorization: Bearer <jwt>` and retries once on a 401 with a fresh JWT:

```kotlin
val api = OkHttpClient.Builder().addInterceptor(auth.backendInterceptor()).build()
```

Or call `auth.backendToken()` yourself. It's cached, refreshed when under 60 s remain, and concurrent calls share one request. Pass the JWT the backend rejected as `rejected` to force a new one.

**Errors:** everything throws `AuthKitException`: `Server(status, code, serverMessage, retryAfterSeconds)` (`retryAfterSeconds` from `Retry-After` on a 429), `Network`, `Cancelled` (the user closed a sheet; show nothing), `NoCredential`, `NotSignedIn`, `Unexpected`. `error.needsFreshSignIn()` is true when unlinking or deleting needs a sign-in from the last day: sign the user in again, then retry.

## Use with the UI

```kotlin
val state by auth.state.collectAsStateWithLifecycle()
MyAppTheme {
    when (state) {
        AuthState.SignedOut -> SignInScreen(
            auth,
            model = signInModel,  // remember(auth) { SignInModel(auth, MyStrings) }
            strings = MyStrings,  // an AuthKitStrings held in a val; default AuthKitStrings.Default
        )
        is AuthState.SignedIn -> AccountScreen(auth, strings = MyStrings, linkProviders = listOf("apple"), model = accountModel)
        AuthState.Unknown -> Splash()
    }
}
```

The sign-in screen asks the server which methods are on (`SignInOptions(methods = …)` to say yourself, `only = …` to hide some) and shows them: email and password with "Create an account" and "Forgot password?", "Email me a sign-in link", email code, passkey, Google (needs `googleServerClientId`) and Apple (needs `redirectUri`). Emailed steps end on "check your email" with "Send it again"; a sign-in refused with `EMAIL_NOT_VERIFIED` goes there too. Send incoming app links to `signInModel.handleLink(url)`: a magic link signs in, a verification link shows a notice, and a reset link shows `ResetPasswordScreen` (also usable on its own).

The account screen shows "Change password" when the user has one (a `credential` account), lists the emailed ways back in that the server has on, and hides passkeys unless they're on.

With `linkProviders`, the account screen shows "Connect Apple" for providers not linked yet. Hold the `AccountModel` yourself (`remember(auth) { AccountModel(auth, MyStrings) }`) and send the app link to `accountModel.completeLink(url)` when `auth.pendingRedirect()` is `Link`. It refreshes the list and shows the result.

The screens scroll themselves. Give them bounded height, not a vertically scrolling parent. Pass a **stable** `AuthKitStrings` (a `val`, not built during composition), or the screens reset their state. For your own layout, `SignInModel` and `AccountModel` hold the screen logic without any Compose.

## Passkey spike (real phone)

`scripts/passkey-spike.sh up` starts the server's dev stack with rpID `fullplate.app` and this build's `android:apk-key-hash` origin. It also runs `adb reverse` so the phone reaches it at `http://localhost:3140`, then installs the sample as `app.fullplate.passkeyspike` and launches it. It prints the steps: sign in with an email code (`scripts/passkey-spike.sh code <email>` reads it), add a passkey, sign out, sign in with it, read the JWT claims. `fullplate.app/.well-known/assetlinks.json` must list the package with the debug key's fingerprint first. The sample shows both values on screen.

## Develop

```sh
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties
export JAVA_HOME=$(/usr/libexec/java_home -v 17)
./gradlew build                       # compile, unit tests, Android lint, ktlint
~/Library/Android/sdk/emulator/emulator -avd <your AVD> &
./gradlew connectedDebugAndroidTest   # Keystore and Compose tests on the emulator
scripts/dev-stack.sh up               # server dev stack on ports 3140/3240/5438, image ghcr.io/geoctrl/auth-kit-server:0.1.4, every method on, email links at https://localhost/auth/*
scripts/dev-stack.sh test             # integration tests: JVM (localhost) and emulator (10.0.2.2)
scripts/dev-stack.sh down
```

The integration tests are skipped unless `AUTHKIT_AUTH_URL`/`AUTHKIT_BACKEND_URL` are set (JVM) or the `authkitAuthUrl`/`authkitBackendUrl` instrumentation arguments are given (emulator). See `.env.example`. They sign in with an email code read from the server's fake backend, mint a JWT, and run passkey registration and sign-in with a software authenticator using an `android:apk-key-hash:` origin. They also check the sign-up gate and delete the account. The 0.1.4 tests read `/api/auth-kit/config`; run password sign-up, verification through `handle()`, `EMAIL_NOT_VERIFIED`, sign-in, change password (with the new token), and reset through `handle()` with a single-use token; and sign in through a magic link once. The link test checks link-intent validation (`PROVIDER_NOT_FOUND`, `INVALID_REDIRECT`), that the link URL carries no session token and sets no session cookie, that a reused link ends in `invalid_link_code`, and that the real `link-confirm` refuses a made-up ticket (`INVALID_TICKET`). `dev-stack.sh` turns Google on with placeholder IDs for this; the test stops at the redirect to Google.

`scripts/dev-stack.sh` uses the server's `compose.yaml` from a [geoctrl/auth-kit-server](https://github.com/geoctrl/auth-kit-server) checkout next to this one (`../server`, or set `SERVER_REPO`).

`./gradlew publishToMavenLocal` builds the `core` and `ui` AARs locally; JitPack runs the same task (`jitpack.yml`).

## License

MIT, see [LICENSE](LICENSE).
