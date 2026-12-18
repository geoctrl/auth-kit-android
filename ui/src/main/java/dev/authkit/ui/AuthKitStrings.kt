package dev.authkit.ui

/**
 * Every word the screens show. The defaults are neutral English; apps pass their own so the
 * screens read in the app's voice (and language).
 */
public data class AuthKitStrings(
    val signInTitle: String = "Sign in",
    val emailLabel: String = "Email",
    val sendCode: String = "Email me a code",
    val codeTitle: String = "Check your email",
    val codeSentTo: (String) -> String = { "We sent a 6-digit code to $it." },
    val codeLabel: String = "Code",
    val verifyCode: String = "Sign in",
    val useDifferentEmail: String = "Use a different email",
    val resendCode: String = "Send a new code",
    val or: String = "or",
    val continueWithGoogle: String = "Continue with Google",
    val continueWithApple: String = "Continue with Apple",
    val continueWithProvider: (String) -> String = { "Continue with $it" },
    val signInWithPasskey: String = "Sign in with a passkey",
    val passwordLabel: String = "Password",
    val nameLabel: String = "Name",
    val signInWithPassword: String = "Sign in",
    val forgotPassword: String = "Forgot password?",
    val noAccount: String = "Create an account",
    val signUpTitle: String = "Create an account",
    val signUp: String = "Create account",
    val haveAccount: String = "I already have an account",
    val sendMagicLink: String = "Email me a sign-in link",
    val forgotPasswordTitle: String = "Reset your password",
    val forgotPasswordBody: String = "We'll email you a link to choose a new password.",
    val sendResetLink: String = "Email me a reset link",
    val magicLinkSentTo: (String) -> String = { "We sent a sign-in link to $it. It works for 10 minutes." },
    val verifyLinkSentTo: (String) -> String = { "Confirm your email: we sent a link to $it. Then sign in." },
    val resetLinkSentTo: (String) -> String = { "If $it has an account, we sent it a link to reset the password." },
    val resendLink: String = "Send it again",
    val linkResent: String = "Sent. Check your email.",
    val backToSignIn: String = "Back to sign in",
    val emailVerified: String = "Your email is confirmed. Sign in to continue.",
    val resetPasswordTitle: String = "Choose a new password",
    val newPasswordLabel: String = "New password",
    val confirmPasswordLabel: String = "Confirm new password",
    val savePassword: String = "Save password",
    val passwordResetDone: String = "Your password is changed. Sign in with it.",
    val accountTitle: String = "Account",
    val signedInAs: (String) -> String = { "Signed in as $it" },
    val signInMethods: String = "Sign-in methods",
    val emailCodeMethod: String = "Email code",
    val magicLinkMethod: String = "Email link",
    val changePassword: String = "Change password",
    val currentPasswordLabel: String = "Current password",
    val signOutOtherDevices: String = "Sign out other devices",
    val passwordChanged: String = "Your password is changed.",
    val connectProvider: (String) -> String = { "Connect $it" },
    val linked: (String) -> String = { "$it is connected." },
    val passkeys: String = "Passkeys",
    val addPasskey: String = "Add a passkey",
    val unnamedPasskey: String = "Passkey",
    val remove: String = "Remove",
    val signOut: String = "Sign out",
    val deleteAccount: String = "Delete account",
    val deleteAccountConfirmTitle: String = "Delete your account?",
    val deleteAccountConfirmBody: String = "This deletes your account and everything in it. It can't be undone.",
    val deleteAccountConfirm: String = "Delete",
    val deleteAccountEmailSent: String = "Check your email to confirm deleting your account.",
    val cancel: String = "Cancel",
    val providerName: (String) -> String = { id ->
        when (id) {
            "google" -> "Google"
            "apple" -> "Apple"
            "credential" -> "Password"
            else -> id.replaceFirstChar { it.uppercase() }
        }
    },
    val errorInvalidEmail: String = "Enter a valid email address.",
    val errorInvalidCode: String = "That code didn't work. Check it and try again.",
    val errorCodeExpired: String = "That code has expired. Send a new one.",
    val errorTooManyAttempts: String = "Too many tries. Send a new code.",
    val errorSignUpNotAllowed: (String?) -> String = { it ?: "Sign-ups are closed right now." },
    val errorNetwork: String = "Can't reach the server. Check your connection.",
    val errorNoCredential: String = "Nothing to sign in with on this device.",
    val errorSignInAgain: String = "For your security, sign out and sign in again, then retry.",
    val errorRateLimited: String = "Too many tries. Wait a minute and try again.",
    val errorLinkEmailUnverified: String = "That account's email isn't verified, so it can't be connected.",
    val errorLinkedElsewhere: String = "That account is already connected to a different user.",
    val errorLinkExpired: String = "That took too long. Try connecting again.",
    val errorPasswordRequired: String = "Enter your password.",
    val errorPasswordLength: String = "Use 8 to 128 characters.",
    val errorPasswordsDiffer: String = "The passwords don't match.",
    val errorWrongCredentials: String = "That email and password don't match.",
    val errorWrongPassword: String = "Your current password isn't right.",
    val errorAccountExists: String = "There's already an account with that email. Sign in instead.",
    val errorLinkInvalid: String = "That link has expired or was already used. Ask for a new one.",
    val errorEmailSendFailed: String = "We couldn't send the email. Try again in a moment.",
    val errorGeneric: String = "Something went wrong. Try again."
) {
    public companion object {
        /**
         * The neutral English defaults. Pass one stable instance to the screens (this, or your
         * own held in a val): a new instance per recomposition would reset their state.
         */
        public val Default: AuthKitStrings = AuthKitStrings()
    }
}
