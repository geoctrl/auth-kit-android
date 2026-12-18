package dev.authkit.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** The signed-in user, as the auth service returns it. */
@Serializable
public data class User(
    val id: String,
    val email: String,
    val name: String? = null,
    val emailVerified: Boolean = false,
    val image: String? = null,
    val createdAt: String? = null,
    val updatedAt: String? = null
)

/** Session state for the UI. [Unknown] lasts until [AuthClient.restore] has read storage. */
public sealed interface AuthState {
    public data object Unknown : AuthState

    public data object SignedOut : AuthState

    public data class SignedIn(val user: User) : AuthState
}

/** A sign-in method attached to the user (`email-otp` is not one; providers and `credential` are). */
@Serializable
public data class LinkedAccount(
    /** Better Auth's row id; pass it to [AuthClient.unlinkAccount]. */
    val id: String,
    val providerId: String,
    /** The provider's id for the user. */
    val accountId: String,
    val createdAt: String? = null,
    val scopes: List<String> = emptyList()
)

@Serializable
public data class Passkey(
    val id: String,
    val name: String? = null,
    val deviceType: String? = null,
    val backedUp: Boolean? = null,
    val createdAt: String? = null
)

/** The sign-in methods a server can turn on, as [ServerConfig.methods] names them. */
public object SignInMethod {
    public const val EMAIL_PASSWORD: String = "email-password"
    public const val EMAIL_OTP: String = "email-otp"
    public const val MAGIC_LINK: String = "magic-link"
    public const val PASSKEY: String = "passkey"
    public const val GOOGLE: String = "google"
    public const val APPLE: String = "apple"
}

/** `GET /api/auth-kit/config`: the methods this server has on, in display order. */
@Serializable
public data class ServerConfig(val methods: List<String> = emptyList(), val version: String? = null) {
    public fun has(method: String): Boolean = method in methods
}

/** What [AuthClient.signUpWithEmail] did. */
public sealed interface SignUpResult {
    /**
     * The server emailed a verification link (or, for an address that already has an account,
     * nothing: the answer is the same so sign-up doesn't reveal who has one). Show "check your
     * email"; there's no session until the user verifies and signs in.
     */
    public data object CheckEmail : SignUpResult

    /** The server doesn't require verification and signed the user in. */
    public data class SignedIn(val user: User) : SignUpResult
}

/** What [AuthClient.handle] did with an incoming app link. */
public sealed interface IncomingLink {
    /** A magic link or a redirect sign-in: the user is signed in. */
    public data class SignedIn(val user: User) : IncomingLink

    /** A verification link: the email is verified. It doesn't sign in; offer to. */
    public data object EmailVerified : IncomingLink

    /** A reset link: ask for a new password, then call [AuthClient.resetPassword] with [token]. */
    public data class ResetPassword(val token: String) : IncomingLink

    /** A redirect link (e.g. Apple) finished; the accounts are fresh. */
    public data class Linked(val accounts: List<LinkedAccount>) : IncomingLink
}

/** The browser flow an app link to the redirect URI finishes. See [AuthClient.pendingRedirect]. */
public enum class RedirectKind {
    SignIn,
    Link
}

public enum class DeleteAccountResult {
    /** The account is gone and the client is signed out. */
    Deleted,

    /** The server emailed a confirmation link; the account goes when the user taps it. */
    ConfirmationEmailSent
}

/** A JWT for the app's backend with its decoded claims. */
public data class BackendToken(val jwt: String, val claims: Map<String, Any?>, val expiresAtEpochSeconds: Long)

@Serializable
internal data class SessionRecord(
    val id: String? = null,
    val token: String? = null,
    val userId: String? = null,
    val expiresAt: String? = null
)

/** Every sign-in response shape we see: `{token,user}`, `{session,user}`, `{redirect,token,user}`. */
@Serializable
internal data class SignInBody(val token: String? = null, val user: User? = null, val session: SessionRecord? = null)

@Serializable
internal data class StoredSession(val token: String, val user: User)

@Serializable
internal data class ErrorBody(val code: String? = null, val message: String? = null)

@Serializable
internal data class SuccessBody(val success: Boolean? = null, val status: Boolean? = null, val message: String? = null)

@Serializable
internal data class TokenBody(val token: String)

@Serializable
internal data class IdTokenPayload(val token: String, val nonce: String? = null, val accessToken: String? = null)

@Serializable
internal data class SocialSignInBody(val provider: String, val idToken: IdTokenPayload)

@Serializable
internal data class EmailBody(val email: String, val type: String = "sign-in")

@Serializable
internal data class EmailOtpBody(val email: String, val otp: String)

@Serializable
internal data class UnlinkBody(@SerialName("accountId") val accountId: String)

@Serializable
internal data class IdBody(val id: String)

@Serializable
internal data class LinkIntentBody(val provider: String, val redirect: String, val codeChallenge: String)

@Serializable
internal data class LinkConfirmBody(val ticket: String, val codeVerifier: String)

@Serializable
internal data class LinkIntentResponse(val url: String, val expiresIn: Int? = null)

@Serializable
internal data class EmailOnlyBody(val email: String)

@Serializable
internal data class SignUpBody(val email: String, val password: String, val name: String)

@Serializable
internal data class PasswordSignInBody(val email: String, val password: String)

@Serializable
internal data class MagicLinkBody(val email: String, val name: String? = null)

@Serializable
internal data class ResetPasswordBody(val token: String, val newPassword: String)

@Serializable
internal data class ChangePasswordBody(
    val currentPassword: String,
    val newPassword: String,
    val revokeOtherSessions: Boolean
)
