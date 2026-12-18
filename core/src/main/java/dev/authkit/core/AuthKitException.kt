package dev.authkit.core

/** Every failure the client reports. */
public sealed class AuthKitException(message: String, cause: Throwable? = null) : Exception(message, cause) {
    /** The server answered with an error: Better Auth's `{code, message}` and the HTTP status. */
    public class Server(
        public val status: Int,
        public val code: String?,
        /** The server's own message, e.g. the backend's text for a refused sign-up. */
        public val serverMessage: String,
        /** Seconds from `Retry-After` on a 429, when the server sent one. */
        public val retryAfterSeconds: Long? = null
    ) : AuthKitException("$status ${code ?: ""}: $serverMessage".trim())

    /** No answer: offline, DNS, TLS, timeout. */
    public class Network(cause: Throwable) : AuthKitException(cause.message ?: "Network error", cause)

    /** The user closed the system sheet. Usually not worth showing. */
    public class Cancelled : AuthKitException("Cancelled")

    /** Credential Manager found nothing to offer (no Google account, no passkey). */
    public class NoCredential(message: String = "No credential available") : AuthKitException(message)

    /** The call needs a session and there is none. */
    public class NotSignedIn : AuthKitException("Not signed in")

    /** Something we didn't expect: a malformed response, a missing token, an unsupported device. */
    public class Unexpected(message: String, cause: Throwable? = null) : AuthKitException(message, cause)

    public companion object {
        /** Better Auth codes worth branching on. */
        public const val SIGN_UP_NOT_ALLOWED: String = "SIGN_UP_NOT_ALLOWED"
        public const val INVALID_OTP: String = "INVALID_OTP"
        public const val OTP_EXPIRED: String = "OTP_EXPIRED"
        public const val TOO_MANY_ATTEMPTS: String = "TOO_MANY_ATTEMPTS"
        public const val SESSION_EXPIRED: String = "SESSION_EXPIRED"
        public const val SESSION_NOT_FRESH: String = "SESSION_NOT_FRESH"

        /** Email and password, magic link and the email-link tokens (server 0.1.4+). */
        public const val INVALID_EMAIL_OR_PASSWORD: String = "INVALID_EMAIL_OR_PASSWORD"
        public const val EMAIL_NOT_VERIFIED: String = "EMAIL_NOT_VERIFIED"
        public const val INVALID_PASSWORD: String = "INVALID_PASSWORD"
        public const val PASSWORD_TOO_SHORT: String = "PASSWORD_TOO_SHORT"
        public const val PASSWORD_TOO_LONG: String = "PASSWORD_TOO_LONG"
        public const val USER_ALREADY_EXISTS: String = "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"
        public const val INVALID_TOKEN: String = "INVALID_TOKEN"
        public const val TOKEN_EXPIRED: String = "TOKEN_EXPIRED"
        public const val EMAIL_SEND_FAILED: String = "EMAIL_SEND_FAILED"

        /** Errors a redirect link can end with (`<redirectUri>?error=<code>`). */
        public const val LINK_EMAIL_UNVERIFIED: String = "unable_to_link_account"
        public const val LINK_ALREADY_LINKED_ELSEWHERE: String = "account_already_linked_to_different_user"
        public const val LINK_CODE_INVALID: String = "invalid_link_code"
        public const val LINK_SESSION_EXPIRED: String = "session_expired"

        /** Errors from `/native/link-confirm`. */
        public const val INVALID_TICKET: String = "INVALID_TICKET"
        public const val INVALID_CODE_VERIFIER: String = "INVALID_CODE_VERIFIER"
        public const val USER_MISMATCH: String = "USER_MISMATCH"
        public const val ACCOUNT_ALREADY_LINKED: String = "ACCOUNT_ALREADY_LINKED"
        public const val TOO_MANY_REQUESTS: String = "TOO_MANY_REQUESTS"
    }
}

/** True for a server error with this Better Auth code. */
public fun Throwable.hasAuthCode(code: String): Boolean = this is AuthKitException.Server && this.code == code

/**
 * True when the server wants a recent sign-in before a sensitive change (unlink, delete account):
 * Better Auth's `SESSION_NOT_FRESH` / `SESSION_EXPIRED`, or a bare 403. Ask the user to sign in
 * again, then retry.
 */
public fun Throwable.needsFreshSignIn(): Boolean = this is AuthKitException.Server &&
    (
        code == AuthKitException.SESSION_NOT_FRESH ||
            code == AuthKitException.SESSION_EXPIRED ||
            code == AuthKitException.LINK_SESSION_EXPIRED ||
            (status == 403 && code == null)
        )
