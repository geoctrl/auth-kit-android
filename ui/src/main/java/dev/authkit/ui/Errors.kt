package dev.authkit.ui

import dev.authkit.core.AuthKitException
import dev.authkit.core.needsFreshSignIn

/** The message to show for a failure, or null when there's nothing to say (the user cancelled). */
internal fun AuthKitStrings.messageFor(error: Throwable): String? = when (error) {
    is AuthKitException.Cancelled -> null
    is AuthKitException.Network -> errorNetwork
    is AuthKitException.NoCredential -> errorNoCredential
    is AuthKitException.Server -> when {
        error.code == AuthKitException.SIGN_UP_NOT_ALLOWED -> errorSignUpNotAllowed(
            error.serverMessage.takeIf {
                it.isNotBlank()
            }
        )
        error.code == AuthKitException.INVALID_OTP -> errorInvalidCode
        error.code == AuthKitException.OTP_EXPIRED -> errorCodeExpired
        error.code == AuthKitException.TOO_MANY_ATTEMPTS -> errorTooManyAttempts
        error.code == AuthKitException.INVALID_EMAIL_OR_PASSWORD -> errorWrongCredentials
        error.code == AuthKitException.INVALID_PASSWORD -> errorWrongPassword
        error.code == AuthKitException.PASSWORD_TOO_SHORT -> errorPasswordLength
        error.code == AuthKitException.PASSWORD_TOO_LONG -> errorPasswordLength
        error.code == AuthKitException.USER_ALREADY_EXISTS -> errorAccountExists
        error.code == AuthKitException.INVALID_TOKEN -> errorLinkInvalid
        error.code == AuthKitException.TOKEN_EXPIRED -> errorLinkInvalid
        error.code == AuthKitException.EMAIL_SEND_FAILED -> errorEmailSendFailed
        error.code == AuthKitException.LINK_EMAIL_UNVERIFIED -> errorLinkEmailUnverified
        error.code == AuthKitException.LINK_ALREADY_LINKED_ELSEWHERE -> errorLinkedElsewhere
        error.code == AuthKitException.ACCOUNT_ALREADY_LINKED -> errorLinkedElsewhere
        // The ticket or verifier didn't hold up (expired, app restarted mid-way, another user):
        // starting over is the fix.
        error.code in setOf(
            AuthKitException.LINK_CODE_INVALID,
            AuthKitException.INVALID_TICKET,
            AuthKitException.INVALID_CODE_VERIFIER,
            AuthKitException.USER_MISMATCH
        ) -> errorLinkExpired
        error.status == HTTP_TOO_MANY_REQUESTS -> errorRateLimited
        error.needsFreshSignIn() -> errorSignInAgain
        else -> errorGeneric
    }
    else -> errorGeneric
}

private const val HTTP_TOO_MANY_REQUESTS = 429
