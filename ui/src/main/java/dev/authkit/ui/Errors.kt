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
        error.code == AuthKitException.LINK_EMAIL_UNVERIFIED -> errorLinkEmailUnverified
        error.code == AuthKitException.LINK_ALREADY_LINKED_ELSEWHERE -> errorLinkedElsewhere
        error.code == AuthKitException.LINK_CODE_INVALID -> errorLinkExpired
        error.status == HTTP_TOO_MANY_REQUESTS -> errorRateLimited
        error.needsFreshSignIn() -> errorSignInAgain
        else -> errorGeneric
    }
    else -> errorGeneric
}

private const val HTTP_TOO_MANY_REQUESTS = 429
