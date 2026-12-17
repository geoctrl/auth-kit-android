package dev.authkit.core.google

import android.content.Context
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import dev.authkit.core.AuthKitException
import java.security.SecureRandom
import java.util.Base64

/** A Google ID token and the nonce it was minted with. Pass both to `AuthClient.signInWithIdToken`. */
public class GoogleIdToken(public val idToken: String, public val nonce: String)

/**
 * Google sign-in through Credential Manager.
 *
 * @param serverClientId the Google *web* client ID: the token's audience, which the server checks.
 *   The Android client ID (package + SHA-1) only has to exist in the same Google Cloud project.
 */
public class GoogleSignIn(private val serverClientId: String) {
    /**
     * Shows Google's sheet over [activityContext] and returns an ID token.
     *
     * @param button true when the user tapped a "Sign in with Google" button: always shows the
     *   account picker (`GetSignInWithGoogleOption`). False for the bottom sheet
     *   (`GetGoogleIdOption`), e.g. offered on screen open.
     */
    public suspend fun idToken(
        activityContext: Context,
        button: Boolean = true,
        credentialManager: CredentialManager = CredentialManager.create(activityContext)
    ): GoogleIdToken {
        val nonce = newNonce()
        val option = if (button) {
            GetSignInWithGoogleOption.Builder(serverClientId).setNonce(nonce).build()
        } else {
            GetGoogleIdOption.Builder()
                .setServerClientId(serverClientId)
                .setFilterByAuthorizedAccounts(false)
                .setNonce(nonce)
                .build()
        }
        val result = try {
            credentialManager.getCredential(activityContext, GetCredentialRequest(listOf(option)))
        } catch (e: GetCredentialCancellationException) {
            throw AuthKitException.Cancelled()
        } catch (e: NoCredentialException) {
            throw AuthKitException.NoCredential("No Google account on this device")
        } catch (e: GetCredentialException) {
            throw AuthKitException.Unexpected("Google sign-in failed: ${e.type}: ${e.message}", e)
        }
        val credential = result.credential
        if (credential !is CustomCredential ||
            credential.type != GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
        ) {
            throw AuthKitException.Unexpected("Unexpected credential ${credential.type}")
        }
        return GoogleIdToken(GoogleIdTokenCredential.createFrom(credential.data).idToken, nonce)
    }

    private fun newNonce(): String {
        val bytes = ByteArray(NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private companion object {
        const val NONCE_BYTES = 32
    }
}
