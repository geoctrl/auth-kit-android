package dev.authkit.core.passkey

import android.content.Context
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import dev.authkit.core.AuthKitException

/**
 * Passkeys through Android's Credential Manager.
 *
 * @param activityContext an Activity: Credential Manager shows its sheet over it.
 *
 * The app's signing certificate must be listed in `assetlinks.json` on the rpID domain
 * (`delegate_permission/common.get_login_creds`), and its `android:apk-key-hash:` origin in the
 * server's `PASSKEY_ORIGINS`. See the README.
 */
public class CredentialManagerPasskeys(
    private val activityContext: Context,
    private val credentialManager: CredentialManager = CredentialManager.create(activityContext)
) : PasskeyAuthenticator {
    override suspend fun create(requestJson: String): String {
        val response = try {
            credentialManager.createCredential(activityContext, CreatePublicKeyCredentialRequest(requestJson))
        } catch (e: CreateCredentialCancellationException) {
            throw AuthKitException.Cancelled()
        } catch (e: CreateCredentialException) {
            throw AuthKitException.Unexpected("Couldn't create a passkey: ${e.type}: ${e.message}", e)
        }
        return (response as? CreatePublicKeyCredentialResponse)?.registrationResponseJson
            ?: throw AuthKitException.Unexpected("Unexpected credential response ${response.type}")
    }

    override suspend fun get(requestJson: String): String {
        val request = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson)))
        val result = try {
            credentialManager.getCredential(activityContext, request)
        } catch (e: GetCredentialCancellationException) {
            throw AuthKitException.Cancelled()
        } catch (e: NoCredentialException) {
            throw AuthKitException.NoCredential("No passkey for this app on this device")
        } catch (e: GetCredentialException) {
            throw AuthKitException.Unexpected("Couldn't use a passkey: ${e.type}: ${e.message}", e)
        }
        return (result.credential as? PublicKeyCredential)?.authenticationResponseJson
            ?: throw AuthKitException.Unexpected("Unexpected credential ${result.credential.type}")
    }
}
