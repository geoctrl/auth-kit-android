package dev.authkit.core.passkey

/**
 * Runs a WebAuthn ceremony on the device. Both functions take and return WebAuthn JSON
 * (`PublicKeyCredentialCreationOptionsJSON` / `RequestOptionsJSON` in, `RegistrationResponseJSON` /
 * `AuthenticationResponseJSON` out). [CredentialManagerPasskeys] is the real one; tests use fakes.
 */
public interface PasskeyAuthenticator {
    public suspend fun create(requestJson: String): String

    public suspend fun get(requestJson: String): String
}
