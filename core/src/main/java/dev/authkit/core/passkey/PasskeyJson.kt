package dev.authkit.core.passkey

import dev.authkit.core.AuthKitException
import dev.authkit.core.internal.AuthJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * Maps between Better Auth's passkey endpoints (SimpleWebAuthn JSON) and Credential Manager.
 *
 * Both sides speak WebAuthn Level 3 JSON, so this is cleanup, not translation:
 * - options: drop nulls and transports Credential Manager rejects;
 * - responses: base64url without padding everywhere SimpleWebAuthn reads, `rawId` and
 *   `type` present, `clientExtensionResults` an object.
 */
public object PasskeyJson {
    private val knownTransports = setOf("usb", "nfc", "ble", "internal", "hybrid", "smart-card")
    private val binaryResponseFields = setOf(
        "clientDataJSON",
        "attestationObject",
        "authenticatorData",
        "signature",
        "userHandle",
        "publicKey"
    )

    /** Better Auth's `generate-register-options` body → `CreatePublicKeyCredentialRequest` JSON. */
    public fun creationRequest(optionsJson: String): String {
        val options = parseObject(optionsJson, "registration options")
        requireField(options, "challenge")
        requireField(options, "rp")
        requireField(options, "user")
        return clean(options, inCredentialList = false).toString()
    }

    /** Better Auth's `generate-authenticate-options` body → `GetPublicKeyCredentialOption` JSON. */
    public fun assertionRequest(optionsJson: String): String {
        val options = parseObject(optionsJson, "authentication options")
        requireField(options, "challenge")
        return clean(options, inCredentialList = false).toString()
    }

    /** Credential Manager's `registrationResponseJson` → body for `POST /passkey/verify-registration`. */
    public fun registrationBody(responseJson: String, name: String?): String {
        val credential = normalizeCredential(parseObject(responseJson, "registration response"))
        return buildJsonObject {
            put("response", credential)
            if (name != null) put("name", name)
        }.toString()
    }

    /** Credential Manager's `authenticationResponseJson` → body for `POST /passkey/verify-authentication`. */
    public fun authenticationBody(responseJson: String): String {
        val credential = normalizeCredential(parseObject(responseJson, "authentication response"))
        return buildJsonObject { put("response", credential) }.toString()
    }

    internal fun normalizeCredential(credential: JsonObject): JsonObject {
        val id = credential["id"]?.jsonPrimitive?.contentOrNull
            ?: credential["rawId"]?.jsonPrimitive?.contentOrNull
            ?: throw AuthKitException.Unexpected("Passkey response has no id")
        val response = credential["response"] as? JsonObject
            ?: throw AuthKitException.Unexpected("Passkey response has no response object")
        val fixedResponse = JsonObject(
            response.filterValues { it !is JsonNull }.mapValues { (key, value) ->
                if (key in binaryResponseFields && value is JsonPrimitive && value.isString) {
                    JsonPrimitive(base64Url(value.content))
                } else {
                    value
                }
            }
        )
        val extensions = credential["clientExtensionResults"] as? JsonObject ?: JsonObject(emptyMap())
        val rest = credential.filterKeys { it !in setOf("id", "rawId", "type", "response", "clientExtensionResults") }
            .filterValues { it !is JsonNull }
        return JsonObject(
            rest + mapOf(
                "id" to JsonPrimitive(base64Url(id)),
                "rawId" to JsonPrimitive(base64Url(credential["rawId"]?.jsonPrimitive?.contentOrNull ?: id)),
                "type" to JsonPrimitive("public-key"),
                "response" to fixedResponse,
                "clientExtensionResults" to extensions
            )
        )
    }

    /** Standard or url-safe base64, padded or not → base64url without padding. */
    internal fun base64Url(value: String): String = value.trim().trimEnd('=').replace('+', '-').replace('/', '_')

    private fun clean(element: JsonElement, inCredentialList: Boolean): JsonElement = when (element) {
        is JsonObject -> JsonObject(
            element.filterValues { it !is JsonNull }.mapNotNull { (key, value) ->
                when {
                    key == "transports" && inCredentialList && value is JsonArray ->
                        key to JsonArray(value.filter { it is JsonPrimitive && it.content in knownTransports })
                    key == "excludeCredentials" || key == "allowCredentials" ->
                        key to
                            JsonArray((value as? JsonArray)?.map { clean(it, inCredentialList = true) } ?: emptyList())
                    else -> key to clean(value, inCredentialList)
                }
            }.toMap()
        )
        is JsonArray -> JsonArray(element.map { clean(it, inCredentialList) })
        else -> element
    }

    private fun parseObject(json: String, what: String): JsonObject = runCatching {
        AuthJson.parseToJsonElement(json).jsonObject
    }.getOrElse { throw AuthKitException.Unexpected("Malformed $what", it) }

    private fun requireField(obj: JsonObject, field: String) {
        if (obj[field] == null ||
            obj[field] is JsonNull
        ) {
            throw AuthKitException.Unexpected("Passkey options have no $field")
        }
    }
}
