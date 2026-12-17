package dev.authkit.core.internal

import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

/** Reads a JWT's payload without verifying it. The backend verifies; the client only needs `exp`. */
internal object Jwt {
    fun claims(jwt: String): Map<String, Any?> {
        val parts = jwt.split('.')
        require(parts.size == 3) { "Not a JWT" }
        val json = String(Base64.getUrlDecoder().decode(parts[1].trimEnd('=')), Charsets.UTF_8)
        return AuthJson.parseToJsonElement(json).jsonObject.mapValues { plain(it.value) }
    }

    fun expiry(claims: Map<String, Any?>): Long = (claims["exp"] as? Number)?.toLong()
        ?: throw IllegalArgumentException("JWT has no exp")

    private fun plain(element: JsonElement): Any? = when (element) {
        is JsonNull -> null
        is JsonPrimitive -> when {
            element.isString -> element.content
            else -> element.booleanOrNull ?: element.longOrNull ?: element.doubleOrNull ?: element.content
        }
        is JsonArray -> element.map { plain(it) }
        is JsonObject -> element.mapValues { plain(it.value) }
    }
}
