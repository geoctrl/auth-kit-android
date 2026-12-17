package dev.authkit.core.okhttp

import dev.authkit.core.AuthClient
import dev.authkit.core.AuthKitException
import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.Response

/**
 * For the OkHttp client that calls the app's backend (not the auth service): adds
 * `Authorization: Bearer <jwt>` and, on a 401, fetches a new JWT and retries once.
 *
 * Signed out, requests go through without the header. A request that already has an
 * `Authorization` header is left alone.
 */
public class AuthKitInterceptor(private val client: AuthClient) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        if (original.header(AUTHORIZATION) != null) return chain.proceed(original)

        val jwt = jwtOrNull(rejected = null) ?: return chain.proceed(original)
        val response = chain.proceed(original.newBuilder().header(AUTHORIZATION, "Bearer $jwt").build())
        if (response.code != HTTP_UNAUTHORIZED) return response

        val fresh = jwtOrNull(rejected = jwt) ?: return response
        response.close()
        return chain.proceed(original.newBuilder().header(AUTHORIZATION, "Bearer $fresh").build())
    }

    // OkHttp interceptors run on its worker threads, so blocking here is fine.
    private fun jwtOrNull(rejected: String?): String? = runBlocking {
        try {
            client.backendToken(rejected).jwt
        } catch (_: AuthKitException.NotSignedIn) {
            null
        } catch (e: AuthKitException) {
            throw java.io.IOException("Couldn't get a token for the backend: ${e.message}", e)
        }
    }

    private companion object {
        const val AUTHORIZATION = "Authorization"
        const val HTTP_UNAUTHORIZED = 401
    }
}
