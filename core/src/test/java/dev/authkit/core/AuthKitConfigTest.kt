package dev.authkit.core

import org.junit.Assert.assertEquals
import org.junit.Test

class AuthKitConfigTest {
    @Test fun `origin drops default ports and paths`() {
        assertEquals("https://auth.fullplate.app", AuthKitConfig("https://auth.fullplate.app/").origin)
        assertEquals("http://10.0.2.2:3140", AuthKitConfig("http://10.0.2.2:3140").origin)
    }

    @Test fun `origin can be overridden`() {
        assertEquals(
            "http://localhost:3140",
            AuthKitConfig("http://10.0.2.2:3140", origin = "http://localhost:3140/").origin
        )
    }

    @Test fun `builds api and kit paths`() {
        val config = AuthKitConfig("https://auth.example.com/")
        assertEquals("https://auth.example.com/api/auth/token", config.api("token").toString())
        assertEquals("https://auth.example.com/api/auth-kit/native/start", config.kit("/native/start").toString())
    }
}
