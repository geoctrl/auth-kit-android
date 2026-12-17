package dev.authkit.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.authkit.core.storage.KeystoreSessionStore
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KeystoreSessionStoreTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val name = "dev.authkit.test"

    @Before @After
    fun wipe() {
        context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(name)
    }

    @Test fun roundTripsAndRemoves() {
        val store = KeystoreSessionStore(context, name)
        assertTrue(store.put("session", "secret-token"))
        assertEquals("secret-token", store.get("session"))
        store.remove("session")
        assertNull(store.get("session"))
    }

    @Test fun survivesANewInstance() {
        KeystoreSessionStore(context, name).put("session", "persisted")
        assertEquals("persisted", KeystoreSessionStore(context, name).get("session"))
    }

    @Test fun neverStoresPlaintext() {
        KeystoreSessionStore(context, name).put("session", "plain-secret")
        val raw = context.getSharedPreferences(name, Context.MODE_PRIVATE).getString("session", null)!!
        assertFalse(raw.contains("plain-secret"))
    }

    @Test fun keyIsInTheAndroidKeystore() {
        KeystoreSessionStore(context, name).put("session", "x")
        assertTrue(KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(name))
    }

    @Test fun lostKeyReadsAsSignedOut() {
        val store = KeystoreSessionStore(context, name)
        store.put("session", "x")
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(name)
        assertNull(store.get("session"))
        // And the unreadable value is gone, not retried forever.
        assertNull(context.getSharedPreferences(name, Context.MODE_PRIVATE).getString("session", null))
    }

    @Test fun corruptValueReadsAsAbsent() {
        context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().putString("session", "garbage").commit()
        assertNull(KeystoreSessionStore(context, name).get("session"))
    }

    @Test fun eachWriteUsesAFreshIv() {
        val store = KeystoreSessionStore(context, name)
        val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)
        store.put("session", "same")
        val first = prefs.getString("session", null)
        store.put("session", "same")
        assertFalse(first == prefs.getString("session", null))
    }
}
