package dev.authkit.core.storage

/**
 * Where the client keeps its secrets between launches: the session token and a pending
 * redirect sign-in. [KeystoreSessionStore] on devices; [InMemorySessionStore] for tests.
 */
public interface SessionStore {
    public fun get(key: String): String?

    /** False when the write failed; the value still works for this run. */
    public fun put(key: String, value: String): Boolean

    public fun remove(key: String)
}

public class InMemorySessionStore : SessionStore {
    private val values = java.util.concurrent.ConcurrentHashMap<String, String>()

    override fun get(key: String): String? = values[key]

    override fun put(key: String, value: String): Boolean {
        values[key] = value
        return true
    }

    override fun remove(key: String) {
        values.remove(key)
    }
}
