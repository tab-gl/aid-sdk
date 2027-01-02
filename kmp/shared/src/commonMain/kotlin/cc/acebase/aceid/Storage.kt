package cc.acebase.aceid

/** AES-256-GCM authenticated storage. The key must come from a platform secret store. */
class EncryptedFileStorage(
    private val backing: AceIDStorage,
    key: ByteArray,
    private val prefix: String = "encrypted",
    private val platform: AceIDPlatform = defaultPlatform(),
) : AceIDStorage {
    private val key = key.copyOf()
    init {
        require(this.key.size == 32) { "Encrypted storage requires a 32-byte key" }
        require(prefix.isNotBlank() && !prefix.contains(':')) { "Invalid encryption prefix" }
    }
    override fun get(key: String): String? {
        val raw = backing.get("$prefix:$key") ?: return null
        try {
            val parts = raw.split('.', limit = 3)
            if (parts.size != 3 || parts[0] != "v1") throw AceIDError.storage("Unsupported encrypted value")
            val nonce = AceIDPkce.base64UrlDecode(parts[1]); val ciphertext = AceIDPkce.base64UrlDecode(parts[2])
            if (nonce.size != 12 || ciphertext.size < 16) throw AceIDError.storage("Invalid encrypted value")
            return platform.decryptAesGcm(this.key, nonce, ciphertext, associatedData(key)).decodeToString()
        } catch (e: AceIDError) { throw e } catch (e: Exception) { throw AceIDError.storage("Encrypted storage value could not be authenticated", e) }
    }
    override fun set(key: String, value: String) {
        try {
            val nonce = platform.randomBytes(12)
            val ciphertext = platform.encryptAesGcm(this.key, nonce, value.encodeToByteArray(), associatedData(key))
            backing.set("$prefix:$key", "v1.${AceIDPkce.base64Url(nonce)}.${AceIDPkce.base64Url(ciphertext)}")
        } catch (e: AceIDError) { throw e } catch (e: Exception) { throw AceIDError.storage("Could not encrypt storage value", e) }
    }
    override fun remove(key: String) = backing.remove("$prefix:$key")
    private fun associatedData(key: String): ByteArray = "ace-id-storage:v1:$key".encodeToByteArray()
    companion object { fun generateKey(): ByteArray = defaultPlatform().randomBytes(32) }
}

interface KeychainAdapter {
    fun get(key: String): String?
    fun set(key: String, value: String)
    fun remove(key: String)
}
class KeychainStorage(private val adapter: KeychainAdapter) : AceIDStorage {
    override fun get(key: String): String? = adapter.get(key)
    override fun set(key: String, value: String) = adapter.set(key, value)
    override fun remove(key: String) = adapter.remove(key)
}
