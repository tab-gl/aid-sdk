package cc.acebase.aceid

/** Platform operations needed by the shared client. Keys remain opaque outside the adapter. */
interface AceIDPlatform {
    fun randomBytes(count: Int): ByteArray
    fun sha256(data: ByteArray): ByteArray
    fun digest(data: ByteArray, algorithm: String): ByteArray
    fun encryptAesGcm(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray
    fun decryptAesGcm(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray
    fun http(request: AceIDHttpRequest): AceIDHttpResponse
    fun verifyJwt(token: String, jwksUri: String, jwks: Map<String, Any?>, issuer: String, audience: String, algorithms: List<String>, now: Long, skewSeconds: Long, requireExp: Boolean = true): Map<String, Any?>
    fun <T> withLock(lock: Any, block: () -> T): T
    fun createClientAssertion(clientId: String, assertion: ClientAssertion, audience: String): String
    fun generateDpopKey(): DpopKeyHandle
    fun dpopProof(key: DpopKeyHandle, method: String, url: String, nonce: String?): String
    val dpopPersistence: DpopPersistence?
}

data class DpopKeyHandle(val id: String, val material: Any? = null)
interface DpopPersistence {
    fun save(key: DpopKeyHandle, storage: AceIDStorage, name: String)
    fun load(storage: AceIDStorage, name: String): DpopKeyHandle?
}
expect fun defaultPlatform(): AceIDPlatform
expect fun currentTimeMillis(): Long

object AceIDPkce {
    fun randomString(bytes: Int = 32, platform: AceIDPlatform = defaultPlatform()): String {
        require(bytes in 16..96) { "random byte length must be 16..96" }
        return base64Url(platform.randomBytes(bytes))
    }
    fun codeVerifier(platform: AceIDPlatform = defaultPlatform()): String = randomString(32, platform)
    fun codeChallenge(verifier: String, platform: AceIDPlatform = defaultPlatform()): String {
        require(verifier.length in 43..128) { "code_verifier must be 43..128 characters" }
        return base64Url(platform.sha256(verifier.encodeToByteArray()))
    }
    fun base64Url(value: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val out = StringBuilder()
        var index = 0
        while (index < value.size) {
            val a = value[index].toInt() and 255; val b = if (index + 1 < value.size) value[index + 1].toInt() and 255 else 0; val c = if (index + 2 < value.size) value[index + 2].toInt() and 255 else 0
            out.append(alphabet[a ushr 2]); out.append(alphabet[((a and 3) shl 4) or (b ushr 4)])
            if (index + 1 < value.size) out.append(alphabet[((b and 15) shl 2) or (c ushr 6)]) else break
            if (index + 2 < value.size) out.append(alphabet[c and 63])
            index += 3
        }
        return out.toString()
    }
    fun base64UrlDecode(value: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val padding = value.indexOf('=')
        val clean = if (padding >= 0) value.substring(0, padding) else value
        if (padding >= 0) {
            val requiredPadding = (4 - clean.length % 4) % 4
            require(value.length % 4 == 0 && value.substring(padding).all { it == '=' } && requiredPadding > 0 && value.substring(padding).length == requiredPadding) { "invalid base64url padding" }
        }
        require(clean.all { alphabet.contains(it) } && clean.length % 4 != 1) { "invalid base64url" }
        val out = ArrayList<Byte>(); var buffer = 0; var bits = 0
        for (char in clean) {
            buffer = (buffer shl 6) or alphabet.indexOf(char); bits += 6
            if (bits >= 8) {
                bits -= 8
                out.add(((buffer ushr bits) and 255).toByte())
                buffer = if (bits == 0) 0 else buffer and ((1 shl bits) - 1)
            }
        }
        val decoded = out.toByteArray()
        require(base64Url(decoded) == clean) { "non-canonical base64url" }
        return decoded
    }
}
