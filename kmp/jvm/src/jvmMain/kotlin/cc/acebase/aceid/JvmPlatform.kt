package cc.acebase.aceid

import java.io.File
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

actual fun currentTimeMillis(): Long = System.currentTimeMillis()
actual fun delay(milliseconds: Long) {
    if (milliseconds <= 0) return
    try { Thread.sleep(milliseconds) } catch (e: InterruptedException) { Thread.currentThread().interrupt(); throw AceIDError.network("Operation interrupted", e) }
}
actual fun defaultHttpTransport(): HttpTransport = HttpTransport { request -> defaultPlatform().http(request) }
actual fun fileStorage(path: String): AceIDStorage = JvmFileStorage(path)
actual fun defaultPlatform(): AceIDPlatform = JvmAceIDPlatform()

private class JvmFileStorage(private val directory: String) : AceIDStorage {
    private val root = File(directory).also { it.mkdirs() }
    private fun file(key: String): File {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray())
        return File(root, AceIDPkce.base64Url(digest) + ".json")
    }
    override fun get(key: String): String? = try { file(key).takeIf { it.isFile }?.readText() } catch (e: Exception) { throw AceIDError.storage("Could not read storage", e) }
    override fun set(key: String, value: String) {
        try {
            val target = file(key); val temporary = File(root, target.name + ".tmp")
            temporary.writeText(value)
            try { Files.setPosixFilePermissions(temporary.toPath(), PosixFilePermissions.fromString("rw-------")) } catch (_: UnsupportedOperationException) { }
            if (!temporary.renameTo(target)) { target.writeText(value); temporary.delete() }
        } catch (e: Exception) { throw AceIDError.storage("Could not write storage", e) }
    }
    override fun remove(key: String) { file(key).delete() }
}

internal class JvmAceIDPlatform : AceIDPlatform {
    private val random = SecureRandom()
    override fun randomBytes(count: Int): ByteArray = ByteArray(count).also { random.nextBytes(it) }
    override fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
    override fun digest(data: ByteArray, algorithm: String): ByteArray = MessageDigest.getInstance(algorithm).digest(data)
    override fun encryptAesGcm(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray = aesGcm(javax.crypto.Cipher.ENCRYPT_MODE, key, nonce, plaintext, associatedData)
    override fun decryptAesGcm(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray = aesGcm(javax.crypto.Cipher.DECRYPT_MODE, key, nonce, ciphertext, associatedData)
    private fun aesGcm(mode: Int, key: ByteArray, nonce: ByteArray, input: ByteArray, associatedData: ByteArray): ByteArray {
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
        cipher.updateAAD(associatedData)
        return cipher.doFinal(input)
    }
    override fun http(request: AceIDHttpRequest): AceIDHttpResponse {
        try {
            val client = HttpClient.newBuilder().connectTimeout(java.time.Duration.ofMillis(request.timeoutMs)).followRedirects(HttpClient.Redirect.NEVER).build()
            val builder = HttpRequest.newBuilder(URI(request.url)).timeout(java.time.Duration.ofMillis(request.timeoutMs))
            request.headers.forEach { (name, value) -> builder.header(name, value) }
            val body = if (request.body.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(request.body)
            builder.method(request.method, body)
            val response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray())
            val headers = response.headers().map().mapValues { it.value.joinToString(",") }
            return AceIDHttpResponse(response.statusCode(), headers, response.body())
        } catch (e: AceIDError) { throw e } catch (e: Exception) { throw AceIDError.network("HTTP request failed: ${e.message}", e) }
    }
    override fun verifyJwt(token: String, jwksUri: String, jwks: Map<String, Any?>, issuer: String, audience: String, algorithms: List<String>, now: Long, skewSeconds: Long, requireExp: Boolean): Map<String, Any?> {
        val parts = token.split('.')
        if (parts.size != 3) throw AceIDError.token("JWT must be a compact JWS")
        val header = decodeObject(parts[0]); val claims = decodeObject(parts[1]); val algorithm = header["alg"] as? String
        if (algorithm == null || algorithm !in algorithms || algorithm.startsWith("HS") || algorithm == "none") throw AceIDError.token("JWT signing algorithm is not allowed")
        for (name in listOf("jwk", "jku", "x5u", "x5c", "crit")) if (header.containsKey(name)) throw AceIDError.token("Forbidden JWS header $name")
        val keys = jwks["keys"] as? List<*> ?: throw AceIDError.configuration("JWKS is missing keys")
        val kid = header["kid"] as? String
        val candidates = keys.filterIsInstance<Map<*, *>>().filter { key ->
            (kid == null || key["kid"] == null || key["kid"] == kid) && (key["alg"] == null || key["alg"] == algorithm) && (key["use"] == null || key["use"] == "sig")
        }
        if (candidates.isEmpty()) throw AceIDError.token("No matching JWKS key")
        val signature = decodeBytes(parts[2]); val signed = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
        var valid = false
        for (candidate in candidates) {
            try {
                @Suppress("UNCHECKED_CAST") val jwk = candidate as Map<String, Any?>
                val key = publicKey(jwk)
                if (verifySignature(algorithm, key, signed, signature)) { valid = true; break }
            } catch (_: Exception) { /* try another key with the same kid */ }
        }
        if (!valid) throw AceIDError.token("JWT signature is invalid")
        validateClaims(claims, issuer, audience, now, skewSeconds, requireExp)
        return claims
    }
    override fun <T> withLock(lock: Any, block: () -> T): T = synchronized(lock, block)
    override fun createClientAssertion(clientId: String, assertion: ClientAssertion, audience: String): String {
        val privateKey = assertion.privateKey as? PrivateKey ?: (assertion.privateKey as? KeyPair)?.private
            ?: throw AceIDError.configuration("Client assertion requires a PrivateKey")
        val now = currentTimeMillis() / 1000; val algorithm = assertion.algorithm
        val header = linkedMapOf<String, Any?>("alg" to algorithm, "typ" to "JWT")
        assertion.keyId?.let { header["kid"] = it }
        val payload = linkedMapOf<String, Any?>("iss" to clientId, "sub" to clientId, "aud" to audience, "jti" to AceIDPkce.base64Url(randomBytes(16)), "iat" to now, "exp" to now + assertion.lifetimeSeconds)
        val input = AceIDPkce.base64Url(AceIDJson.stringify(header).toByteArray()) + "." + AceIDPkce.base64Url(AceIDJson.stringify(payload).toByteArray())
        val signature = sign(algorithm, privateKey, input.toByteArray(StandardCharsets.US_ASCII))
        return "$input.${AceIDPkce.base64Url(signature)}"
    }
    override fun generateDpopKey(): DpopKeyHandle {
        val generator = KeyPairGenerator.getInstance("EC"); generator.initialize(ECGenParameterSpec("secp256r1"), random)
        return DpopKeyHandle("p256-${AceIDPkce.base64Url(randomBytes(12))}", generator.generateKeyPair())
    }
    override fun dpopProof(key: DpopKeyHandle, method: String, url: String, nonce: String?): String {
        val pair = key.material as? KeyPair ?: throw AceIDError.configuration("DPoP key is not available on this platform")
        if (pair.private !is ECPrivateKey || pair.public !is ECPublicKey) throw AceIDError.configuration("DPoP requires a P-256 key")
        val public = pair.public as ECPublicKey
        val jwk = linkedMapOf<String, Any?>("kty" to "EC", "crv" to "P-256", "x" to AceIDPkce.base64Url(unsigned(public.w.affineX)), "y" to AceIDPkce.base64Url(unsigned(public.w.affineY)))
        val header = linkedMapOf<String, Any?>("typ" to "dpop+jwt", "alg" to "ES256", "jwk" to jwk)
        val claims = linkedMapOf<String, Any?>("jti" to AceIDPkce.base64Url(randomBytes(16)), "htm" to method.uppercase(), "htu" to url, "iat" to currentTimeMillis() / 1000)
        nonce?.takeIf { it.isNotEmpty() }?.let { claims["nonce"] = it }
        val input = AceIDPkce.base64Url(AceIDJson.stringify(header).toByteArray()) + "." + AceIDPkce.base64Url(AceIDJson.stringify(claims).toByteArray())
        return "$input.${AceIDPkce.base64Url(sign("ES256", pair.private, input.toByteArray(StandardCharsets.US_ASCII)))}"
    }
    override val dpopPersistence: DpopPersistence? = null

    private fun decodeObject(part: String): Map<String, Any?> = AceIDJson.parseObject(AceIDPkce.base64UrlDecode(part).decodeToString())
    private fun decodeBytes(part: String): ByteArray = AceIDPkce.base64UrlDecode(part)
    private fun validateClaims(claims: Map<String, Any?>, issuer: String, audience: String, now: Long, skew: Long, requireExp: Boolean) {
        val exp = numericDate(claims, "exp")
        if (requireExp && exp == null) throw AceIDError.token("JWT requires exp")
        val nbf = numericDate(claims, "nbf"); val iat = numericDate(claims, "iat")
        if (exp != null && exp < now - skew || nbf != null && nbf > now + skew || iat != null && iat > now + skew) throw AceIDError.token("JWT is expired or not yet valid")
        if (claims["iss"] != issuer) throw AceIDError.token("JWT issuer mismatch")
        val audiences = when (val value = claims["aud"]) { is String -> listOf(value); is List<*> -> value.filterIsInstance<String>(); else -> emptyList() }
        if (audience !in audiences) throw AceIDError.token("JWT audience mismatch")
        val azp = claims["azp"] as? String; if (azp != null && azp != audience) throw AceIDError.token("JWT authorized party mismatch")
    }
    private fun numericDate(claims: Map<String, Any?>, name: String): Long? {
        val value = claims[name] ?: return null
        if (value !is Number || value is Double && !value.isFinite() || value is Float && !value.isFinite()) throw AceIDError.token("Invalid $name")
        return value.toLong()
    }
    internal fun publicKey(jwk: Map<String, Any?>): PublicKey {
        return when (jwk["kty"]) {
            "RSA" -> KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, decodeBytes(required(jwk, "n"))), BigInteger(1, decodeBytes(required(jwk, "e")))))
            "EC" -> {
                val curve = when (required(jwk, "crv")) { "P-256" -> "secp256r1"; "P-384" -> "secp384r1"; "P-521" -> "secp521r1"; else -> throw AceIDError.configuration("Unsupported EC curve") }
                val parameters = AlgorithmParameters.getInstance("EC").also { it.init(ECGenParameterSpec(curve)) }.getParameterSpec(ECParameterSpec::class.java)
                KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, decodeBytes(required(jwk, "x"))), BigInteger(1, decodeBytes(required(jwk, "y")))), parameters))
            }
            "OKP" -> if (required(jwk, "crv") == "Ed25519") KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(prefix + decodeBytes(required(jwk, "x")))) else throw AceIDError.configuration("Unsupported OKP curve")
            else -> throw AceIDError.configuration("Unsupported JWK key type")
        }
    }
    private fun required(map: Map<String, Any?>, name: String): String = map[name] as? String ?: throw AceIDError.configuration("JWK is missing $name")
    private fun verifySignature(algorithm: String, key: PublicKey, data: ByteArray, signature: ByteArray): Boolean {
        val verifier = Signature.getInstance(jca(algorithm)); verifier.initVerify(key); configurePss(verifier, algorithm); verifier.update(data)
        return verifier.verify(if (algorithm.startsWith("ES")) rawToDer(signature, curveSize(algorithm)) else signature)
    }
    internal fun sign(algorithm: String, key: PrivateKey, data: ByteArray): ByteArray {
        val signer = Signature.getInstance(jca(algorithm)); signer.initSign(key); configurePss(signer, algorithm); signer.update(data)
        val signature = signer.sign(); return if (algorithm.startsWith("ES")) derToRaw(signature, curveSize(algorithm)) else signature
    }
    private fun jca(algorithm: String): String = when (algorithm) {
        "RS256", "PS256" -> if (algorithm == "PS256") "RSASSA-PSS" else "SHA256withRSA"
        "RS384", "PS384" -> if (algorithm == "PS384") "RSASSA-PSS" else "SHA384withRSA"
        "RS512", "PS512" -> if (algorithm == "PS512") "RSASSA-PSS" else "SHA512withRSA"
        "ES256" -> "SHA256withECDSA"; "ES384" -> "SHA384withECDSA"; "ES512" -> "SHA512withECDSA"; "EdDSA" -> "Ed25519"
        else -> throw AceIDError.configuration("Unsupported JWT algorithm: $algorithm")
    }
    private fun configurePss(signer: Signature, algorithm: String) {
        if (!algorithm.startsWith("PS")) return
        val hash = "SHA-${algorithm.substring(2)}"; val length = algorithm.substring(2).toInt() / 8
        signer.setParameter(PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(hash), length, 1))
    }
    private fun curveSize(algorithm: String): Int = when (algorithm) { "ES256" -> 32; "ES384" -> 48; "ES512" -> 66; else -> throw AceIDError.configuration("Unsupported ECDSA algorithm") }
    internal fun unsigned(value: BigInteger): ByteArray { val bytes = value.toByteArray(); return if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes }
    private fun derToRaw(der: ByteArray, size: Int): ByteArray {
        var offset = 2; if (der[1].toInt() and 128 != 0) offset += der[1].toInt() and 127
        if (der[offset++].toInt() != 2) throw AceIDError.token("Invalid ECDSA signature")
        val rLength = der[offset++].toInt() and 255; val r = BigInteger(der.copyOfRange(offset, offset + rLength)); offset += rLength
        if (der[offset++].toInt() != 2) throw AceIDError.token("Invalid ECDSA signature")
        val sLength = der[offset++].toInt() and 255; val s = BigInteger(der.copyOfRange(offset, offset + sLength))
        return concat(fixed(r.toByteArray(), size), fixed(s.toByteArray(), size))
    }
    private fun rawToDer(raw: ByteArray, size: Int): ByteArray {
        if (raw.size != size * 2) throw AceIDError.token("Invalid ECDSA signature length")
        val r = BigInteger(1, raw.copyOfRange(0, size)).toByteArray(); val s = BigInteger(1, raw.copyOfRange(size, raw.size)).toByteArray()
        val body = concat(byteArrayOf(2, r.size.toByte()), r, byteArrayOf(2, s.size.toByte()), s)
        return concat(byteArrayOf(48, body.size.toByte()), body)
    }
    private fun fixed(value: ByteArray, size: Int): ByteArray {
        val unsigned = if (value.size > 1 && value[0] == 0.toByte()) value.copyOfRange(1, value.size) else value
        if (unsigned.size > size) throw AceIDError.token("Invalid ECDSA signature")
        return ByteArray(size - unsigned.size) + unsigned
    }
    private fun concat(vararg arrays: ByteArray): ByteArray { val result = ByteArray(arrays.sumOf { it.size }); var offset = 0; for (array in arrays) { array.copyInto(result, offset); offset += array.size }; return result }
    private val prefix = byteArrayOf(48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0)
}

/** Authenticated, encrypted PKCS#8 persistence for JVM P-256 DPoP keys. */
class JvmDpopKeyPersistence(encryptionKey: ByteArray) : DpopPersistence {
    private val key = encryptionKey.copyOf()
    private val crypto = JvmAceIDPlatform()
    private val random = SecureRandom()
    init { require(this.key.size == 32) { "DPoP persistence requires a 32-byte encryption key" } }

    override fun save(key: DpopKeyHandle, storage: AceIDStorage, name: String) {
        val pair = key.material as? KeyPair ?: throw AceIDError.configuration("JVM DPoP persistence requires a KeyPair")
        if (pair.private !is ECPrivateKey || pair.public !is ECPublicKey || (pair.public as ECPublicKey).params.curve.field.fieldSize != 256) throw AceIDError.configuration("Only P-256 DPoP keys can be persisted")
        try {
            val public = pair.public as ECPublicKey
            val jwk = linkedMapOf<String, Any?>("kty" to "EC", "crv" to "P-256", "x" to AceIDPkce.base64Url(crypto.unsigned(public.w.affineX)), "y" to AceIDPkce.base64Url(crypto.unsigned(public.w.affineY)))
            val payload = mapOf<String, Any?>("privateKey" to AceIDPkce.base64Url(pair.private.encoded), "publicJwk" to jwk)
            val nonce = ByteArray(12).also { random.nextBytes(it) }
            val encrypted = crypto.encryptAesGcm(this.key, nonce, AceIDJson.stringify(payload).toByteArray(), aad(name))
            storage.set(storageName(name), "v1.${AceIDPkce.base64Url(nonce)}.${AceIDPkce.base64Url(encrypted)}")
        } catch (e: AceIDError) { throw e } catch (e: Exception) { throw AceIDError.storage("Could not persist DPoP key", e) }
    }

    override fun load(storage: AceIDStorage, name: String): DpopKeyHandle? {
        val raw = storage.get(storageName(name)) ?: return null
        try {
            val parts = raw.split('.', limit = 3)
            if (parts.size != 3 || parts[0] != "v1") throw AceIDError.storage("Unsupported DPoP key format")
            val nonce = AceIDPkce.base64UrlDecode(parts[1]); val encrypted = AceIDPkce.base64UrlDecode(parts[2])
            if (nonce.size != 12 || encrypted.size < 16) throw AceIDError.storage("Invalid DPoP key envelope")
            val plaintext = crypto.decryptAesGcm(key, nonce, encrypted, aad(name)).decodeToString()
            val value = AceIDJson.parseObject(plaintext)
            val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(AceIDPkce.base64UrlDecode(value["privateKey"] as? String ?: throw AceIDError.storage("DPoP private key is missing"))))
            @Suppress("UNCHECKED_CAST") val jwk = value["publicJwk"] as? Map<String, Any?> ?: throw AceIDError.storage("DPoP public key is missing")
            val publicKey = crypto.publicKey(jwk) as? ECPublicKey ?: throw AceIDError.storage("DPoP public key is invalid")
            if (privateKey !is ECPrivateKey || privateKey.params.curve.field.fieldSize != 256 || publicKey.params.curve.field.fieldSize != 256) throw AceIDError.storage("DPoP key is not P-256")
            val challenge = "ace-id-dpop-key-check".toByteArray()
            val signer = Signature.getInstance("SHA256withECDSA"); signer.initSign(privateKey); signer.update(challenge); val signature = signer.sign()
            val verifier = Signature.getInstance("SHA256withECDSA"); verifier.initVerify(publicKey); verifier.update(challenge)
            if (!verifier.verify(signature)) throw AceIDError.storage("DPoP private/public key mismatch")
            return DpopKeyHandle("persisted-${AceIDPkce.base64Url(crypto.unsigned(publicKey.w.affineX)).take(12)}", KeyPair(publicKey, privateKey))
        } catch (e: AceIDError) { throw e } catch (e: Exception) { throw AceIDError.storage("Persisted DPoP key could not be authenticated", e) }
    }

    private fun storageName(name: String): String = "dpop:$name"
    private fun aad(name: String): ByteArray = "ace-id-dpop:v1:$name".toByteArray()
}
