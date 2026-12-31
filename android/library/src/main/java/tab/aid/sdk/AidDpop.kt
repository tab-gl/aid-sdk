package tab.aid.sdk

import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * An ephemeral EC P-256 key pair that mints RFC 9449 DPoP proofs.
 *
 * Opt-in only (`dpop` in the client configuration). The proof is an ES256 JWS:
 * public JWK in the header, no `kid`, no private material. A key is generated
 * per client instance and never persisted, so a bound token only works with
 * proofs from the process that obtained it — the same trade-off the other
 * Ace ID SDKs make.
 */
internal class AidDpopKeyPair private constructor(
    private val privateKey: java.security.PrivateKey,
    val publicJwk: Map<String, String>,
) {
    /** The RFC 7636 JWK thumbprint of the public key. */
    val thumbprint: String get() = jwkThumbprint(publicJwk)

    /**
     * Mint a proof for [method] (uppercased here) on [url], optionally binding
     * it to [accessToken] through the `ath` claim. [nowSeconds] is epoch
     * seconds.
     */
    fun createProof(
        method: String,
        url: String,
        accessToken: String? = null,
        nowSeconds: Long = System.currentTimeMillis() / 1000L,
    ): String {
        val header = JSONObject()
            .put("typ", TYP)
            .put("alg", "ES256")
            .put("jwk", JSONObject(publicJwk))
        val payload = JSONObject()
            .put("htm", method.uppercase())
            .put("htu", url)
            .put("iat", nowSeconds)
            .put("jti", randomString(16))
        if (!accessToken.isNullOrEmpty()) {
            payload.put("ath", base64UrlEncode(sha256(accessToken.toByteArray(Charsets.US_ASCII))))
        }
        val signingInput = base64UrlEncode(header.toString().toByteArray(Charsets.UTF_8)) +
            "." + base64UrlEncode(payload.toString().toByteArray(Charsets.UTF_8))
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(signingInput.toByteArray(Charsets.US_ASCII))
        val signature = derToRaw(signer.sign())
        return signingInput + "." + base64UrlEncode(signature)
    }

    companion object {
        /** The proof's `typ` header value (RFC 9449 §4.2). */
        const val TYP = "dpop+jwt"

        /** Create a fresh in-memory key pair. */
        fun create(): AidDpopKeyPair {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val pair = generator.generateKeyPair()
            val public = pair.public as? ECPublicKey
                ?: throw AidException("Failed to create a DPoP key pair")
            return AidDpopKeyPair(
                pair.private,
                mapOf(
                    "kty" to "EC",
                    "crv" to "P-256",
                    "x" to base64UrlEncode(fixed(public.w.affineX, 32)),
                    "y" to base64UrlEncode(fixed(public.w.affineY, 32)),
                ),
            )
        }

        /**
         * The RFC 7636 thumbprint of an EC JWK: SHA-256 over the required
         * members in lexicographic order, base64url encoded.
         */
        fun jwkThumbprint(jwk: Map<String, String>): String {
            // Built by hand: RFC 7636 requires lexicographic member order, and
            // JSONObject does not guarantee it. The values are base64url, so
            // no JSON escaping is needed.
            val canonical = "{\"crv\":\"${jwk["crv"]}\",\"kty\":\"${jwk["kty"]}\",\"x\":\"${jwk["x"]}\",\"y\":\"${jwk["y"]}\"}"
            return base64UrlEncode(sha256(canonical.toByteArray(Charsets.UTF_8)))
        }

        private fun sha256(bytes: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(bytes)

        private fun fixed(value: BigInteger, length: Int): ByteArray {
            val bytes = value.toByteArray()
            // BigInteger may prepend a sign byte; coordinates are unsigned.
            val unsigned = if (bytes.size > length && bytes[0] == 0.toByte()) {
                bytes.copyOfRange(1, bytes.size)
            } else {
                bytes
            }
            val source = if (unsigned.size > length) {
                unsigned.copyOfRange(unsigned.size - length, unsigned.size)
            } else {
                unsigned
            }
            return ByteArray(length).also { out ->
                source.copyInto(out, length - source.size)
            }
        }

        /** Base64url without padding. Written out because `java.util.Base64`
         * needs API 26 and this SDK supports API 23. */
        internal fun base64UrlEncode(bytes: ByteArray): String {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            val out = StringBuilder((bytes.size + 2) / 3 * 4)
            var i = 0
            while (i < bytes.size) {
                val b0 = bytes[i].toInt() and 0xff
                val b1 = if (i + 1 < bytes.size) bytes[i + 1].toInt() and 0xff else 0
                val b2 = if (i + 2 < bytes.size) bytes[i + 2].toInt() and 0xff else 0
                out.append(alphabet[b0 ushr 2])
                out.append(alphabet[((b0 and 0x03) shl 4) or (b1 ushr 4)])
                if (i + 1 < bytes.size) out.append(alphabet[((b1 and 0x0f) shl 2) or (b2 ushr 6)])
                if (i + 2 < bytes.size) out.append(alphabet[b2 and 0x3f])
                i += 3
            }
            return out.toString()
        }

        /** Convert a DER ECDSA signature (SEQUENCE of two INTEGERs) to raw r || s. */
        internal fun derToRaw(der: ByteArray): ByteArray {
            var pos = 0
            fun readLength(): Int {
                require(pos < der.size) { "Malformed ECDSA signature" }
                val first = der[pos++].toInt() and 0xff
                if (first < 0x80) return first
                var value = 0
                repeat(first and 0x7f) {
                    require(pos < der.size) { "Malformed ECDSA signature" }
                    value = (value shl 8) or (der[pos++].toInt() and 0xff)
                }
                return value
            }
            require(der.isNotEmpty() && (der[pos++].toInt() and 0xff) == 0x30) {
                "Malformed ECDSA signature"
            }
            readLength()
            val out = ByteArray(64)
            for (part in 0 until 2) {
                require(pos < der.size && (der[pos++].toInt() and 0xff) == 0x02) {
                    "Malformed ECDSA signature"
                }
                val size = readLength()
                require(pos + size <= der.size) { "Malformed ECDSA signature" }
                var start = pos
                while (start < pos + size - 1 && der[start] == 0.toByte()) start++
                val length = pos + size - start
                der.copyInto(out, part * 32 + (32 - length), start, pos + size)
                pos += size
            }
            return out
        }

        private fun randomString(byteLength: Int): String {
            val bytes = ByteArray(byteLength)
            SecureRandom().nextBytes(bytes)
            return base64UrlEncode(bytes)
        }
    }
}
