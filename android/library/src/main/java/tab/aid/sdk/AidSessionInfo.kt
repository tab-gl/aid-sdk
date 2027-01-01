package tab.aid.sdk

import org.json.JSONObject

/**
 * Expiry observability for a stored session, without credentials.
 *
 * Safe to log or to show in a diagnostics screen: it carries no token
 * material, only expiries. Times are epoch seconds; [secondsRemaining] is
 * null when the provider did not report an access-token lifetime, and
 * [refreshTokenExpiresAt] / [idTokenExpiresAt] are null when the tokens are
 * opaque or carry no `exp` claim — "unknown" is reported as null rather than
 * guessed, mirroring the other Ace ID SDKs.
 */
data class AidSessionInfo(
    val accessTokenExpiresAt: Long?,
    val refreshTokenExpiresAt: Long?,
    val idTokenExpiresAt: Long?,
    val secondsRemaining: Long?,
    val expiryKnown: Boolean,
    val canRefresh: Boolean,
) {
    /** Whether the access token is within [leewaySeconds] of expiring. */
    fun expiringSoon(leewaySeconds: Long = AceID.DEFAULT_TOKEN_LEEWAY_SECONDS): Boolean =
        accessTokenExpiresAt != null && accessTokenExpiresAt <=
            (System.currentTimeMillis() / 1000L) + leewaySeconds
}

/** Expiry helpers shared by the session paths. */
internal object AidSessionExpiry {
    /**
     * Best-effort `exp` extraction from a JWT-shaped token, for observability
     * only — the value is never trusted for a security decision (verification
     * happens in [AidJwtVerifier]). Returns null for opaque tokens.
     */
    fun jwtExp(token: String?): Long? {
        if (token.isNullOrBlank()) return null
        val parts = token.split('.')
        if (parts.size != 3) return null
        return runCatching {
            val claims = JSONObject(decodeBase64Url(parts[1]).toString(Charsets.UTF_8))
            val exp = claims.opt("exp") as? Number ?: return null
            val seconds = exp.toDouble()
            if (!seconds.isFinite() || seconds < 0) null else seconds.toLong()
        }.getOrNull()
    }

    /** Build the observability view of [tokens] at [nowSeconds] (epoch seconds). */
    fun info(tokens: AidTokens, nowSeconds: Long): AidSessionInfo {
        val expiresAt = tokens.expiresAt
        val remaining = expiresAt?.let { it - nowSeconds }
        return AidSessionInfo(
            accessTokenExpiresAt = expiresAt,
            refreshTokenExpiresAt = tokens.refreshTokenExpiresAt ?: jwtExp(tokens.refreshToken),
            idTokenExpiresAt = tokens.idTokenExpiresAt ?: jwtExp(tokens.idToken),
            secondsRemaining = remaining,
            expiryKnown = expiresAt != null,
            canRefresh = !tokens.refreshToken.isNullOrBlank(),
        )
    }

    private fun decodeBase64Url(value: String): ByteArray {
        if (value.isEmpty() || value.length % 4 == 1) throw AidException("Invalid base64url encoding")
        val output = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (char in value) {
            val digit = when (char) {
                in 'A'..'Z' -> char.code - 'A'.code
                in 'a'..'z' -> char.code - 'a'.code + 26
                in '0'..'9' -> char.code - '0'.code + 52
                '-' -> 62
                '_' -> 63
                else -> throw AidException("Invalid base64url encoding")
            }
            buffer = (buffer shl 6) or digit
            bits += 6
            if (bits >= 8) {
                bits -= 8
                output.write((buffer shr bits) and 0xff)
            }
        }
        return output.toByteArray()
    }
}
