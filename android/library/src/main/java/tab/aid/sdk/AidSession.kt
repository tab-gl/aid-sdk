package tab.aid.sdk

data class AidTokens(
    val accessToken: String,
    val tokenType: String = "Bearer",
    val expiresAt: Long? = null,
    val refreshToken: String? = null,
    val idToken: String? = null,
    val scope: String? = null,
    /** The `expires_in` the provider reported, in seconds; null when absent. */
    val expiresInSeconds: Long? = null,
    /** Epoch seconds when these tokens were received; null for stored sessions from older SDK versions. */
    val obtainedAt: Long? = null,
    /** Epoch seconds when the refresh token expires, when it carries an `exp` claim. */
    val refreshTokenExpiresAt: Long? = null,
    /** Epoch seconds when the ID token expires, when it carries an `exp` claim. */
    val idTokenExpiresAt: Long? = null,
)

data class AidUser(
    val subject: String,
    val claims: Map<String, Any?>,
) {
    val email: String? get() = claims["email"] as? String
    val name: String? get() = claims["name"] as? String
    val picture: String? get() = claims["picture"] as? String
    val username: String?
        get() = (claims["preferred_username"] as? String)?.takeIf { it.isNotBlank() }
            ?: (claims["username"] as? String)?.takeIf { it.isNotBlank() }
}

data class AidSession(
    val tokens: AidTokens,
    val user: AidUser,
) {
    /** Credential-free expiry view of this session. See [AidSessionInfo]. */
    val sessionInfo: AidSessionInfo
        get() = AidSessionExpiry.info(tokens, System.currentTimeMillis() / 1000L)
}
