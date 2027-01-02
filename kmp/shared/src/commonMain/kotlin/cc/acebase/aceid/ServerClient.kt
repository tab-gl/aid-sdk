package cc.acebase.aceid

/** Confidential server client, including OIDC back-channel logout validation. */
open class AceIDServerClient(config: AceIDConfig) : AceIDClient(config) {
    init {
        if (config.clientSecret == null && config.clientAssertion == null) throw AceIDError.configuration("clientSecret or clientAssertion is required for a confidential client")
    }
    private val logoutReplayLock = Any()
    private val logoutReplay = mutableMapOf<String, Long>()

    fun serverDiscovery(): Map<String, Any?> = discovery()
    fun authorizationUrl(redirectUri: String, state: String, nonce: String? = null, codeChallenge: String? = null, extra: Map<String, String> = emptyMap()): String {
        if (redirectUri.isBlank() || state.isBlank()) throw AceIDError.configuration("redirectUri and state are required")
        val parameters = linkedMapOf("response_type" to "code", "client_id" to config.clientId, "redirect_uri" to redirectUri, "scope" to config.scope, "state" to state)
        nonce?.let { parameters["nonce"] = it }
        codeChallenge?.let { parameters["code_challenge"] = it; parameters["code_challenge_method"] = "S256" }
        for ((key, value) in extra) {
            if (key.lowercase().contains("client_secret") || key in setOf("code", "error", "redirect_uri")) throw AceIDError.configuration("Unsafe authorization parameter: $key")
            parameters[key] = value
        }
        return AceIDRedirect.appendQuery(discovery()["authorization_endpoint"] as String, parameters)
    }
    fun exchangeCode(code: String, redirectUri: String, codeVerifier: String? = null): AceIDTokens {
        if (code.isBlank() || redirectUri.isBlank()) throw AceIDError.configuration("authorization code and redirectUri are required")
        val form = linkedMapOf("grant_type" to "authorization_code", "code" to code, "redirect_uri" to redirectUri)
        codeVerifier?.let { form["code_verifier"] = it }
        return AceIDTokens.fromOAuth(postForm(discovery()["token_endpoint"] as String, form))
    }
    fun refreshToken(refreshToken: String, requestedScope: String? = null): AceIDTokens {
        if (refreshToken.isBlank()) throw AceIDError.configuration("refresh_token is required")
        val form = linkedMapOf("grant_type" to "refresh_token", "refresh_token" to refreshToken)
        requestedScope?.let { form["scope"] = it }
        return AceIDTokens.fromOAuth(postForm(discovery()["token_endpoint"] as String, form), refreshToken)
    }
    fun verifyIdToken(idToken: String, nonce: String? = null, nonceRequired: Boolean = false, maxAgeSeconds: Long? = null, accessToken: String? = null, code: String? = null, requireHashes: Boolean = false): AceIDUser = AceIDUser.fromClaims(verifyIdToken(idToken, accessToken, code, nonce, nonceRequired, maxAgeSeconds, requireHashes))
    fun userInfo(accessToken: String, tokenType: String? = null): AceIDUser {
        if (accessToken.isBlank()) throw AceIDError.configuration("access_token is required")
        val endpoint = discovery()["userinfo_endpoint"] as? String ?: throw AceIDError.configuration("Missing userinfo_endpoint")
        val response = perform(AceIDHttpRequest("GET", endpoint, mapOf("Accept" to "application/json", "Authorization" to "${if (tokenType.equals("DPoP", true)) "DPoP" else "Bearer"} $accessToken"), timeoutMs = config.requestTimeoutMs))
        if (response.status !in 200..299) throw AceIDError.token("UserInfo request failed")
        return AceIDUser.fromClaims(response.json())
    }

    @Suppress("UNCHECKED_CAST")
    fun verifyLogoutToken(logoutToken: String): Map<String, Any?> {
        val pieces = logoutToken.split('.')
        if (pieces.size != 3) throw AceIDError.token("Logout token must be a compact JWS")
        val header = AceIDJson.parseObject(AceIDPkce.base64UrlDecode(pieces[0]).decodeToString())
        val unverified = AceIDJson.parseObject(AceIDPkce.base64UrlDecode(pieces[1]).decodeToString())
        val typ = header["typ"] as? String
        if (typ != null && typ != "logout+jwt") throw AceIDError.token("Logout token has invalid typ")
        val algorithm = header["alg"] as? String
        if (algorithm == null || algorithm !in config.allowedSigningAlgorithms || algorithm !in AceIDJwtAlgorithms.asymmetric) throw AceIDError.token("Logout token algorithm is not allowed")
        validateLogoutClaims(unverified, header)
        val jwks = jwksDocument()
        val claims = config.platform.verifyJwt(logoutToken, jwks.first, jwks.second, config.issuer, config.clientId, config.allowedSigningAlgorithms, currentTimeMillis() / 1000, config.clockSkewSeconds, false)
        validateLogoutClaims(claims, header)
        val jti = claims["jti"] as String
        config.platform.withLock(logoutReplayLock) {
            val now = currentTimeMillis() / 1000
            val iterator = logoutReplay.entries.iterator()
            while (iterator.hasNext()) if (iterator.next().value < now - 86_400) iterator.remove()
            if (logoutReplay.containsKey(jti)) throw AceIDError.token("Logout token replay detected")
            if (logoutReplay.size >= 10_000) logoutReplay.entries.minByOrNull { it.value }?.let { logoutReplay.remove(it.key) }
            logoutReplay[jti] = now
        }
        return claims
    }
    fun handleBackchannelLogout(logoutToken: String): Map<String, Any?> = verifyLogoutToken(logoutToken)

    private fun validateLogoutClaims(claims: Map<String, Any?>, header: Map<String, Any?>) {
        val events = claims["events"] as? Map<*, *>
        if (events?.get(AceIDLogoutToken.EVENT) !is Map<*, *>) throw AceIDError.token("Logout token is missing back-channel logout event")
        if (claims.containsKey("nonce")) throw AceIDError.token("Logout token must not contain nonce")
        val sub = claims["sub"] as? String; val sid = claims["sid"] as? String
        if (sub.isNullOrEmpty() && sid.isNullOrEmpty()) throw AceIDError.token("Logout token requires sub or sid")
        if ((claims["jti"] as? String).isNullOrEmpty() || claims["iat"] !is Number) throw AceIDError.token("Logout token requires jti and iat")
        val typ = header["typ"] as? String; if (typ != null && typ != "logout+jwt") throw AceIDError.token("Invalid logout token typ")
    }
}

object AceIDLogoutToken {
    const val EVENT = "http://schemas.openid.net/event/backchannel-logout"
    fun validateClaims(claims: Map<String, Any?>, header: Map<String, Any?> = emptyMap()): Map<String, Any?> {
        val events = claims["events"] as? Map<*, *>
        if (events?.get(EVENT) !is Map<*, *>) throw AceIDError.token("Logout token is missing back-channel logout events")
        if (claims.containsKey("nonce")) throw AceIDError.token("Logout token must not contain nonce")
        if ((claims["sub"] as? String).isNullOrEmpty() && (claims["sid"] as? String).isNullOrEmpty()) throw AceIDError.token("Logout token requires sub or sid")
        if ((claims["jti"] as? String).isNullOrEmpty() || claims["iat"] !is Number) throw AceIDError.token("Logout token requires jti and iat")
        val typ = header["typ"] as? String; if (typ != null && typ != "logout+jwt") throw AceIDError.token("Invalid logout token typ")
        return claims
    }
}
