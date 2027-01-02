package cc.acebase.aceid

/** Common KMP models; platform-specific keys and transports stay behind adapters. */
data class AceIDConfig(
    var issuer: String,
    val clientId: String,
    val redirectUri: String? = null,
    val clientSecret: String? = null,
    val clientAssertion: ClientAssertion? = null,
    val scope: String = "openid profile email",
    val storage: AceIDStorage = MemoryStorage(),
    val httpTransport: HttpTransport? = null,
    val platform: AceIDPlatform = defaultPlatform(),
    val dpop: Boolean = false,
    val dpopKeyPersistence: DpopPersistence? = null,
    val persistDpopKey: Boolean = false,
    val clockSkewSeconds: Long = 60,
    val requestTimeoutMs: Long = 10_000,
    val allowedSigningAlgorithms: List<String> = AceIDJwtAlgorithms.asymmetric,
    val additionalRedirectOrigins: List<String> = emptyList(),
    val usePar: Boolean = true,
    val maxRetries: Int = 2,
) {
    init {
        require(issuer.isNotBlank() && clientId.isNotBlank()) { "issuer and clientId are required" }
        issuer = AceIDRedirect.normalizeIssuer(issuer)
        redirectUri?.let { value ->
            val uri = AceIDUrl.parse(value)
            require(uri.scheme == "https" || uri.scheme == "http" && AceIDRedirect.isLoopback(uri.host)) { "redirectUri must use HTTPS or loopback HTTP" }
            require(!value.contains('@') && uri.fragment == null) { "redirectUri must not contain credentials or a fragment" }
        }
        require(requestTimeoutMs > 0 && clockSkewSeconds >= 0 && maxRetries in 0..5) { "invalid timeout, retry or clock settings" }
        require(!persistDpopKey || dpopKeyPersistence != null || platform.dpopPersistence != null) { "persistDpopKey requires a DPoP persistence adapter" }
    }
}

data class ClientAssertion(
    val privateKey: Any,
    val algorithm: String,
    val keyId: String? = null,
    val lifetimeSeconds: Long = 300,
) {
    init { require(lifetimeSeconds in 1..600) { "client assertion lifetime must be 1..600" } }
}

data class AuthorizationOptions(
    val prompt: String? = null,
    val loginHint: String? = null,
    val maxAge: Long? = null,
    val acrValues: List<String>? = null,
    val uiLocales: List<String>? = null,
    val claims: Map<String, Any?>? = null,
    val responseMode: String? = null,
    val additionalParameters: Map<String, String> = emptyMap(),
    val returnTo: String? = null,
) {
    init { require(responseMode == null || responseMode in setOf("query", "form_post")) { "invalid responseMode" } }
    fun toParameters(): Map<String, String> = buildMap {
        prompt?.let { put("prompt", it) }; loginHint?.let { put("login_hint", it) }; maxAge?.let { put("max_age", it.toString()) }
        acrValues?.let { put("acr_values", it.joinToString(" ")) }; uiLocales?.let { put("ui_locales", it.joinToString(" ")) }
        claims?.let { put("claims", AceIDJson.stringify(it)) }; responseMode?.let { put("response_mode", it) }; putAll(additionalParameters)
    }
}

data class AceIDTokens(
    val accessToken: String,
    val tokenType: String = "Bearer",
    val idToken: String? = null,
    val refreshToken: String? = null,
    val expiresIn: Long? = null,
    val expiresAt: Long? = null,
    val obtainedAt: Long = currentTimeMillis(),
    val scope: String? = null,
) {
    companion object {
        fun fromOAuth(value: Map<String, Any?>, previousRefreshToken: String? = null): AceIDTokens {
            val access = value["access_token"] as? String ?: throw AceIDError.token("access_token is required")
            val expires = (value["expires_in"] as? Number)?.toLong()?.takeIf { it >= 0 }
            val obtained = currentTimeMillis()
            return AceIDTokens(access, value["token_type"] as? String ?: "Bearer", value["id_token"] as? String,
                value["refresh_token"] as? String ?: previousRefreshToken, expires, expires?.let { obtained + it * 1000 }, obtained, value["scope"] as? String)
        }
        fun fromExport(value: Map<String, Any?>): AceIDTokens = AceIDTokens(
            value["accessToken"] as? String ?: throw AceIDError.token("accessToken is required"), value["tokenType"] as? String ?: "Bearer",
            value["idToken"] as? String, value["refreshToken"] as? String, (value["expiresIn"] as? Number)?.toLong(),
            (value["expiresAt"] as? Number)?.toLong(), (value["obtainedAt"] as? Number)?.toLong() ?: currentTimeMillis(), value["scope"] as? String)
        fun fromMap(value: Map<String, Any?>): AceIDTokens = fromExport(value)
    }
    fun toMap(): Map<String, Any?> = buildMap {
        put("accessToken", accessToken); put("tokenType", tokenType); idToken?.let { put("idToken", it) }; refreshToken?.let { put("refreshToken", it) }
        expiresIn?.let { put("expiresIn", it) }; expiresAt?.let { put("expiresAt", it) }; put("obtainedAt", obtainedAt); scope?.let { put("scope", it) }
    }
}

data class AceIDUser(val sub: String, val claims: Map<String, Any?> = emptyMap()) {
    companion object { fun fromClaims(claims: Map<String, Any?>): AceIDUser = AceIDUser(claims["sub"] as? String ?: throw AceIDError.token("sub is required"), claims) }
    operator fun get(name: String): Any? = claims[name]
}

data class AceIDSession(
    val user: AceIDUser,
    val tokens: AceIDTokens,
    val nonce: String? = null,
    val authTime: Long? = null,
    val issuer: String? = null,
    val clientId: String? = null,
    val sid: String? = null,
) {
    fun toMap(): Map<String, Any?> = buildMap {
        put("user", user.claims + ("sub" to user.sub)); put("tokens", tokens.toMap()); nonce?.let { put("nonce", it) }; authTime?.let { put("authTime", it) }
        issuer?.let { put("issuer", it) }; clientId?.let { put("clientId", it) }; sid?.let { put("sid", it) }
    }
    companion object {
        @Suppress("UNCHECKED_CAST")
        fun fromMap(value: Map<String, Any?>): AceIDSession = AceIDSession(
            AceIDUser.fromClaims(value["user"] as Map<String, Any?>), AceIDTokens.fromExport(value["tokens"] as Map<String, Any?>),
            value["nonce"] as? String, (value["authTime"] as? Number)?.toLong(), value["issuer"] as? String, value["clientId"] as? String, value["sid"] as? String)
    }
}

data class AceIDAuthorizationRequest(val authorizationUrl: String, val state: String, val nonce: String, val codeVerifier: String, val codeChallenge: String)
data class AceIDCallbackResult(val session: AceIDSession, val returnTo: String? = null) { val user get() = session.user; val tokens get() = session.tokens }
data class AceIDSessionState(val status: String, val session: AceIDSession? = null, val error: Throwable? = null)
data class AceIDIntrospectionResult(val active: Boolean, val claims: Map<String, Any?>)
data class DevicePollUpdate(val status: String, val intervalSeconds: Double, val expiresAt: Long) {
    companion object {
        const val PENDING = "Pending"
        const val SLOW_DOWN = "SlowDown"
        const val APPROVED = "ApprovedOnPhone"
    }
}

data class DeviceAuthorization(
    val deviceCode: String, val userCode: String, val formattedUserCode: String, val verificationUri: String,
    val verificationUriComplete: String, val expiresIn: Double, val expiresAt: Long, val intervalSeconds: Double,
) {
    companion object {
        fun fromOAuth(value: Map<String, Any?>): DeviceAuthorization = fromOAuth(value, currentTimeMillis())
        fun fromOAuth(value: Map<String, Any?>, nowMs: Long): DeviceAuthorization {
            fun required(key: String): String = (value[key] as? String)?.takeIf { it.isNotEmpty() }
                ?: throw AceIDError.token("Device authorization response is missing $key")
            val deviceCode = required("device_code")
            val code = required("user_code")
            val verificationUri = required("verification_uri")
            val verificationUriComplete = required("verification_uri_complete")
            val expires = (value["expires_in"] as? Number)?.toDouble()
            if (expires == null || !expires.isFinite() || expires <= 0) throw AceIDError.token("Invalid device expires_in")
            val reportedInterval = (value["interval"] as? Number)?.toDouble()
            val interval = if (reportedInterval != null && reportedInterval.isFinite() && reportedInterval > 0) reportedInterval else 5.0
            return DeviceAuthorization(deviceCode, code, formatUserCode(code), verificationUri, verificationUriComplete,
                expires, nowMs + (expires * 1000).toLong(), interval)
        }
        fun errorFromPayload(value: Map<String, Any?>): String? {
            val error = value["error"] as? String
            if (error != null && error in setOf("authorization_pending", "slow_down", "access_denied", "expired_token")) return error
            return null
        }
        fun formatUserCode(userCode: String): String {
            val cleaned = userCode.filter { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' }.uppercase()
            if (cleaned.isEmpty()) return userCode
            return cleaned.chunked(4).joinToString("-")
        }
    }
}

class AceIDError(message: String, val code: String, cause: Throwable? = null, val oauthError: String? = null) : RuntimeException(message, cause) {
    companion object {
        fun configuration(message: String) = AceIDError(message, "CONFIGURATION_ERROR")
        fun token(message: String) = AceIDError(message, "TOKEN_ERROR")
        fun token(message: String, oauthError: String) = AceIDError(message, "TOKEN_ERROR", oauthError = oauthError)
        fun callback(message: String) = AceIDError(message, "CALLBACK_ERROR")
        fun network(message: String, cause: Throwable? = null) = AceIDError(message, "NETWORK_ERROR", cause)
        fun storage(message: String, cause: Throwable? = null) = AceIDError(message, "STORAGE_ERROR", cause)
    }
}

object AceIDJwtAlgorithms {
    val asymmetric = listOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")
}
