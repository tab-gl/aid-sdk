package tab.aid.sdk

/** Optional OIDC hints for step-up and risk-based authentication. */
data class AidAuthorizationOptions(
    val prompt: String? = null,
    val loginHint: String? = null,
    val maxAgeSeconds: Long? = null,
    val acrValues: List<String> = emptyList(),
    val uiLocales: List<String> = emptyList(),
    val additionalParameters: Map<String, String> = emptyMap(),
) {
    init {
        if (prompt != null && (prompt.isBlank() || prompt.any { it.isISOControl() })) {
            throw AidConfigurationException("prompt must be non-empty and contain no control characters")
        }
        if (loginHint != null && (loginHint.isBlank() || loginHint.any { it.isISOControl() })) {
            throw AidConfigurationException("loginHint must be non-empty and contain no control characters")
        }
        if (maxAgeSeconds != null && maxAgeSeconds < 0) throw AidConfigurationException("maxAgeSeconds must be non-negative")
        validateTokens("acrValues", acrValues)
        validateTokens("uiLocales", uiLocales)
        val reserved = setOf(
            "client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
            "code_challenge", "code_challenge_method", "code_verifier", "grant_type",
            "request", "request_uri", "prompt", "login_hint", "max_age", "acr_values", "ui_locales",
        )
        additionalParameters.forEach { (key, value) ->
            if (!key.matches(Regex("^[A-Za-z][A-Za-z0-9_.:-]*$")) || key.lowercase() in reserved) {
                throw AidConfigurationException("additionalParameters cannot override reserved or invalid parameter: $key")
            }
            if (value.isEmpty() || value.any { it.isISOControl() }) {
                throw AidConfigurationException("additionalParameters.$key must be non-empty and contain no control characters")
            }
        }
    }

    private fun validateTokens(name: String, values: List<String>) {
        if (values.any { it.isBlank() || it.any { ch -> ch.isWhitespace() || ch.isISOControl() } }) {
            throw AidConfigurationException("$name must contain non-empty values without whitespace")
        }
    }

    /** Builder for callers without named arguments. Unset hints are not sent. */
    class Builder {
        private var prompt: String? = null
        private var loginHint: String? = null
        private var maxAgeSeconds: Long? = null
        private var acrValues: List<String> = emptyList()
        private var uiLocales: List<String> = emptyList()
        private val additionalParameters = linkedMapOf<String, String>()

        fun prompt(value: String?) = apply { prompt = value }
        fun loginHint(value: String?) = apply { loginHint = value }
        fun maxAgeSeconds(value: Long) = apply { maxAgeSeconds = value }
        fun acrValues(vararg values: String) = apply { acrValues = values.toList() }
        fun uiLocales(vararg values: String) = apply { uiLocales = values.toList() }
        fun additionalParameter(name: String, value: String) = apply { additionalParameters[name] = value }

        /** @throws AidConfigurationException when a value is invalid or overrides a protocol parameter. */
        @Throws(AidConfigurationException::class)
        fun build(): AidAuthorizationOptions = AidAuthorizationOptions(
            prompt, loginHint, maxAgeSeconds, acrValues, uiLocales, additionalParameters.toMap(),
        )
    }
}

/** A pushed authorization request (RFC 9126): the `request_uri` for the authorize URL. */
data class AidPushedAuthorization(
    val requestUri: String,
    val expiresInSeconds: Long,
)

data class AuthorizationRequest(
    val url: String,
    val state: String,
    val nonce: String,
    val codeVerifier: String,
    val redirectUri: String,
)
