package tab.aid.sdk

import org.json.JSONObject
import java.net.URLEncoder

/** One device-token poll attempt: approved, still waiting, or asked to slow down. */
internal sealed interface AidDevicePollAttempt {
    data class Approved(val tokens: AidTokens) : AidDevicePollAttempt
    data object Pending : AidDevicePollAttempt
    data object SlowDown : AidDevicePollAttempt
}

internal object AidTokenClient {
    fun exchangeCode(
        configuration: OidcConfiguration,
        clientId: String,
        code: String,
        redirectUri: String,
        codeVerifier: String,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
        headers: Map<String, String> = emptyMap(),
    ): AidTokens {
        val body = form(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to redirectUri,
            "client_id" to clientId,
            "code_verifier" to codeVerifier,
        )
        return post(configuration.tokenEndpoint, body, policy, headers)
    }

    fun refresh(
        configuration: OidcConfiguration,
        clientId: String,
        refreshToken: String,
        scope: String?,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
        headers: Map<String, String> = emptyMap(),
    ): AidTokens {
        val fields = mutableListOf(
            "grant_type" to "refresh_token",
            "refresh_token" to refreshToken,
            "client_id" to clientId,
        )
        if (!scope.isNullOrBlank()) fields += "scope" to scope
        return post(configuration.tokenEndpoint, form(*fields.toTypedArray()), policy, headers)
    }

    /**
     * Request a device authorization (RFC 8628 §3.1). Never retried: the
     * request creates a pending authorization, and a blind retry would strand
     * the first code.
     */
    fun requestDeviceAuthorization(
        configuration: OidcConfiguration,
        clientId: String,
        scope: String,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
        nowSeconds: Long = System.currentTimeMillis() / 1000L,
    ): AidDeviceAuthorization {
        val endpoint = configuration.deviceAuthorizationEndpoint
            ?: throw AidDiscoveryException("OIDC discovery document is missing device_authorization_endpoint")
        val body = form(
            "client_id" to clientId,
            "scope" to scope,
        )
        val response = postFormRaw(endpoint, body, policy, emptyMap())
        if (!response.isSuccessful) {
            throw tokenEndpointError(response, "Device authorization request failed")
        }
        val payload = parseJsonObject(response.body, "Device authorization response is not valid JSON")
        return AidDeviceFlow.parseDeviceAuthorization(payload, nowSeconds)
    }

    /**
     * One device-token poll (§3.4). `authorization_pending` and `slow_down`
     * come back as attempts, not exceptions; terminal denials and every other
     * provider error throw [AidTokenEndpointException] with the OAuth code.
     * Never retried: a timed-out poll may already have redeemed the code.
     */
    fun pollDeviceOnce(
        configuration: OidcConfiguration,
        clientId: String,
        deviceCode: String,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
        headers: Map<String, String> = emptyMap(),
    ): AidDevicePollAttempt {
        val body = form(
            "grant_type" to "urn:ietf:params:oauth:grant-type:device_code",
            "device_code" to deviceCode,
            "client_id" to clientId,
        )
        val response = postFormRaw(configuration.tokenEndpoint, body, policy, headers)
        if (response.isSuccessful) {
            return AidDevicePollAttempt.Approved(parseTokens(response.body))
        }
        val payload = runCatching { JSONObject(response.body) }.getOrNull()
        val deviceError = payload?.let { AidDeviceFlow.deviceErrorFromPayload(it) }
        return when (deviceError) {
            "authorization_pending" -> AidDevicePollAttempt.Pending
            "slow_down" -> AidDevicePollAttempt.SlowDown
            else -> throw tokenEndpointError(response, "OIDC token request failed")
        }
    }

    /**
     * Push the authorization parameters (RFC 9126 §2). Never retried: a PAR
     * request is a stateful POST and a retry would push the same request
     * twice.
     */
    fun pushAuthorization(
        configuration: OidcConfiguration,
        parameters: Map<String, String>,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
    ): AidPushedAuthorization {
        val endpoint = configuration.pushedAuthorizationRequestEndpoint
            ?: throw AidDiscoveryException("OIDC discovery document is missing pushed_authorization_request_endpoint")
        val body = form(*parameters.entries.map { it.key to it.value }.toTypedArray())
        val response = postFormRaw(endpoint, body, policy, emptyMap())
        if (!response.isSuccessful) {
            throw tokenEndpointError(response, "Pushed authorization request failed")
        }
        return parseParResponse(parseJsonObject(response.body, "Pushed authorization response is not valid JSON"))
    }

    /** Validate a PAR success response (§2.2): a `request_uri` is mandatory. */
    internal fun parseParResponse(payload: JSONObject): AidPushedAuthorization {
        val requestUri = payload.optString("request_uri")
        if (requestUri.isBlank()) {
            throw AidTokenEndpointException(
                errorCode = null,
                message = "Pushed authorization response is missing \"request_uri\"",
            )
        }
        val expiresIn = payload.optLong("expires_in", -1L)
        return AidPushedAuthorization(
            requestUri = requestUri,
            expiresInSeconds = if (expiresIn > 0L) expiresIn else 90L,
        )
    }

    /**
     * Revoke a token (RFC 7009). Returns whether the provider accepted the
     * revocation; network failures are reported as false by the caller, never
     * thrown past sign-out. Never retried: revocation is idempotent, but a
     * timed-out attempt may already have landed.
     */
    fun revoke(
        configuration: OidcConfiguration,
        clientId: String,
        token: String,
        tokenTypeHint: String?,
        policy: AidNetworkPolicy = AidNetworkPolicy.standard(),
        headers: Map<String, String> = emptyMap(),
    ): Boolean {
        val endpoint = configuration.revocationEndpoint ?: return false
        val fields = mutableListOf(
            "token" to token,
            "client_id" to clientId,
        )
        if (!tokenTypeHint.isNullOrBlank()) fields += "token_type_hint" to tokenTypeHint
        val response = postFormRaw(endpoint, form(*fields.toTypedArray()), policy, headers)
        return response.isSuccessful
    }

    private fun post(
        endpoint: String,
        body: String,
        policy: AidNetworkPolicy,
        headers: Map<String, String>,
    ): AidTokens {
        // Never retried: an authorization code is single-use and a rotating
        // refresh token may already have been redeemed by a timed-out attempt.
        val response = postFormRaw(endpoint, body, policy, headers)
        if (!response.isSuccessful) {
            throw tokenEndpointError(response, "OIDC token request failed")
        }
        return parseTokens(response.body)
    }

    private fun postFormRaw(
        endpoint: String,
        body: String,
        policy: AidNetworkPolicy,
        headers: Map<String, String>,
    ): AidHttpResponse {
        val allHeaders = mutableMapOf(
            "Accept" to "application/json",
            "Content-Type" to "application/x-www-form-urlencoded",
        )
        allHeaders.putAll(headers)
        return try {
            AidHttp.postForm(
                endpoint = endpoint,
                body = body,
                headers = allHeaders,
                policy = policy,
                retryable = false,
            )
        } catch (e: AidException) {
            throw AidException("OIDC token request failed", e)
        }
    }

    private fun tokenEndpointError(response: AidHttpResponse, prefix: String): AidTokenEndpointException {
        val payload = runCatching { JSONObject(response.body) }.getOrNull()
        val error = payload?.optString("error")?.takeIf { it.isNotBlank() }
        val description = payload?.optString("error_description")?.takeIf { it.isNotBlank() }
        return AidTokenEndpointException(
            errorCode = error,
            message = prefix + ": HTTP " + response.status +
                (error?.let { " ($it)" } ?: "") +
                (description?.let { " (provider description redacted)" } ?: ""),
        )
    }

    private fun parseJsonObject(json: String, message: String): JSONObject =
        try {
            JSONObject(json)
        } catch (e: Exception) {
            throw AidException(message, e)
        }

    private fun parseTokens(json: String): AidTokens {
        val value = try {
            JSONObject(json)
        } catch (e: Exception) {
            throw AidException("OIDC token response is not valid JSON", e)
        }

        val accessToken = value.optString("access_token")
        if (accessToken.isBlank()) {
            throw AidException("OIDC token response is missing access_token")
        }

        val nowSeconds = System.currentTimeMillis() / 1000L
        val expiresIn = value.optLong("expires_in", -1L)
        val expiresAt = if (expiresIn >= 0) nowSeconds + expiresIn else null
        val refreshToken = value.optString("refresh_token").takeIf { it.isNotBlank() }
        val idToken = value.optString("id_token").takeIf { it.isNotBlank() }

        return AidTokens(
            accessToken = accessToken,
            tokenType = value.optString("token_type", "Bearer"),
            expiresAt = expiresAt,
            refreshToken = refreshToken,
            idToken = idToken,
            scope = value.optString("scope").takeIf { it.isNotBlank() },
            expiresInSeconds = expiresIn.takeIf { it >= 0 },
            obtainedAt = nowSeconds,
            refreshTokenExpiresAt = AidSessionExpiry.jwtExp(refreshToken),
            idTokenExpiresAt = AidSessionExpiry.jwtExp(idToken),
        )
    }

    private fun form(vararg fields: Pair<String, String>): String =
        fields.joinToString("&") {
            URLEncoder.encode(it.first, "UTF-8") + "=" + URLEncoder.encode(it.second, "UTF-8")
        }
}
