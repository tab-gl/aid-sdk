package cc.acebase.aceid

import kotlin.math.round

/** RFC 9126 pushed authorization requests with bounded, hinted retries. */
object AceIDPar {
    private const val MAX_RETRY_DELAY_MS = 2_000L

    fun request(
        config: AceIDConfig,
        endpoint: String,
        authorizationEndpoint: String,
        parameters: Map<String, String>,
        requestFactory: (String, Map<String, String>) -> AceIDHttpRequest,
        sender: (AceIDHttpRequest) -> AceIDHttpResponse,
        sleeper: (Long) -> Unit = { delay(it) },
    ): String {
        try {
            val form = LinkedHashMap(parameters)
            form["client_id"] = config.clientId
            val request = requestFactory(endpoint, form)
            var response = sender(request)
            var retries = 0
            while ((response.status == 429 || response.status == 503) && retries < config.maxRetries) {
                val retryAfter = AceIDHttpPolicy.parseRetryAfterMs(response.header("Retry-After"), currentTimeMillis()) ?: break
                sleeper(delayMs(config, retryAfter))
                response = sender(request)
                retries++
            }
            if (response.status !in 200..299) throw AceIDError.token("Pushed authorization request failed: HTTP ${response.status}")
            val payload = try { response.json() } catch (e: Exception) {
                throw AceIDError("Invalid PAR response", "TOKEN_ERROR", e)
            }
            val requestUri = payload["request_uri"] as? String
            if (requestUri.isNullOrEmpty()) throw AceIDError.token("PAR response is missing request_uri")
            return AceIDRedirect.appendQuery(authorizationEndpoint, mapOf("client_id" to config.clientId, "request_uri" to requestUri))
        } catch (e: AceIDError) {
            throw e
        } catch (e: Exception) {
            throw AceIDError.network("Pushed authorization request failed", e)
        }
    }

    private fun delayMs(config: AceIDConfig, retryAfterMs: Long): Long {
        val capped = minOf(retryAfterMs, MAX_RETRY_DELAY_MS)
        if (capped == 0L) return 0
        val bytes = config.platform.randomBytes(4)
        var random = 0L
        for (byte in bytes) random = (random shl 8) or (byte.toInt() and 255).toLong()
        val jitter = 0.5 + random / 4_294_967_296.0 * 0.5
        return maxOf(1L, round(capped * jitter).toLong())
    }
}
