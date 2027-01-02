package cc.acebase.aceid

/** RFC 7662 response validation shared by provider introspection calls and conformance tests. */
object AceIDIntrospection {
    fun parse(payload: Map<String, Any?>, clientId: String, nowSeconds: Double): AceIDIntrospectionResult {
        val active = payload["active"] as? Boolean
            ?: throw AceIDError.token("Introspection response requires a boolean active claim")
        if (clientId.isEmpty() || !nowSeconds.isFinite()) {
            throw AceIDError.configuration("Introspection requires a client ID and finite clock")
        }
        for (field in listOf("sub", "scope", "iss", "token_type", "username")) {
            if (payload.containsKey(field) && payload[field] !is String) {
                throw AceIDError.token("Introspection $field claim must be a string")
            }
        }
        if (payload.containsKey("client_id")) {
            val value = payload["client_id"] as? String
            if (value.isNullOrEmpty() || value != clientId) {
                throw AceIDError.token("Introspection client_id does not match this client")
            }
        }
        if (payload.containsKey("aud")) {
            val value = payload["aud"]
            val audiences = if (value is String) listOf(value) else value as? List<*>
            if (audiences.isNullOrEmpty() || audiences.any { it !is String || it.isEmpty() } || clientId !in audiences) {
                throw AceIDError.token("Introspection audience does not match this client")
            }
        }
        var exp: Double? = null
        var nbf: Double? = null
        for (field in listOf("exp", "iat", "nbf")) {
            if (!payload.containsKey(field)) continue
            val value = payload[field] as? Number
            if (value == null || !value.toDouble().isFinite()) {
                throw AceIDError.token("Introspection $field claim must be a valid timestamp")
            }
            if (field == "exp") exp = value.toDouble()
            if (field == "nbf") nbf = value.toDouble()
        }
        val effectiveActive = active && (exp == null || exp > nowSeconds) && (nbf == null || nbf <= nowSeconds)
        return AceIDIntrospectionResult(effectiveActive, LinkedHashMap(payload))
    }
}
