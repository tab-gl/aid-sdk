package cc.acebase.aceid

/** Versioned session envelope. Import still verifies the ID token and tenant. */
object AceIDSessionExport {
    const val FORMAT = "ace-id-session"
    const val VERSION = 1
    private const val MAX_EXPORT_BYTES = 1024 * 1024

    fun serialize(session: AceIDSession): String =
        AceIDJson.stringify(mapOf("format" to FORMAT, "version" to VERSION, "session" to session.toMap()))

    fun parse(raw: String): AceIDSession {
        if (raw.isEmpty() || raw.encodeToByteArray().size > MAX_EXPORT_BYTES) {
            throw AceIDError.token("Session export is empty or too large")
        }
        try {
            val envelope = AceIDJson.parseObject(raw)
            val version = envelope["version"] as? Number
            if (envelope["format"] != FORMAT || version?.toDouble() != VERSION.toDouble()) {
                throw AceIDError.token("Unsupported session export format")
            }
            val session = envelope["session"] as? Map<*, *> ?: throw AceIDError.token("Session export is missing its session payload")
            val user = session["user"] as? Map<*, *> ?: throw AceIDError.token("Session export has an invalid user payload")
            val tokens = session["tokens"] as? Map<*, *> ?: throw AceIDError.token("Session export has an invalid tokens payload")
            if ((user["sub"] as? String).isNullOrEmpty()) throw AceIDError.token("Session export has an invalid user payload")
            if ((tokens["accessToken"] as? String).isNullOrEmpty() || (tokens["tokenType"] as? String).isNullOrEmpty()) {
                throw AceIDError.token("Session export is missing required token fields")
            }
            for (field in listOf("issuer", "clientId", "nonce", "sid")) {
                if (session.containsKey(field) && (session[field] as? String).isNullOrEmpty()) {
                    throw AceIDError.token("Session export $field must be a non-empty string")
                }
            }
            @Suppress("UNCHECKED_CAST")
            return AceIDSession.fromMap(session as Map<String, Any?>)
        } catch (e: AceIDError) {
            throw e
        } catch (e: Exception) {
            throw AceIDError("Invalid session export", "TOKEN_ERROR", e)
        }
    }

    fun assertTenant(session: AceIDSession, issuer: String, clientId: String) {
        if (session.issuer != issuer || session.clientId != clientId) {
            throw AceIDError.token("Exported session belongs to a different issuer or client")
        }
    }
}
