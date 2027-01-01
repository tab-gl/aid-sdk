package tab.aid.sdk

import org.json.JSONObject

/**
 * Device authorization response (RFC 8628 §3.2), normalized for the app.
 *
 * [deviceCode] is a secret: it is sent only to the token endpoint and must
 * never be logged. [formattedUserCode] is the human-facing grouping
 * (`ABCD-1234`) the provider's page shows; [userCode] is the raw value.
 * [expiresAt] is epoch seconds, like [AidTokens.expiresAt].
 */
data class AidDeviceAuthorization(
    val deviceCode: String,
    val userCode: String,
    val formattedUserCode: String,
    val verificationUri: String,
    val verificationUriComplete: String,
    /** Seconds, as the provider reported them. */
    val expiresInSeconds: Long,
    val expiresAt: Long,
    val intervalSeconds: Long,
)

/**
 * Polling state machine: Pending, then (SlowDown), then ApprovedOnPhone.
 *
 * `PENDING` covers both browser approval and GitHub-style mobile verification
 * (the signed-in Ace ID app confirms with a number match) — on the wire both
 * are `authorization_pending`, so the SDK sees one state. `SLOW_DOWN` means the
 * provider asked for a longer interval; the SDK has already added five
 * seconds. `APPROVED_ON_PHONE` means the token exchange succeeded and a
 * session was stored.
 */
enum class AidDevicePollStatus {
    PENDING,
    SLOW_DOWN,
    APPROVED_ON_PHONE,
}

/** First-class waiting state emitted while a device poll is in flight. */
data class AidDevicePollUpdate(
    val status: AidDevicePollStatus,
    /** The interval the poller will wait before the next attempt, in seconds. */
    val intervalSeconds: Double,
    /** Epoch seconds when the authorization expires. */
    val expiresAt: Long,
)

/**
 * Receives device poll transitions.
 *
 * Called on the thread running the poll: the IO dispatcher for the suspend
 * and Java forms. Must be quick and must not block, but exceptions it throws
 * are ignored so a callback cannot break the sign-in flow.
 */
fun interface AidDevicePollCallback {
    fun onPoll(update: AidDevicePollUpdate)
}

/** RFC 8628 helpers shared by the device methods. */
internal object AidDeviceFlow {
    /** OAuth device-flow error codes returned by the token endpoint (§3.5). */
    val ERROR_CODES = listOf("authorization_pending", "slow_down", "access_denied", "expired_token")

    /**
     * Group a user code the way the provider's page shows it (`ABCD-1234`).
     *
     * The raw code is uppercased, stripped of existing separators, and chunked
     * in groups of four. A code that is already grouped is returned grouped; a
     * short code is returned as-is rather than padded, because padding would
     * change what the person must type.
     */
    fun formatUserCode(userCode: String): String {
        val cleaned = userCode.filter { it.isLetterOrDigit() }.uppercase()
        if (cleaned.isEmpty()) return userCode
        return cleaned.chunked(4).joinToString("-")
    }

    /**
     * Parse and validate a device authorization response (§3.2).
     *
     * Every required field is checked before a code is shown to the person: a
     * malformed response must fail here rather than produce a code that cannot
     * be redeemed. [AidDeviceAuthorization.expiresAt] is derived from the
     * reported `expires_in` so the app can render a countdown without doing
     * its own clock math. [nowSeconds] is epoch seconds.
     */
    fun parseDeviceAuthorization(payload: JSONObject, nowSeconds: Long): AidDeviceAuthorization {
        fun required(name: String): String {
            val value = payload.optString(name)
            if (value.isBlank()) {
                throw AidTokenEndpointException(
                    errorCode = null,
                    message = "Device authorization response is missing \"$name\"",
                )
            }
            return value
        }
        val userCode = required("user_code")
        val expiresIn = payload.optLong("expires_in", -1L)
        if (expiresIn <= 0L) {
            throw AidTokenEndpointException(
                errorCode = null,
                message = "Device authorization response has an invalid \"expires_in\"",
            )
        }
        val interval = payload.optLong("interval", -1L)
        return AidDeviceAuthorization(
            deviceCode = required("device_code"),
            userCode = userCode,
            formattedUserCode = formatUserCode(userCode),
            verificationUri = required("verification_uri"),
            verificationUriComplete = required("verification_uri_complete"),
            expiresInSeconds = expiresIn,
            expiresAt = nowSeconds + expiresIn,
            intervalSeconds = if (interval > 0L) interval else 5L,
        )
    }

    /**
     * Interpret a token-endpoint error body during a device poll.
     *
     * Returns the device error code, or null when the body is not one the
     * poller understands (the caller then treats it as a generic token error).
     * `authorization_pending` and `slow_down` are not failures; the poller
     * handles them as state transitions.
     */
    fun deviceErrorFromPayload(payload: JSONObject): String? {
        val error = payload.optString("error").takeIf { it.isNotBlank() } ?: return null
        return error.takeIf { it in ERROR_CODES }
    }
}
