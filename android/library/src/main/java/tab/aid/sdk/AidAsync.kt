package tab.aid.sdk

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Coroutine-first convenience facade. All blocking OIDC work is dispatched to IO.
 *
 * Obtain it from [AceID.async]. Java callers use the callback and
 * `CompletableFuture` methods on [AceID] instead.
 */
class AidAsync(private val client: AceID) {
    suspend fun login(context: Context): AidSession = client.login(context)

    suspend fun restoreSession(context: Context): AidSessionState =
        client.restoreSession(context)

    suspend fun getAccount(context: Context, cache: Boolean = true): AidUser? =
        client.getAccount(context, cache)

    /** Cross-platform alias of [getAccount]. */
    suspend fun getProfile(context: Context, cache: Boolean = true): AidUser? =
        client.getProfile(context, cache)

    suspend fun currentSession(context: Context): AidSession? =
        withContext(Dispatchers.IO) { client.currentSession(context) }

    suspend fun refreshSession(context: Context): AidSession = client.refreshSession(context)

    /** Whether an authorization transaction is waiting for its callback. */
    fun hasPendingAuthorization(context: Context): Boolean =
        client.hasPendingAuthorization(context)

    suspend fun getValidAccessToken(
        context: Context,
        leewaySeconds: Long = AceID.DEFAULT_TOKEN_LEEWAY_SECONDS,
    ): String? = client.getValidAccessTokenAsync(context, leewaySeconds)

    suspend fun logout(context: Context, revoke: Boolean = true) =
        withContext(Dispatchers.IO) { client.signOut(context, revoke) }

    /** Request a device authorization code for a second screen. See [AceID.requestDeviceAuthorization]. */
    suspend fun requestDeviceAuthorization(context: Context): AidDeviceAuthorization =
        client.requestDeviceAuthorization(context)

    /** Poll until the device authorization is approved. See [AceID.pollDeviceToken]. */
    suspend fun pollDeviceToken(
        context: Context,
        authorization: AidDeviceAuthorization,
        onPoll: AidDevicePollCallback? = null,
        intervalSeconds: Double? = null,
    ): AidSession = client.pollDeviceToken(context, authorization, onPoll, intervalSeconds)

    /** Stop an in-flight device poll. Returns whether one was running. */
    fun cancelDeviceAuthorization(): Boolean = client.cancelDeviceAuthorization()

    /** Adopt tokens obtained elsewhere as this device's session. See [AceID.importSession]. */
    suspend fun importSession(
        context: Context,
        tokens: AidTokens,
        expectedUser: AidUser? = null,
    ): AidSession = client.importSession(context, tokens, expectedUser)

    /** Credential-free expiry view of the stored session, or null when signed out. */
    fun sessionInfo(context: Context): AidSessionInfo? = client.sessionInfo(context)

    suspend fun validateConfiguration(): AidConfigurationReport =
        client.validateConfiguration()
}
