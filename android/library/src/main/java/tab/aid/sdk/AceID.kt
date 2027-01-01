package tab.aid.sdk

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.browser.customtabs.CustomTabsIntent
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.security.MessageDigest
import java.io.Closeable
import java.net.URI
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Native Android entry point for ace-id-sdk.
 *
 * Synchronous methods are retained for compatibility. New application code should
 * prefer the suspend APIs so all blocking network and crypto work runs on IO.
 *
 * Every suspend function has two counterparts for Java:
 *
 * - An overload taking an [AidResultCallback]. It returns at once and calls the
 *   callback exactly once on the callback executor (the main thread by default,
 *   see [Builder.callbackExecutor]). It cannot be cancelled.
 * - A `...Future` method returning a `CompletableFuture` (API 24+). It completes
 *   on a background thread, exceptionally with the same [AidException] subclass
 *   the suspend function throws. Cancelling it stops waiting for the result, but
 *   a token request already on the wire is allowed to finish and is stored,
 *   because abandoning a rotated refresh token would end the session.
 */
class AceID @JvmOverloads constructor(
    val issuer: String,
    val clientId: String,
    val redirectUri: String,
    val scope: String = "openid profile email",
    val discoveryCacheTtlMs: Long = DEFAULT_DISCOVERY_CACHE_TTL_MS,
    val accountCacheTtlMs: Long = DEFAULT_ACCOUNT_CACHE_TTL_MS,
    val tokenLeewaySeconds: Long = DEFAULT_TOKEN_LEEWAY_SECONDS,
    /** Timeouts and retry budget for every network call. */
    val networkPolicy: AidNetworkPolicy = AidNetworkPolicy.standard(),
    /** Opt in to RFC 9449 DPoP sender-constrained tokens. Off by default. */
    val dpop: Boolean = false,
    /**
     * Seconds before access-token expiry at which an observer-armed client
     * refreshes proactively. `0` disables proactive refresh.
     */
    val refreshAheadSeconds: Long = DEFAULT_REFRESH_AHEAD_SECONDS,
) {
    private val normalizedIssuer: String = OidcDiscovery.normalizeIssuer(issuer)
    private val refreshMutex = Mutex()
    private val refreshLock = Any()
    @Volatile private var activeLoginCallback: AidSessionCallback? = null
    private val accountState = MutableStateFlow<AidUser?>(null)
    private val sessionStateFlow = MutableStateFlow<AidSessionState>(AidSessionState.Unauthenticated)
    private val callbackScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var memoryDiscovery: Pair<OidcConfiguration, Long>? = null
    @Volatile private var callbackExecutor: Executor =
        Executor { command -> Handler(Looper.getMainLooper()).post(command) }
    @Volatile private var eventLogger: AidEventLogger? = null
    private val bridge = AidJavaBridge(callbackScope, { callbackExecutor }, { eventLogger })
    private val dpopKeyPair: AidDpopKeyPair? = if (dpop) AidDpopKeyPair.create() else null
    private val devicePollEpoch = AtomicLong(0L)
    private val activeDevicePollEpoch = AtomicLong(-1L)
    @Volatile private var lastSignOutRevokedValue = false
    @Volatile private var proactiveRefreshArmed = false
    @Volatile private var lastProactiveAttemptMs = 0L

    /** Whether the provider accepted the most recent [signOut] revocation. */
    val lastSignOutRevoked: Boolean get() = lastSignOutRevokedValue

    /** Coroutine-first facade over this client. */
    val async: AidAsync = AidAsync(this)

    companion object {
        const val DEFAULT_TRANSACTION_TTL_MS = 10 * 60 * 1000L
        const val MAX_TRANSACTION_FUTURE_SKEW_MS = 60 * 1000L
        const val DEFAULT_DISCOVERY_CACHE_TTL_MS = 6 * 60 * 60 * 1000L
        const val DEFAULT_ACCOUNT_CACHE_TTL_MS = 30 * 1000L
        const val DEFAULT_TOKEN_LEEWAY_SECONDS = 60L
        const val DEFAULT_SCOPE = "openid profile email"
        const val DEFAULT_REFRESH_AHEAD_SECONDS = 120L
        private const val PROACTIVE_RETRY_MS = 30_000L
    }

    /**
     * Builder for callers without named arguments.
     *
     * Unset values keep the constructor defaults. [build] applies the same
     * validation as the constructor.
     */
    class Builder(
        private val issuer: String,
        private val clientId: String,
        private val redirectUri: String,
    ) {
        private var scope = DEFAULT_SCOPE
        private var discoveryCacheTtlMs = DEFAULT_DISCOVERY_CACHE_TTL_MS
        private var accountCacheTtlMs = DEFAULT_ACCOUNT_CACHE_TTL_MS
        private var tokenLeewaySeconds = DEFAULT_TOKEN_LEEWAY_SECONDS
        private var networkPolicy = AidNetworkPolicy.standard()
        private var dpop = false
        private var refreshAheadSeconds = DEFAULT_REFRESH_AHEAD_SECONDS
        private var callbackExecutor: Executor? = null
        private var logger: AidEventLogger? = null

        fun scope(value: String) = apply { scope = value }
        fun discoveryCacheTtlMs(value: Long) = apply { discoveryCacheTtlMs = value }
        fun accountCacheTtlMs(value: Long) = apply { accountCacheTtlMs = value }
        fun tokenLeewaySeconds(value: Long) = apply { tokenLeewaySeconds = value }
        fun networkPolicy(value: AidNetworkPolicy) = apply { networkPolicy = value }

        /** Opt in to RFC 9449 DPoP sender-constrained tokens. Off by default. */
        fun dpop(value: Boolean) = apply { dpop = value }

        /** Seconds before expiry at which an observer-armed client refreshes proactively. */
        fun refreshAheadSeconds(value: Long) = apply { refreshAheadSeconds = value }

        /**
         * Where callbacks and observers run. Defaults to the main thread.
         *
         * Use a serial executor: a pool may deliver observer updates out of order.
         */
        fun callbackExecutor(value: Executor) = apply { callbackExecutor = value }

        /** Receives secret-free diagnostics. Off by default. */
        fun logger(value: AidEventLogger) = apply { logger = value }

        /** @throws AidException when the configuration is invalid. */
        @Throws(AidException::class)
        fun build(): AceID = AceID(
            issuer, clientId, redirectUri, scope, discoveryCacheTtlMs,
            accountCacheTtlMs, tokenLeewaySeconds, networkPolicy, dpop,
            refreshAheadSeconds,
        ).also { client ->
            callbackExecutor?.let { client.callbackExecutor = it }
            client.eventLogger = logger
        }
    }

    init {
        if (clientId.isBlank()) throw AidConfigurationException("clientId must not be blank")
        if (redirectUri.isBlank()) throw AidConfigurationException("redirectUri must not be blank")
        if (scope.isBlank()) throw AidConfigurationException("scope must not be blank")
        if (discoveryCacheTtlMs <= 0) throw AidConfigurationException("discoveryCacheTtlMs must be > 0")
        if (accountCacheTtlMs < 0) throw AidConfigurationException("accountCacheTtlMs must not be negative")
        if (tokenLeewaySeconds < 0) throw AidConfigurationException("tokenLeewaySeconds must not be negative")
        if (refreshAheadSeconds < 0) throw AidConfigurationException("refreshAheadSeconds must not be negative")
        validateRedirectUri(redirectUri)
    }

    fun discover(): OidcConfiguration {
        val now = System.currentTimeMillis()
        memoryDiscovery?.takeIf { it.second > now }?.let { return it.first }
        val configuration = OidcDiscovery.fetch(normalizedIssuer, networkPolicy)
        memoryDiscovery = configuration to (now + discoveryCacheTtlMs)
        return configuration
    }

    @JvmOverloads
    fun discover(context: Context, forceRefresh: Boolean = false): OidcConfiguration =
        AidDiscoveryCache(context, normalizedIssuer, clientId, discoveryCacheTtlMs, networkPolicy)
            .get(forceRefresh)

    @JvmOverloads
    fun createAuthorizationRequest(configuration: OidcConfiguration, options: AidAuthorizationOptions = AidAuthorizationOptions()): AuthorizationRequest {
        require(configuration.issuer == normalizedIssuer) {
            "OIDC configuration issuer does not match this client"
        }
        if (
            configuration.codeChallengeMethodsSupported.isNotEmpty() &&
            !configuration.codeChallengeMethodsSupported.contains("S256")
        ) {
            throw AidDiscoveryException("OIDC provider does not advertise PKCE S256 support")
        }

        val state = Pkce.randomString()
        val nonce = Pkce.randomString()
        val codeVerifier = Pkce.createCodeVerifier()
        val codeChallenge = Pkce.createCodeChallenge(codeVerifier)

        val parameters = linkedMapOf(
            "response_type" to "code",
            "client_id" to clientId,
            "redirect_uri" to redirectUri,
            "scope" to scope,
            "state" to state,
            "nonce" to nonce,
            "code_challenge" to codeChallenge,
            "code_challenge_method" to "S256",
        )
        options.prompt?.let { parameters["prompt"] = it }
        options.loginHint?.let { parameters["login_hint"] = it }
        options.maxAgeSeconds?.let { parameters["max_age"] = it.toString() }
        if (options.acrValues.isNotEmpty()) parameters["acr_values"] = options.acrValues.joinToString(" ")
        if (options.uiLocales.isNotEmpty()) parameters["ui_locales"] = options.uiLocales.joinToString(" ")
        options.additionalParameters.toSortedMap().forEach { (key, value) -> parameters[key] = value }

        val url = if (configuration.pushedAuthorizationRequestEndpoint != null) {
            // RFC 9126: push the parameters to the PAR endpoint first, so the
            // browser URL carries only request_uri and cannot be tampered with.
            val pushed = AidTokenClient.pushAuthorization(configuration, parameters, networkPolicy)
            parAuthorizationUrl(
                configuration.authorizationEndpoint,
                Uri.encode(clientId),
                Uri.encode(pushed.requestUri),
            )
        } else {
            val builder = Uri.parse(configuration.authorizationEndpoint).buildUpon()
            parameters.forEach { (key, value) -> builder.appendQueryParameter(key, value) }
            builder.build().toString()
        }

        return AuthorizationRequest(url, state, nonce, codeVerifier, redirectUri)
    }

    /**
     * Builds the authorization request and stores its PKCE transaction, without opening
     * a browser.
     *
     * For a sign-in that is completed inside the app — a passkey sheet, a native
     * approval — where the browser handoff would be noise. The request carries
     * `url`, `state`, `nonce`, `codeVerifier` and `redirectUri`; when the app has the
     * code back, it calls [handleCallbackAsync] with `redirectUri?code=…&state=…`, the
     * same callback the browser redirect would have delivered.
     */
    @JvmOverloads
    fun prepareAuthorization(
        context: Context,
        configuration: OidcConfiguration = discover(context),
        options: AidAuthorizationOptions = AidAuthorizationOptions(),
    ): AuthorizationRequest {
        val request = createAuthorizationRequest(configuration, options)
        AidSecureStorage(context, normalizedIssuer, clientId).put(
            "transaction",
            AidTransaction(
                state = request.state,
                nonce = request.nonce,
                codeVerifier = request.codeVerifier,
                redirectUri = request.redirectUri,
                createdAt = System.currentTimeMillis(),
                    maxAgeSeconds = options.maxAgeSeconds,
            ).toJson(),
        )
        return request
    }

    @JvmOverloads
    fun startAuthorization(
        context: Context,
        configuration: OidcConfiguration = discover(context),
        options: AidAuthorizationOptions = AidAuthorizationOptions(),
    ): AuthorizationRequest {
        val request = prepareAuthorization(context, configuration, options)
        CustomTabsIntent.Builder().build().launchUrl(context, Uri.parse(request.url))
        return request
    }

    @JvmOverloads
    fun login(context: Context, callback: AidSessionCallback, options: AidAuthorizationOptions = AidAuthorizationOptions()) {
        if (activeLoginCallback != null) {
            dispatchCallback(callback) { onError(AidException("An Ace ID login is already in progress")) }
            return
        }
        activeLoginCallback = callback
        callbackScope.launch {
            try {
                startAuthorizationAsync(context, options)
            } catch (e: Throwable) {
                if (activeLoginCallback === callback) activeLoginCallback = null
                dispatchCallback(callback) { onError(e) }
            }
        }
    }

    private suspend fun startAuthorizationAsync(context: Context, options: AidAuthorizationOptions = AidAuthorizationOptions()): AuthorizationRequest {
        val configuration = withContext(Dispatchers.IO) { discover(context) }
        val request = createAuthorizationRequest(configuration, options)
        withContext(Dispatchers.IO) {
            AidSecureStorage(context, normalizedIssuer, clientId).put(
                "transaction",
                AidTransaction(
                    state = request.state,
                    nonce = request.nonce,
                    codeVerifier = request.codeVerifier,
                    redirectUri = request.redirectUri,
                    createdAt = System.currentTimeMillis(),
                    maxAgeSeconds = options.maxAgeSeconds,
                ).toJson(),
            )
        }
        withContext(kotlinx.coroutines.Dispatchers.Main.immediate) {
            CustomTabsIntent.Builder().build().launchUrl(context, Uri.parse(request.url))
        }
        return request
    }

    suspend fun handleCallbackAsync(context: Context, callbackUri: Uri): AidSession =
        withContext(Dispatchers.IO) { handleCallback(context, callbackUri) }

    suspend fun login(context: Context): AidSession = login(context, AidAuthorizationOptions())

    suspend fun login(context: Context, options: AidAuthorizationOptions): AidSession =
        suspendCancellableCoroutine { continuation ->
            val callback = object : AidSessionCallback {
                override fun onSuccess(session: AidSession) {
                    if (continuation.isActive) continuation.resume(session)
                }

                override fun onError(error: Throwable) {
                    if (continuation.isActive) continuation.resumeWithException(error)
                }
            }
            login(context, callback, options)
            continuation.invokeOnCancellation { if (activeLoginCallback === callback) activeLoginCallback = null }
        }

    fun handleCallback(context: Context, callbackUri: Uri): AidSession {
        val storage = AidSecureStorage(context, normalizedIssuer, clientId)
        val state = callbackUri.getQueryParameter("state")
            ?: throw AidException("Authorization callback is missing state")

        val transactionJson = storage.get("transaction")
            ?: run {
                val error = AidException("No pending authorization transaction")
                notifyLoginFailure(error)
                throw error
            }
        val transaction = try {
            AidTransaction.fromJson(transactionJson)
        } catch (error: Exception) {
            // A malformed local transaction cannot be safely matched to this callback.
            storage.remove("transaction")
            val failure = AidException("Stored authorization transaction is invalid", error)
            notifyLoginFailure(failure)
            throw failure
        }

        if (!MessageDigest.isEqual(
                transaction.state.toByteArray(Charsets.UTF_8),
                state.toByteArray(Charsets.UTF_8),
            )
        ) {
            // Unmatched callbacks must not cancel a legitimate login in progress.
            throw AidException("Authorization state does not match the pending transaction")
        }

        fun failMatchedCallback(error: Throwable): Nothing {
            storage.remove("transaction")
            notifyLoginFailure(error)
            throw error
        }

        if (!transaction.hasValidTimestamp()) {
            failMatchedCallback(AidException("Authorization transaction has an invalid timestamp or has expired"))
        }

        val providerError = callbackUri.getQueryParameter("error")
        if (!providerError.isNullOrBlank()) {
            // Do not echo the provider's free-form error_description into SDK messages.
            failMatchedCallback(AidException("OIDC authorization failed: $providerError"))
        }

        val code = callbackUri.getQueryParameter("code")
            ?: failMatchedCallback(AidException("Authorization callback is missing code"))

        if (callbackUri.getQueryParameter("redirect_uri") != null) {
            failMatchedCallback(AidException("Unexpected redirect_uri parameter in authorization callback"))
        }

        if (transaction.redirectUri != redirectUri) {
            failMatchedCallback(AidException("Authorization transaction redirect URI does not match this client"))
        }

        // Consume the transaction before exchanging the code. This prevents replay,
        // including when the token endpoint or ID-token validation fails.
        storage.remove("transaction")
        try {
            val configuration = discover(context)
            val tokens = AidTokenClient.exchangeCode(
                configuration = configuration,
                clientId = clientId,
                code = code,
                redirectUri = transaction.redirectUri,
                codeVerifier = transaction.codeVerifier,
                policy = networkPolicy,
                headers = dpopHeaders("POST", configuration.tokenEndpoint),
            )

            val idToken = tokens.idToken
                ?: throw AidException("OIDC token response is missing id_token")

            val user = AidJwtVerifier.verify(
                jwt = idToken,
                configuration = configuration,
                clientId = clientId,
                nonce = transaction.nonce,
                maxAgeSeconds = transaction.maxAgeSeconds,
                policy = networkPolicy,
            )

            val session = AidSession(tokens = tokens, user = user)
            AidSessionStore(storage).save(session)
            accountState.value = user
            sessionStateFlow.value = AidSessionState.Authenticated(user)
            notifyLoginSuccess(session)
            return session
        } catch (error: Throwable) {
            notifyLoginFailure(error)
            throw error
        }
    }

    /**
     * Request a device authorization code (RFC 8628 §3.1) for a second screen.
     *
     * Show [AidDeviceAuthorization.formattedUserCode] with the verification
     * URI, then call [pollDeviceToken] to wait for approval on the person's
     * phone. No browser is opened.
     */
    suspend fun requestDeviceAuthorization(context: Context): AidDeviceAuthorization =
        withContext(Dispatchers.IO) {
            val configuration = discover(context)
            if (
                configuration.grantTypesSupported.isNotEmpty() &&
                !configuration.grantTypesSupported.contains("urn:ietf:params:oauth:grant-type:device_code")
            ) {
                throw AidDiscoveryException("OIDC provider does not advertise device_code grant support")
            }
            AidTokenClient.requestDeviceAuthorization(configuration, clientId, scope, networkPolicy)
        }

    /**
     * Poll the token endpoint until the person approves the code on their
     * phone, then store and return the session.
     *
     * [onPoll] receives Pending, then (SlowDown), then ApprovedOnPhone. Denial
     * and expiry throw [AidTokenEndpointException] with the OAuth error code.
     * Cancelling the coroutine, or calling [cancelDeviceAuthorization], stops
     * the wait without signing in. A poll already on the wire may still land;
     * its result is discarded like a cancelled browser login.
     *
     * [intervalSeconds] overrides the provider's polling interval (mainly for
     * tests); `slow_down` still adds five seconds on top of it.
     */
    @JvmOverloads
    suspend fun pollDeviceToken(
        context: Context,
        authorization: AidDeviceAuthorization,
        onPoll: AidDevicePollCallback? = null,
        intervalSeconds: Double? = null,
    ): AidSession = withContext(Dispatchers.IO) {
        if (intervalSeconds != null && (!intervalSeconds.isFinite() || intervalSeconds <= 0.0)) {
            throw AidConfigurationException("intervalSeconds must be a positive finite number")
        }
        val epoch = devicePollEpoch.incrementAndGet()
        activeDevicePollEpoch.set(epoch)
        var approvedSession: AidSession? = null
        try {
            val configuration = discover(context)
            var interval = intervalSeconds ?: authorization.intervalSeconds.toDouble()
            while (approvedSession == null) {
                currentCoroutineContext().ensureActive()
                if (devicePollEpoch.get() != epoch) {
                    throw AidException("Device sign-in polling was cancelled")
                }
                if (System.currentTimeMillis() / 1000L >= authorization.expiresAt) {
                    throw AidTokenEndpointException(
                        errorCode = "expired_token",
                        message = "Device authorization has expired",
                    )
                }
                when (val attempt = AidTokenClient.pollDeviceOnce(
                    configuration = configuration,
                    clientId = clientId,
                    deviceCode = authorization.deviceCode,
                    policy = networkPolicy,
                    headers = dpopHeaders("POST", configuration.tokenEndpoint),
                )) {
                    is AidDevicePollAttempt.Approved -> {
                        val idToken = attempt.tokens.idToken
                            ?: throw AidException("OIDC token response is missing id_token")
                        val user = AidJwtVerifier.verify(
                            jwt = idToken,
                            configuration = configuration,
                            clientId = clientId,
                            policy = networkPolicy,
                        )
                        val session = AidSession(tokens = attempt.tokens, user = user)
                        AidSessionStore(AidSecureStorage(context, normalizedIssuer, clientId)).save(session)
                        accountState.value = user
                        sessionStateFlow.value = AidSessionState.Authenticated(user)
                        notifyDeviceUpdate(
                            AidDevicePollUpdate(
                                AidDevicePollStatus.APPROVED_ON_PHONE,
                                interval,
                                authorization.expiresAt,
                            ),
                            onPoll,
                        )
                        approvedSession = session
                    }
                    AidDevicePollAttempt.Pending -> {
                        notifyDeviceUpdate(
                            AidDevicePollUpdate(
                                AidDevicePollStatus.PENDING,
                                interval,
                                authorization.expiresAt,
                            ),
                            onPoll,
                        )
                        delay((interval * 1000).toLong().coerceAtLeast(1L))
                    }
                    AidDevicePollAttempt.SlowDown -> {
                        interval += 5.0
                        notifyDeviceUpdate(
                            AidDevicePollUpdate(
                                AidDevicePollStatus.SLOW_DOWN,
                                interval,
                                authorization.expiresAt,
                            ),
                            onPoll,
                        )
                        delay((interval * 1000).toLong().coerceAtLeast(1L))
                    }
                }
            }
        } finally {
            if (activeDevicePollEpoch.get() == epoch) activeDevicePollEpoch.set(-1L)
        }
        approvedSession ?: throw AidException("Device sign-in polling was cancelled")
    }

    /**
     * Stop an in-flight [pollDeviceToken] without signing in.
     *
     * Returns whether a poll was running. The poll throws
     * [AidException]("Device sign-in polling was cancelled") on its next
     * iteration; a token request already on the wire is allowed to finish and
     * its result discarded.
     */
    fun cancelDeviceAuthorization(): Boolean {
        if (activeDevicePollEpoch.get() < 0L) return false
        devicePollEpoch.incrementAndGet()
        return true
    }

    /**
     * Adopt tokens obtained elsewhere (for example by a companion surface)
     * as this device's session.
     *
     * The ID token is verified exactly like a browser sign-in's, without a
     * nonce (the other surface owns it). When [expectedUser] is given, its
     * subject must match the verified ID token.
     */
    suspend fun importSession(
        context: Context,
        tokens: AidTokens,
        expectedUser: AidUser? = null,
    ): AidSession = withContext(Dispatchers.IO) {
        val configuration = discover(context)
        val idToken = tokens.idToken
            ?: throw AidException("Imported tokens are missing id_token")
        val user = AidJwtVerifier.verify(
            jwt = idToken,
            configuration = configuration,
            clientId = clientId,
            policy = networkPolicy,
        )
        if (expectedUser != null && expectedUser.subject != user.subject) {
            throw AidException("Imported session subject does not match the expected user")
        }
        val session = AidSession(tokens = tokens, user = user)
        AidSessionStore(AidSecureStorage(context, normalizedIssuer, clientId)).save(session)
        accountState.value = user
        sessionStateFlow.value = AidSessionState.Authenticated(user)
        session
    }

    fun getSession(context: Context): AidSession? =
        AidSessionStore(AidSecureStorage(context, normalizedIssuer, clientId)).get()

    /** Credential-free expiry view of the stored session, or null when signed out. */
    fun sessionInfo(context: Context): AidSessionInfo? = getSession(context)?.sessionInfo

    @JvmOverloads
    fun isAuthenticated(
        context: Context,
        leewaySeconds: Long = tokenLeewaySeconds,
    ): Boolean {
        val session = getSession(context) ?: return false
        if (leewaySeconds < 0) return false
        val expiresAt = session.tokens.expiresAt ?: return false
        return expiresAt > 0L && expiresAt > (System.currentTimeMillis() / 1000L) + leewaySeconds
    }

    fun getUser(context: Context): AidUser? = getSession(context)?.user.also { accountState.value = it }

    fun getAccessToken(context: Context): String? = getSession(context)?.tokens?.accessToken

    @JvmOverloads
    fun getValidAccessToken(
        context: Context,
        leewaySeconds: Long = tokenLeewaySeconds,
    ): String? = synchronized(refreshLock) {
        require(leewaySeconds >= 0) { "leewaySeconds must not be negative" }

        val storage = AidSecureStorage(context, normalizedIssuer, clientId)
        val store = AidSessionStore(storage)
        val session = store.get() ?: return@synchronized null
        val expiresAt = session.tokens.expiresAt
        val now = System.currentTimeMillis() / 1000L

        maybeRefreshProactively(context, session, store, leewaySeconds)?.let {
            return@synchronized it
        }

        if (expiresAt != null && expiresAt > 0L && expiresAt > now + leewaySeconds) {
            return@synchronized session.tokens.accessToken
        }

        if (expiresAt == null && session.tokens.refreshToken.isNullOrBlank()) {
            // expires_in is optional in OAuth. Unknown expiry alone is not proof that
            // this access token has expired, so do not destroy a usable session.
            return@synchronized session.tokens.accessToken
        }

        if (session.tokens.refreshToken.isNullOrBlank()) {
            store.clear()
            accountState.value = null
            sessionStateFlow.value = AidSessionState.Unauthenticated
            return@synchronized null
        }

        // All sync and suspend entry points share this lock so a rotating refresh
        // token cannot be submitted concurrently by two callers.
        try {
            performRefresh(context, session, store).tokens.accessToken
        } catch (error: AidTokenEndpointException) {
            if (error.errorCode == "invalid_grant") {
                store.clear()
                accountState.value = null
                sessionStateFlow.value = AidSessionState.Unauthenticated
            } else {
                // The provider failed transiently: keep the session and let the
                // application decide whether to retry or ask the user to sign in.
                sessionStateFlow.value = AidSessionState.RefreshFailed(error)
            }
            throw error
        } catch (error: Exception) {
            sessionStateFlow.value = AidSessionState.RefreshFailed(error)
            throw error
        }
    }

    /** Alias of [getSession] matching the cross-platform API name. */
    fun currentSession(context: Context): AidSession? = getSession(context)

    /**
     * Refresh the current session explicitly.
     *
     * Concurrent callers share the SDK's refresh lock, so a rotating refresh token
     * is never submitted twice.
     */
    @Throws(AidException::class)
    suspend fun refreshSession(context: Context): AidSession = withContext(Dispatchers.IO) {
        refreshMutex.withLock {
            synchronized(refreshLock) {
                val storage = AidSecureStorage(context, normalizedIssuer, clientId)
                val store = AidSessionStore(storage)
                val session = store.get()
                    ?: throw AidException("No authenticated Ace ID session")
                try {
                    performRefresh(context, session, store)
                } catch (error: AidTokenEndpointException) {
                    if (error.errorCode == "invalid_grant") {
                        store.clear()
                        accountState.value = null
                        sessionStateFlow.value = AidSessionState.Unauthenticated
                    } else {
                        sessionStateFlow.value = AidSessionState.RefreshFailed(error)
                    }
                    throw error
                } catch (error: Exception) {
                    sessionStateFlow.value = AidSessionState.RefreshFailed(error)
                    throw error
                }
            }
        }
    }

    /** Profile retrieval, named for cross-platform parity with the JS SDK. */
    suspend fun getProfile(context: Context, cache: Boolean = true): AidUser? =
        getAccount(context, cache)

    /**
     * Unlock a locally stored session behind the device biometric prompt.
     *
     * The biometric check gates *local* access only; it does not re-authenticate
     * the user with the identity provider. Returns null when the user cancels,
     * the device cannot show a prompt, or no session is stored.
     */
    suspend fun unlockSession(
        activity: FragmentActivity,
        options: AidBiometricOptions = AidBiometricOptions(),
    ): AidSession? = withContext(Dispatchers.Main.immediate) {
        if (AidBiometricUnlock.unlock(activity, options).isSuccess) {
            getSession(activity.applicationContext)
        } else {
            null
        }
    }

    /**
     * Refresh ahead of expiry while the access token is still usable, but only
     * once an observer has attached ([observeSession]/[observeAccount]).
     *
     * Runs inside the refresh lock the caller already holds in
     * [getValidAccessToken]. A failure is swallowed (the current token is
     * still valid) and retried at most once per [PROACTIVE_RETRY_MS].
     */
    private fun maybeRefreshProactively(
        context: Context,
        session: AidSession,
        store: AidSessionStore,
        leewaySeconds: Long,
    ): String? {
        if (!proactiveRefreshArmed) return null
        val expiresAt = session.tokens.expiresAt ?: return null
        if (session.tokens.refreshToken.isNullOrBlank()) return null
        val nowMs = System.currentTimeMillis()
        val remaining = expiresAt - nowMs / 1000L
        if (remaining <= leewaySeconds || remaining > refreshAheadSeconds) return null
        if (nowMs - lastProactiveAttemptMs < PROACTIVE_RETRY_MS) return null
        lastProactiveAttemptMs = nowMs
        return try {
            performRefresh(context, session, store).tokens.accessToken
        } catch (error: Exception) {
            null
        }
    }

    /** The `DPoP` proof header, or no headers when DPoP is not enabled. */
    private fun dpopHeaders(method: String, url: String, accessToken: String? = null): Map<String, String> {
        val keyPair = dpopKeyPair ?: return emptyMap()
        return mapOf("DPoP" to keyPair.createProof(method, url, accessToken))
    }

    private fun notifyDeviceUpdate(update: AidDevicePollUpdate, onPoll: AidDevicePollCallback?) {
        if (onPoll == null) return
        // A throwing callback must not break the sign-in flow.
        runCatching { onPoll.onPoll(update) }
    }

    private fun performRefresh(
        context: Context,
        session: AidSession,
        store: AidSessionStore,
    ): AidSession {
        val refreshToken = session.tokens.refreshToken
            ?: throw AidException("Access token has expired and no refresh token is available")
        val configuration = discover(context)
        if (
            configuration.grantTypesSupported.isNotEmpty() &&
            !configuration.grantTypesSupported.contains("refresh_token")
        ) {
            throw AidDiscoveryException("OIDC provider does not advertise refresh_token grant support")
        }

        val refreshed = AidTokenClient.refresh(
            configuration = configuration,
            clientId = clientId,
            refreshToken = refreshToken,
            scope = session.tokens.scope ?: scope,
            policy = networkPolicy,
            headers = dpopHeaders("POST", configuration.tokenEndpoint),
        )

        var user = session.user
        refreshed.idToken?.let { token ->
            val refreshedUser = AidJwtVerifier.verify(
                token, configuration, clientId, policy = networkPolicy,
            )
            if (refreshedUser.subject != session.user.subject) {
                throw AidException("Refreshed ID token subject does not match the current session")
            }
            user = refreshedUser
        }

        val updated = AidSession(
            tokens = refreshed.copy(
                refreshToken = refreshed.refreshToken ?: refreshToken,
                idToken = refreshed.idToken ?: session.tokens.idToken,
            ),
            user = user,
        )
        store.save(updated)
        accountState.value = user
        sessionStateFlow.value = AidSessionState.Authenticated(user)
        return updated
    }

    suspend fun getValidAccessTokenAsync(
        context: Context,
        leewaySeconds: Long = tokenLeewaySeconds,
    ): String? = withContext(Dispatchers.IO) {
        refreshMutex.withLock {
            // Re-read the latest persisted session after acquiring the mutex so a
            // concurrent caller observes the rotated token rather than refreshing
            // with a stale refresh token.
            getValidAccessToken(context, leewaySeconds)
        }
    }

    suspend fun getAccount(context: Context, cache: Boolean = true): AidUser? =
        withContext(Dispatchers.IO) {
            val token = getValidAccessTokenAsync(context) ?: return@withContext null
            val session = getSession(context) ?: return@withContext null
            val storage = AidSecureStorage(context, normalizedIssuer, clientId)

            if (cache) {
                readAccountCache(storage, session.user.subject)?.let {
                    accountState.value = it
                    sessionStateFlow.value = AidSessionState.Authenticated(it)
                    return@withContext it
                }
            }

            val accountConfiguration = discover(context)
            val account = AidAccountClient.fetch(
                configuration = accountConfiguration,
                accessToken = token,
                policy = networkPolicy,
                authorizationScheme = if (dpopKeyPair != null) "DPoP" else "Bearer",
                headers = dpopHeaders("GET", accountConfiguration.userInfoEndpoint ?: "", token),
            )
            if (account.subject != session.user.subject) {
                throw AidException("UserInfo subject does not match the current session")
            }
            writeAccountCache(storage, account)
            accountState.value = account
            sessionStateFlow.value = AidSessionState.Authenticated(account)
            account
        }

    suspend fun restoreSession(context: Context): AidSessionState {
        val session = withContext(Dispatchers.IO) { getSession(context) }
            ?: return AidSessionState.Unauthenticated.also { sessionStateFlow.value = it }
        return runCatching {
            val token = getValidAccessTokenAsync(context)
            if (token == null) AidSessionState.Unauthenticated
            else AidSessionState.Authenticated(getUser(context) ?: session.user)
        }.getOrElse { AidSessionState.Expired }.also { sessionStateFlow.value = it }
    }

    val account: StateFlow<AidUser?> get() = accountState
    val sessionState: StateFlow<AidSessionState> get() = sessionStateFlow

    suspend fun <T> withAccessToken(
        context: Context,
        block: suspend (String) -> T,
    ): T {
        val token = getValidAccessTokenAsync(context)
            ?: throw AidException("No authenticated Ace ID session")
        return block(token)
    }

    suspend fun validateConfiguration(): AidConfigurationReport =
        withContext(Dispatchers.IO) {
            val checks = mutableListOf<AidConfigurationCheck>()
            checks += AidConfigurationCheck("HTTPS issuer", issuer.startsWith("https://") || isLocalhostIssuer(), issuer)
            checks += AidConfigurationCheck(
                "Network timeouts",
                networkPolicy.connectTimeoutMs > 0 && networkPolicy.readTimeoutMs > 0,
                "connect=" + networkPolicy.connectTimeoutMs + "ms read=" + networkPolicy.readTimeoutMs + "ms",
            )
            checks += AidConfigurationCheck(
                "Retry budget",
                networkPolicy.maxRetries in 0..5,
                "retries=" + networkPolicy.maxRetries,
            )
            checks += AidConfigurationCheck("Redirect URI", runCatching { validateRedirectUri(redirectUri); true }.getOrDefault(false), redirectUri)
            val discovery = runCatching { discoverWithoutContext() }
            discovery.fold(
                onSuccess = { configuration ->
                    checks += AidConfigurationCheck("OIDC discovery", true, "Discovery succeeded")
                    checks += AidConfigurationCheck("Authorization endpoint", configuration.authorizationEndpoint.isNotBlank(), configuration.authorizationEndpoint)
                    checks += AidConfigurationCheck("Token endpoint", configuration.tokenEndpoint.isNotBlank(), configuration.tokenEndpoint)
                    checks += AidConfigurationCheck("UserInfo endpoint", !configuration.userInfoEndpoint.isNullOrBlank(), configuration.userInfoEndpoint ?: "missing")
                    checks += AidConfigurationCheck("JWKS URI", !configuration.jwksUri.isNullOrBlank(), configuration.jwksUri ?: "missing")
                    checks += AidConfigurationCheck("PKCE S256", configuration.codeChallengeMethodsSupported.isEmpty() || configuration.codeChallengeMethodsSupported.contains("S256"), "S256")
                    // PAR and the device grant are optional capabilities: absent
                    // endpoints degrade to the plain authorize URL / no device
                    // sign-in, so they must not invalidate the whole report.
                    checks += AidConfigurationCheck("PAR endpoint", configuration.pushedAuthorizationRequestEndpoint == null || !configuration.pushedAuthorizationRequestEndpoint.isNullOrBlank(), configuration.pushedAuthorizationRequestEndpoint ?: "not advertised")
                    checks += AidConfigurationCheck("Device authorization endpoint", configuration.deviceAuthorizationEndpoint == null || !configuration.deviceAuthorizationEndpoint.isNullOrBlank(), configuration.deviceAuthorizationEndpoint ?: "not advertised")
                },
                onFailure = { error ->
                    checks += AidConfigurationCheck("OIDC discovery", false, error.message ?: "Discovery failed")
                },
            )
            AidConfigurationReport(checks)
        }

    private fun discoverWithoutContext(): OidcConfiguration = discover()

    /** Alias of [signOut] matching the cross-platform API name. */
    @JvmOverloads
    fun logout(context: Context, revoke: Boolean = true) = signOut(context, revoke)

    /**
     * Whether an authorization transaction is waiting for its callback.
     *
     * The transaction is persisted in encrypted storage, so it survives activity
     * recreation and process death: an application can call this from `onCreate`
     * and route to `handleCallback` instead of restarting the flow.
     */
    fun hasPendingAuthorization(context: Context): Boolean {
        val raw = runCatching {
            AidSecureStorage(context, normalizedIssuer, clientId).get("transaction")
        }.getOrNull() ?: return false
        val transaction = runCatching { AidTransaction.fromJson(raw) }.getOrNull() ?: return false
        return transaction.hasValidTimestamp()
    }

    /** Abandon a login that the user walked away from. */
    fun cancelLogin() {
        activeLoginCallback = null
    }

    /**
     * Sign out locally, revoking the refresh token first when [revoke] is true
     * (the default) and the provider advertises a revocation endpoint.
     *
     * Local sign-out always proceeds, even when revocation fails or is
     * skipped; read [lastSignOutRevoked] to learn whether the provider
     * accepted the revocation. Any in-flight device poll is cancelled. Like
     * the other synchronous entry points, this blocks on network I/O when
     * revoking, so call it from a background thread.
     */
    @JvmOverloads
    fun signOut(context: Context, revoke: Boolean = true) {
        cancelDeviceAuthorization()
        val session = runCatching { getSession(context) }.getOrNull()
        var revoked = false
        if (revoke && session != null) {
            revoked = runCatching {
                val configuration = discover(context)
                val endpoint = configuration.revocationEndpoint
                if (endpoint == null) {
                    false
                } else {
                    val refreshToken = session.tokens.refreshToken
                    AidTokenClient.revoke(
                        configuration = configuration,
                        clientId = clientId,
                        token = refreshToken ?: session.tokens.accessToken,
                        tokenTypeHint = if (refreshToken != null) "refresh_token" else "access_token",
                        policy = networkPolicy,
                        headers = dpopHeaders("POST", endpoint, session.tokens.accessToken),
                    )
                }
            }.getOrDefault(false)
        }
        lastSignOutRevokedValue = revoked
        val storage = AidSecureStorage(context, normalizedIssuer, clientId)
        storage.remove("session")
        storage.remove("transaction")
        storage.remove("account")
        accountState.value = null
        sessionStateFlow.value = AidSessionState.Unauthenticated
    }

    private fun notifyLoginSuccess(session: AidSession) {
        val callback = activeLoginCallback ?: return
        activeLoginCallback = null
        dispatchCallback(callback) { onSuccess(session) }
    }

    private fun notifyLoginFailure(error: Throwable) {
        val callback = activeLoginCallback ?: return
        activeLoginCallback = null
        dispatchCallback(callback) { onError(error) }
    }

    private fun dispatchCallback(callback: AidSessionCallback, block: AidSessionCallback.() -> Unit) {
        bridge.dispatch("login") { callback.block() }
    }

    /** Replaces the published state. Used by the module's own tests. */
    internal fun publishState(state: AidSessionState, account: AidUser?) {
        accountState.value = account
        sessionStateFlow.value = state
    }

    // Java-shaped counterparts of the suspend API. See the class documentation
    // for threading, cancellation and error semantics.

    /**
     * Start sign-in: discover, persist the transaction, open the browser.
     *
     * Completes when the browser opens, not when the user signs in. Pass the
     * callback URL to [handleCallback] to finish.
     */
    fun startAuthorization(
        context: Context,
        options: AidAuthorizationOptions,
        callback: AidResultCallback<AuthorizationRequest>,
    ) = bridge.callback("startAuthorization", callback) { startAuthorizationAsync(context, options) }

    /** Future form of the callback-based [startAuthorization]. */
    @RequiresApi(24)
    @JvmOverloads
    fun startAuthorizationFuture(
        context: Context,
        options: AidAuthorizationOptions = AidAuthorizationOptions(),
    ): CompletableFuture<AuthorizationRequest> =
        bridge.future("startAuthorization") { startAuthorizationAsync(context, options) }

    /** Future form of [login]. Completes when the callback has been handled. */
    @RequiresApi(24)
    @JvmOverloads
    fun loginFuture(
        context: Context,
        options: AidAuthorizationOptions = AidAuthorizationOptions(),
    ): CompletableFuture<AidSession> = bridge.future("login") { login(context, options) }

    /**
     * Complete sign-in from a callback URL held as text. Blocks on network I/O.
     *
     * Unlike the `Uri` overload, which trusts the intent filter, this one also
     * requires the URL to match the registered redirect URI and rejects repeated
     * protocol parameters.
     */
    @Throws(AidException::class)
    fun handleCallback(context: Context, callbackUrl: String): AidSession {
        AidCallbackUrl.requireMatches(callbackUrl, redirectUri)
        return handleCallback(context, Uri.parse(callbackUrl))
    }

    /** Suspending form of the text-based [handleCallback]. */
    suspend fun handleCallbackAsync(context: Context, callbackUrl: String): AidSession =
        withContext(Dispatchers.IO) { handleCallback(context, callbackUrl) }

    /** Non-blocking form of [handleCallback]. */
    fun handleCallback(context: Context, callbackUri: Uri, callback: AidResultCallback<AidSession>) =
        bridge.callback("handleCallback", callback) { handleCallbackAsync(context, callbackUri) }

    /** Non-blocking form of the text-based [handleCallback]. */
    fun handleCallback(context: Context, callbackUrl: String, callback: AidResultCallback<AidSession>) =
        bridge.callback("handleCallback", callback) { handleCallbackAsync(context, callbackUrl) }

    @RequiresApi(24)
    fun handleCallbackFuture(context: Context, callbackUri: Uri): CompletableFuture<AidSession> =
        bridge.future("handleCallback") { handleCallbackAsync(context, callbackUri) }

    @RequiresApi(24)
    fun handleCallbackFuture(context: Context, callbackUrl: String): CompletableFuture<AidSession> =
        bridge.future("handleCallback") { handleCallbackAsync(context, callbackUrl) }

    fun refreshSession(context: Context, callback: AidResultCallback<AidSession>) =
        bridge.callback("refreshSession", callback) { refreshSession(context) }

    @RequiresApi(24)
    fun refreshSessionFuture(context: Context): CompletableFuture<AidSession> =
        bridge.future("refreshSession") { refreshSession(context) }

    fun restoreSession(context: Context, callback: AidResultCallback<AidSessionState>) =
        bridge.callback("restoreSession", callback) { restoreSession(context) }

    @RequiresApi(24)
    fun restoreSessionFuture(context: Context): CompletableFuture<AidSessionState> =
        bridge.future("restoreSession") { restoreSession(context) }

    /** Callback form of [requestDeviceAuthorization]. */
    fun requestDeviceAuthorization(context: Context, callback: AidResultCallback<AidDeviceAuthorization>) =
        bridge.callback("requestDeviceAuthorization", callback) { requestDeviceAuthorization(context) }

    /** Future form of [requestDeviceAuthorization]. */
    @RequiresApi(24)
    fun requestDeviceAuthorizationFuture(context: Context): CompletableFuture<AidDeviceAuthorization> =
        bridge.future("requestDeviceAuthorization") { requestDeviceAuthorization(context) }

    /** Callback form of [pollDeviceToken] without poll updates. Stop it with [cancelDeviceAuthorization]. */
    fun pollDeviceToken(
        context: Context,
        authorization: AidDeviceAuthorization,
        callback: AidResultCallback<AidSession>,
    ) = bridge.callback("pollDeviceToken", callback) { pollDeviceToken(context, authorization) }

    /** Callback form of [pollDeviceToken] with poll updates. Stop it with [cancelDeviceAuthorization]. */
    fun pollDeviceToken(
        context: Context,
        authorization: AidDeviceAuthorization,
        onPoll: AidDevicePollCallback?,
        callback: AidResultCallback<AidSession>,
    ) = bridge.callback("pollDeviceToken", callback) { pollDeviceToken(context, authorization, onPoll) }

    /**
     * Future form of [pollDeviceToken]. Cancelling the future does not stop
     * the poll; call [cancelDeviceAuthorization] for that.
     */
    @RequiresApi(24)
    fun pollDeviceTokenFuture(
        context: Context,
        authorization: AidDeviceAuthorization,
    ): CompletableFuture<AidSession> =
        bridge.future("pollDeviceToken") { pollDeviceToken(context, authorization) }

    /** Callback form of [importSession]. */
    fun importSession(
        context: Context,
        tokens: AidTokens,
        callback: AidResultCallback<AidSession>,
    ) = bridge.callback("importSession", callback) { importSession(context, tokens) }

    /** Future form of [importSession]. */
    @RequiresApi(24)
    fun importSessionFuture(context: Context, tokens: AidTokens): CompletableFuture<AidSession> =
        bridge.future("importSession") { importSession(context, tokens) }

    /** The result is null when no usable session is stored. */
    @JvmOverloads
    fun getValidAccessTokenAsync(
        context: Context,
        leewaySeconds: Long = tokenLeewaySeconds,
        callback: AidResultCallback<String?>,
    ) = bridge.callback("getValidAccessToken", callback) { getValidAccessTokenAsync(context, leewaySeconds) }

    /** The result is null when no usable session is stored. */
    @RequiresApi(24)
    @JvmOverloads
    fun getValidAccessTokenFuture(
        context: Context,
        leewaySeconds: Long = tokenLeewaySeconds,
    ): CompletableFuture<String?> =
        bridge.future("getValidAccessToken") { getValidAccessTokenAsync(context, leewaySeconds) }

    /** The result is null when no usable session is stored. */
    fun getAccount(context: Context, cache: Boolean, callback: AidResultCallback<AidUser?>) =
        bridge.callback("getAccount", callback) { getAccount(context, cache) }

    /** The result is null when no usable session is stored. */
    @RequiresApi(24)
    fun getAccountFuture(context: Context, cache: Boolean): CompletableFuture<AidUser?> =
        bridge.future("getAccount") { getAccount(context, cache) }

    /** Alias of [getAccount]. */
    fun getProfile(context: Context, cache: Boolean, callback: AidResultCallback<AidUser?>) =
        bridge.callback("getProfile", callback) { getProfile(context, cache) }

    /** Alias of [getAccountFuture]. */
    @RequiresApi(24)
    fun getProfileFuture(context: Context, cache: Boolean): CompletableFuture<AidUser?> =
        bridge.future("getProfile") { getProfile(context, cache) }

    /**
     * Run [function] with a valid access token, refreshing it first if needed.
     *
     * [function] runs on a background thread. Its exceptions reach `onError`.
     */
    fun <T> withAccessToken(
        context: Context,
        function: AidTokenFunction<T>,
        callback: AidResultCallback<T>,
    ) = bridge.callback("withAccessToken", callback) { applyWithAccessToken(context, function) }

    /** Future form of the callback-based [withAccessToken]. */
    @RequiresApi(24)
    fun <T> withAccessTokenFuture(context: Context, function: AidTokenFunction<T>): CompletableFuture<T> =
        bridge.future("withAccessToken") { applyWithAccessToken(context, function) }

    private suspend fun <T> applyWithAccessToken(context: Context, function: AidTokenFunction<T>): T =
        withAccessToken(context) { token -> withContext(Dispatchers.IO) { function.apply(token) } }

    /** The result is null when the prompt is cancelled, unavailable, or no session is stored. */
    @JvmOverloads
    fun unlockSession(
        activity: FragmentActivity,
        options: AidBiometricOptions = AidBiometricOptions(),
        callback: AidResultCallback<AidSession?>,
    ) = bridge.callback("unlockSession", callback) { unlockSession(activity, options) }

    /** The result is null when the prompt is cancelled, unavailable, or no session is stored. */
    @RequiresApi(24)
    @JvmOverloads
    fun unlockSessionFuture(
        activity: FragmentActivity,
        options: AidBiometricOptions = AidBiometricOptions(),
    ): CompletableFuture<AidSession?> =
        bridge.future("unlockSession") { unlockSession(activity, options) }

    fun validateConfiguration(callback: AidResultCallback<AidConfigurationReport>) =
        bridge.callback("validateConfiguration", callback) { validateConfiguration() }

    @RequiresApi(24)
    fun validateConfigurationFuture(): CompletableFuture<AidConfigurationReport> =
        bridge.future("validateConfiguration") { validateConfiguration() }

    /**
     * Observe state and account until the returned handle is closed.
     *
     * No method of [observer] starts after `close()` returns when `close()` is
     * called on the callback executor's thread. Close it in `onStop` or
     * `onDestroy`; an open observation keeps [observer] reachable.
     */
    fun observeSession(observer: AidSessionObserver): Closeable {
        proactiveRefreshArmed = true
        return bridge.observe(
        AidJavaBridge.Source(sessionStateFlow, observer::onState),
            AidJavaBridge.Source(accountState, observer::onAccount),
        )
    }

    /**
     * As [observeSession], and also restores the stored session in the background.
     *
     * A new process starts as `Unauthenticated` until the stored session is read.
     * Restoring may refresh an expired token over the network. If the stored
     * session cannot be read, the observer receives `RefreshFailed`.
     */
    fun observeSession(context: Context, observer: AidSessionObserver): Closeable {
        val observation = observeSession(observer)
        val applicationContext = context.applicationContext ?: context
        callbackScope.launch {
            try {
                restoreSession(applicationContext)
            } catch (error: AidException) {
                bridge.log("restoreSession.failed", error)
                sessionStateFlow.value = AidSessionState.RefreshFailed(error)
            }
        }
        return observation
    }

    /** Observe the signed-in account until the returned handle is closed. */
    fun observeAccount(observer: AidAccountObserver): Closeable {
        proactiveRefreshArmed = true
        return bridge.observe(AidJavaBridge.Source(accountState, observer::onAccount))
    }

    private fun readAccountCache(storage: AidSecureStorage, expectedSubject: String): AidUser? {
        val raw = storage.get("account") ?: return null
        return runCatching {
            val value = org.json.JSONObject(raw)
            if (value.getLong("expires_at") <= System.currentTimeMillis()) return null
            val user = AidSessionStore.userFromJson(value.getJSONObject("user"))
            if (user.subject != expectedSubject) null else user
        }.getOrNull()
    }

    private fun writeAccountCache(storage: AidSecureStorage, user: AidUser) {
        if (accountCacheTtlMs == 0L) return
        val value = org.json.JSONObject()
            .put("expires_at", System.currentTimeMillis() + accountCacheTtlMs)
            .put("user", AidSessionStore.userToJson(user))
        storage.put("account", value.toString())
    }

    private fun validateRedirectUri(value: String) {
        val uri = try { URI(value) } catch (e: Exception) {
            throw AidConfigurationException("redirectUri is not a valid URI")
        }
        if (uri.fragment != null) throw AidConfigurationException("redirectUri must not contain a fragment")
        if (uri.scheme.isNullOrBlank()) throw AidConfigurationException("redirectUri must include a scheme")
        if (uri.scheme == "https" && uri.host.isNullOrBlank()) {
            throw AidConfigurationException("HTTPS redirectUri must include a host")
        }
        if (uri.scheme == "http" && uri.host != "localhost" && uri.host != "127.0.0.1") {
            throw AidConfigurationException("HTTP redirectUri is only allowed for localhost development")
        }
    }

    private fun isLocalhostIssuer(): Boolean =
        runCatching {
            val uri = URI(issuer)
            uri.host == "localhost" || uri.host == "127.0.0.1"
        }.getOrDefault(false)

}

/**
 * Receives the outcome of [AceID.login] on the client's callback executor.
 *
 * Java can pass a lambda for [onSuccess]. The default [onError] only writes the
 * exception type to logcat, so override it wherever the user should see a
 * failed or cancelled sign-in.
 */
fun interface AidSessionCallback {
    fun onSuccess(session: AidSession)

    fun onError(error: Throwable) {
        Log.w("AceID", "Sign-in failed: " + error.javaClass.simpleName)
    }
}


/**
 * The browser URL after a pushed authorization request (RFC 9126 §4).
 *
 * `client_id` has to travel with `request_uri`. oidc-provider resolves the client from
 * the request parameters before it loads the pushed request, so a URL carrying only
 * `request_uri` is refused with `invalid_request` ("the request is missing something
 * Ace ID requires, such as PKCE") — the pushed parameters never get a chance to supply
 * the client. Both values are already percent-encoded by the caller; this only joins
 * them, which is what makes it testable without a device.
 */
internal fun parAuthorizationUrl(
    authorizationEndpoint: String,
    encodedClientId: String,
    encodedRequestUri: String,
): String {
    val separator = if (authorizationEndpoint.contains('?')) "&" else "?"
    return authorizationEndpoint + separator +
        "client_id=" + encodedClientId +
        "&request_uri=" + encodedRequestUri
}
