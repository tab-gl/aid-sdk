package cc.acebase.aceid

/** Shared authorization-code client. Network and cryptographic operations are delegated to AceIDPlatform. */
open class AceIDClient(val config: AceIDConfig) {
    protected val transport = config.httpTransport ?: HttpTransport { config.platform.http(it) }
    protected val storage = config.storage
    private val nonces = mutableMapOf<String, String>()
    private var discoveryDocument: Map<String, Any?>? = null
    private var jwksCache: Pair<Long, Map<String, Any?>>? = null
    private var dpopKey: DpopKeyHandle? = null
    private var session: AceIDSession? = null
    private var verifiedClaims: Map<String, Any?>? = null
    private val mutex = Any()
    var state: AceIDSessionState = AceIDSessionState("unauthenticated")
        private set
    private val events = AceIDEventBus()

    init { session = loadSession(); state = AceIDSessionState(if (session == null) "unauthenticated" else "authenticated", session) }

    fun on(event: String, listener: (Map<String, Any?>) -> Unit): () -> Unit = events.on(event, listener)
    fun currentSession(): AceIDSession? = session
    fun getSession(): AceIDSession? = session
    fun isAuthenticated(): Boolean = session != null
    fun getUser(): AceIDUser? = session?.user
    fun getAccessToken(): String? = session?.tokens?.accessToken
    fun getAuthState(): AceIDSessionState = state

    fun discovery(): Map<String, Any?> {
        discoveryDocument?.let { return it }
        val response = transport.execute(AceIDHttpRequest("GET", "${config.issuer}/.well-known/openid-configuration", mapOf("Accept" to "application/json"), timeoutMs = config.requestTimeoutMs))
        if (response.status !in 200..299) throw AceIDError.configuration("Discovery failed: HTTP ${response.status}")
        val document = response.json()
        if (AceIDRedirect.normalizeIssuer(document["issuer"] as? String ?: "") != config.issuer) throw AceIDError.configuration("Discovery issuer mismatch")
        for (name in listOf("authorization_endpoint", "token_endpoint")) if (document[name] !is String) throw AceIDError.configuration("Missing $name")
        discoveryDocument = document
        return document
    }
    fun invalidateDiscovery() { discoveryDocument = null; jwksCache = null }

    @Suppress("UNCHECKED_CAST")
    protected fun jwksDocument(): Pair<String, Map<String, Any?>> {
        val uri = discovery()["jwks_uri"] as? String ?: throw AceIDError.configuration("Missing jwks_uri")
        val parsed = AceIDUrl.parse(uri)
        if (parsed.scheme != "https" || AceIDRedirect.prohibitedInternalHost(parsed.host)) throw AceIDError.configuration("JWKS endpoint must use a public HTTPS origin")
        val cached = jwksCache
        if (cached != null && cached.first > currentTimeMillis()) return uri to cached.second
        val response = transport.execute(AceIDHttpRequest("GET", uri, mapOf("Accept" to "application/json"), timeoutMs = config.requestTimeoutMs))
        if (response.status !in 200..299) throw AceIDError.configuration("JWKS request failed: HTTP ${response.status}")
        val document = response.json()
        if (document["keys"] !is List<*>) throw AceIDError.configuration("JWKS is missing keys")
        jwksCache = currentTimeMillis() + 300_000 to document
        return uri to document
    }

    fun createAuthorizationRequest(options: AuthorizationOptions? = null): AceIDAuthorizationRequest {
        val document = discovery()
        val stateValue = AceIDPkce.randomString(platform = config.platform)
        val nonce = AceIDPkce.randomString(platform = config.platform)
        val verifier = AceIDPkce.codeVerifier(config.platform)
        val challenge = AceIDPkce.codeChallenge(verifier, config.platform)
        val returnTo = options?.returnTo?.let { AceIDRedirect.normalizeReturnTo(it, config.redirectUri ?: "", config.additionalRedirectOrigins) }
        val parameters = linkedMapOf("response_type" to "code", "client_id" to config.clientId, "redirect_uri" to (config.redirectUri ?: ""), "scope" to config.scope,
            "state" to stateValue, "nonce" to nonce, "code_challenge" to challenge, "code_challenge_method" to "S256")
        val reserved = setOf("client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "code_verifier", "grant_type", "request", "request_uri")
        if (options?.additionalParameters?.keys?.any { it.lowercase() in reserved } == true) throw AceIDError.configuration("additionalParameters contains a reserved parameter")
        parameters.putAll(options?.toParameters().orEmpty())
        val parEndpoint = document["pushed_authorization_request_endpoint"] as? String
        val authorizationUrl = if (config.usePar && parEndpoint != null) {
            AceIDPar.request(config, parEndpoint, document["authorization_endpoint"] as String, parameters, ::newFormRequest, ::perform)
        } else AceIDRedirect.appendQuery(document["authorization_endpoint"] as String, parameters)
        val transaction = linkedMapOf<String, Any?>("state" to stateValue, "nonce" to nonce, "codeVerifier" to verifier, "redirectUri" to config.redirectUri,
            "createdAt" to currentTimeMillis(), "silent" to (options?.prompt == "none"), "returnTo" to returnTo, "maxAgeSeconds" to options?.maxAge).filterValues { it != null }
        storage.set("aid:transaction", AceIDJson.stringify(transaction))
        return AceIDAuthorizationRequest(authorizationUrl, stateValue, nonce, verifier, challenge)
    }
    fun signIn(options: AuthorizationOptions? = null): String = createAuthorizationRequest(options).authorizationUrl
    fun signInSilently(options: AuthorizationOptions? = null): AceIDAuthorizationRequest {
        require(options?.prompt == null) { "signInSilently manages prompt=none" }
        return createAuthorizationRequest(options?.copy(prompt = "none") ?: AuthorizationOptions(prompt = "none"))
    }

    fun handleCallbackFormPost(body: String): AceIDCallbackResult = handleCallback(AceIDRedirect.callbackUrlFromFormPost(body, config.redirectUri ?: ""))
    fun handleCallback(callbackUrl: String): AceIDCallbackResult {
        AceIDRedirect.assertCallbackUrl(callbackUrl, config.redirectUri ?: "", config.additionalRedirectOrigins)
        val parameters = AceIDRedirect.parseCallback(callbackUrl)
        parameters["iss"]?.let { if (AceIDRedirect.normalizeIssuer(it) != config.issuer) throw AceIDError.callback("Callback issuer mismatch") }
        require(!(parameters["error"] != null && parameters["code"] != null)) { "Callback contains error and code" }
        val transaction = loadTransaction()
        if (parameters["error"] != null) {
            if (transaction == null || !secureEqual(transaction["state"] as? String, parameters["state"])) throw AceIDError.callback("OAuth state mismatch")
            storage.remove("aid:transaction")
            if (transaction["silent"] == true && parameters["error"] in setOf("login_required", "interaction_required", "account_selection_required", "consent_required")) throw AceIDError("Silent authorization failed: ${parameters["error"]}", "AUTHENTICATION_ERROR")
            throw AceIDError.callback("Authorization error: ${parameters["error"]}")
        }
        val code = parameters["code"]; val returnedState = parameters["state"]
        if (code == null || returnedState == null || transaction == null || !secureEqual(transaction["state"] as? String, returnedState)) throw AceIDError.callback("Missing code/state or invalid transaction")
        val created = (transaction["createdAt"] as? Number)?.toLong() ?: 0
        if (created > currentTimeMillis() || currentTimeMillis() - created > 600_000 || transaction["redirectUri"] != config.redirectUri) { storage.remove("aid:transaction"); throw AceIDError.callback("Authorization transaction expired") }
        try {
            val form = linkedMapOf("grant_type" to "authorization_code", "code" to code, "redirect_uri" to (config.redirectUri ?: ""), "client_id" to config.clientId, "code_verifier" to (transaction["codeVerifier"] as String))
            val tokens = AceIDTokens.fromOAuth(postForm(discovery()["token_endpoint"] as String, form))
            val idToken = tokens.idToken ?: throw AceIDError.token("Token response is missing id_token")
            val claims = verifyIdToken(idToken, tokens.accessToken, code, transaction["nonce"] as? String, true, (transaction["maxAgeSeconds"] as? Number)?.toLong(), true)
            val next = AceIDSession(AceIDUser.fromClaims(claims), tokens, transaction["nonce"] as? String, (claims["auth_time"] as? Number)?.toLong(), config.issuer, config.clientId, claims["sid"] as? String)
            saveSession(next); verifiedClaims = claims; events.emit("login", mapOf("session" to next, "method" to "redirect")); state = AceIDSessionState("authenticated", next)
            return AceIDCallbackResult(next, transaction["returnTo"] as? String)
        } finally { storage.remove("aid:transaction") }
    }

    fun exportSession(): String {
        val current = session ?: throw AceIDError.configuration("No session is available to export")
        assertTenant(current)
        return AceIDSessionExport.serialize(current)
    }
    @Suppress("UNCHECKED_CAST")
    fun importSession(raw: String): AceIDSession {
        val imported = AceIDSessionExport.parse(raw); AceIDSessionExport.assertTenant(imported, config.issuer, config.clientId)
        return importVerified(imported, true)
    }
    fun importSession(tokens: AceIDTokens): AceIDSession {
        val claims = verifyIdToken(tokens.idToken ?: throw AceIDError.configuration("ID token is required"), tokens.accessToken, null, null, false, null, false)
        return importVerified(AceIDSession(AceIDUser.fromClaims(claims), tokens, issuer = config.issuer, clientId = config.clientId, sid = claims["sid"] as? String), false)
    }
    private fun importVerified(imported: AceIDSession, requireHashes: Boolean): AceIDSession {
        val claims = verifyIdToken(imported.tokens.idToken ?: throw AceIDError.token("ID token is required"), imported.tokens.accessToken, null, imported.nonce, false, null, requireHashes)
        if (imported.user.sub != claims["sub"] as? String) throw AceIDError.token("Imported user subject mismatch")
        if (imported.nonce != null && imported.nonce != claims["nonce"] as? String) throw AceIDError.token("Imported nonce mismatch")
        if (imported.sid != null && imported.sid != claims["sid"] as? String) throw AceIDError.token("Imported sid mismatch")
        val next = AceIDSession(AceIDUser.fromClaims(claims), imported.tokens, imported.nonce, (claims["auth_time"] as? Number)?.toLong(), config.issuer, config.clientId, claims["sid"] as? String)
        saveSession(next); verifiedClaims = claims; state = AceIDSessionState("authenticated", next); events.emit("login", mapOf("session" to next, "method" to "import")); return next
    }

    fun refresh(): AceIDSession {
        val current = session ?: throw AceIDError.configuration("No active session"); val refreshToken = current.tokens.refreshToken ?: throw AceIDError.configuration("No refresh token")
        return config.platform.withLock(mutex) {
            val form = linkedMapOf("grant_type" to "refresh_token", "refresh_token" to refreshToken)
            val tokens = AceIDTokens.fromOAuth(postForm(discovery()["token_endpoint"] as String, form), refreshToken)
            val next = AceIDSession(current.user, tokens, current.nonce, current.authTime, config.issuer, config.clientId, current.sid)
            saveSession(next); state = AceIDSessionState("authenticated", next); events.emit("refresh", mapOf("session" to next)); next
        }
    }
    fun getValidAccessToken(leewaySeconds: Long = 0): String? {
        val current = session ?: return null; val expires = current.tokens.expiresAt
        if (expires != null && expires <= currentTimeMillis() + (leewaySeconds + 120) * 1000) return refresh().tokens.accessToken
        return current.tokens.accessToken
    }
    fun recoverSession(): AceIDSession? {
        val current = session ?: return null
        return if (current.tokens.expiresAt?.let { it <= currentTimeMillis() } == true) refresh() else current
    }
    fun fetchUserProfile(): AceIDUser {
        val current = session ?: throw AceIDError.configuration("No active session"); val endpoint = discovery()["userinfo_endpoint"] as? String ?: throw AceIDError.configuration("Missing userinfo_endpoint")
        val response = perform(AceIDHttpRequest("GET", endpoint, mapOf("Accept" to "application/json", "Authorization" to "${authorizationScheme(current.tokens.tokenType)} ${current.tokens.accessToken}"), timeoutMs = config.requestTimeoutMs))
        if (response.status !in 200..299) throw AceIDError.token("UserInfo failed")
        val user = AceIDUser.fromClaims(response.json()); if (user.sub != current.user.sub) throw AceIDError.token("UserInfo subject mismatch"); return user
    }
    fun introspectToken(token: String, tokenTypeHint: String? = null): AceIDIntrospectionResult {
        val endpoint = discovery()["introspection_endpoint"] as? String ?: throw AceIDError.configuration("Missing introspection_endpoint")
        val form = linkedMapOf("token" to token); tokenTypeHint?.let { form["token_type_hint"] = it }
        val claims = postForm(endpoint, form); return AceIDIntrospection.parse(claims, config.clientId, currentTimeMillis() / 1000.0)
    }
    fun introspectSession(): AceIDIntrospectionResult = introspectToken(session?.tokens?.accessToken ?: throw AceIDError.configuration("No active session"), "access_token")
    fun signOut(revoke: Boolean = true): String? {
        if (revoke) session?.let {
            try { revokeToken(it.tokens.refreshToken ?: it.tokens.accessToken, if (it.tokens.refreshToken != null) "refresh_token" else "access_token") } catch (_: Exception) { }
        }
        val endpoint = discovery()["end_session_endpoint"] as? String; val current = session
        val url = endpoint?.let { if (current?.tokens?.idToken != null) AceIDRedirect.appendQuery(it, mapOf("id_token_hint" to current.tokens.idToken)) else it }
        storage.remove("aid:session"); session = null; verifiedClaims = null; state = AceIDSessionState("unauthenticated"); events.emit("logout"); return url
    }
    fun revokeToken(token: String, tokenTypeHint: String? = null) {
        val endpoint = discovery()["revocation_endpoint"] as? String ?: return; val form = linkedMapOf("token" to token)
        tokenTypeHint?.let { form["token_type_hint"] = it }; val response = postFormResponse(endpoint, form)
        if (response.status !in 200..299) throw AceIDError.token("Revocation failed")
    }
    fun authorizedRequest(method: String, url: String, headers: Map<String, String> = emptyMap(), body: ByteArray = ByteArray(0)): AceIDHttpResponse {
        val current = session ?: throw AceIDError.configuration("No active session")
        return perform(AceIDHttpRequest(method, url, headers + ("Authorization" to "${authorizationScheme(current.tokens.tokenType)} ${current.tokens.accessToken}"), body, config.requestTimeoutMs))
    }
    fun requestDeviceAuthorization(scope: String? = null): DeviceAuthorization {
        val endpoint = discovery()["device_authorization_endpoint"] as? String ?: throw AceIDError.configuration("Missing device_authorization_endpoint")
        return DeviceAuthorization.fromOAuth(postForm(endpoint, mapOf("client_id" to config.clientId, "scope" to (scope ?: config.scope))))
    }
    fun pollDeviceToken(authorization: DeviceAuthorization, cancellation: AceIDCancellation? = null, onPoll: ((DevicePollUpdate) -> Unit)? = null, intervalOverride: Double? = null): AceIDTokens {
        val document = discovery()
        if (document["jwks_uri"] !is String) throw AceIDError.configuration("Discovery document is missing jwks_uri")
        var interval = intervalOverride ?: authorization.intervalSeconds
        notifyDevicePoll(onPoll, DevicePollUpdate.PENDING, interval, authorization.expiresAt)
        while (true) {
            cancellation?.throwIfCancelled()
            if (currentTimeMillis() >= authorization.expiresAt) throw AceIDError.token("Device authorization expired before approval; request a new code", "expired_token")
            val form = mapOf("grant_type" to "urn:ietf:params:oauth:grant-type:device_code", "device_code" to authorization.deviceCode, "client_id" to config.clientId)
            val response = postFormResponse(document["token_endpoint"] as String, form)
            val payload = try { response.json() } catch (_: Exception) { throw AceIDError.token("Device token request returned an invalid JSON object") }
            if (response.status in 200..299) {
                cancellation?.throwIfCancelled()
                val tokens = AceIDTokens.fromOAuth(payload)
                val idToken = tokens.idToken ?: throw AceIDError.token("Token response is missing id_token")
                val claims = verifyIdToken(idToken, tokens.accessToken, null, null, false, null, true)
                cancellation?.throwIfCancelled()
                val next = AceIDSession(AceIDUser.fromClaims(claims), tokens, authTime = (claims["auth_time"] as? Number)?.toLong(), issuer = config.issuer, clientId = config.clientId, sid = claims["sid"] as? String)
                saveSession(next); verifiedClaims = claims; state = AceIDSessionState("authenticated", next)
                notifyDevicePoll(onPoll, DevicePollUpdate.APPROVED, interval, authorization.expiresAt)
                events.emit("login", mapOf("session" to next, "method" to "device"))
                return tokens
            }
            var error = DeviceAuthorization.errorFromPayload(payload)
            if (error == "authorization_pending") { sleepDevicePoll(interval, cancellation); continue }
            if (error == "slow_down") {
                interval += 5
                notifyDevicePoll(onPoll, DevicePollUpdate.SLOW_DOWN, interval, authorization.expiresAt)
                sleepDevicePoll(interval, cancellation)
                continue
            }
            if (error == "access_denied") throw AceIDError.token("Device authorization was denied by the user", "access_denied")
            if (error == "expired_token") throw AceIDError.token("Device authorization expired before approval; request a new code", "expired_token")
            val message = "Device token request failed: HTTP ${response.status}"
            if (error == null) error = payload["error"] as? String
            if (error == null) throw AceIDError.token(message) else throw AceIDError.token(message, error)
        }
    }
    private fun notifyDevicePoll(observer: ((DevicePollUpdate) -> Unit)?, status: String, interval: Double, expiresAt: Long) {
        if (observer == null) return
        try { observer(DevicePollUpdate(status, interval, expiresAt)) } catch (_: Exception) { }
    }
    private fun sleepDevicePoll(interval: Double, cancellation: AceIDCancellation?) {
        var remaining = (interval * 1000).toLong()
        while (remaining > 0) {
            cancellation?.throwIfCancelled()
            val chunk = minOf(remaining, 50)
            delay(chunk)
            remaining -= chunk
        }
        cancellation?.throwIfCancelled()
    }
    fun cancelDeviceAuthorization(cancellation: AceIDCancellation?): Boolean { cancellation?.cancel(); return cancellation != null }

    protected open fun postForm(endpoint: String, form: Map<String, String>): Map<String, Any?> {
        val response = postFormResponse(endpoint, form); val payload = response.json()
        if (response.status !in 200..299) throw AceIDError.token("Token endpoint error: ${payload["error"] ?: "HTTP ${response.status}"}")
        return payload
    }
    protected open fun newFormRequest(endpoint: String, form: Map<String, String>): AceIDHttpRequest {
        val bodyForm = form.toMutableMap()
        val headers = linkedMapOf("Content-Type" to "application/x-www-form-urlencoded", "Accept" to "application/json")
        config.clientAssertion?.let { assertion ->
            bodyForm["client_id"] = config.clientId
            bodyForm["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            bodyForm["client_assertion"] = config.platform.createClientAssertion(config.clientId, assertion, endpoint)
        }
        config.clientSecret?.let { secret -> headers["Authorization"] = "Basic ${base64Standard("${config.clientId}:$secret".encodeToByteArray())}" }
        return AceIDHttpRequest("POST", endpoint, headers, formEncode(bodyForm), config.requestTimeoutMs)
    }
    protected open fun postFormResponse(endpoint: String, form: Map<String, String>): AceIDHttpResponse = perform(newFormRequest(endpoint, form))
    protected fun perform(request: AceIDHttpRequest): AceIDHttpResponse {
        if (!config.dpop) return transport.execute(request)
        val first = request.copy(headers = request.headers + ("DPoP" to dpopProof(request.method, request.url, nonces[origin(request.url)])))
        val response = transport.execute(first); val challenge = response.header("DPoP-Nonce") ?: return response
        val previousNonce = nonces[origin(request.url)]
        if (response.status == 400 && challenge.isNotEmpty() && challenge != previousNonce) {
            nonces[origin(request.url)] = challenge
            val retry = request.copy(headers = request.headers + ("DPoP" to dpopProof(request.method, request.url, challenge)))
            return transport.execute(retry)
        }
        return response
    }
    private fun dpopProof(method: String, url: String, nonce: String? = nonces[origin(url)]): String = config.platform.dpopProof(dpopKey(), method, url, nonce)
    private fun dpopKey(): DpopKeyHandle {
        dpopKey?.let { return it }; val name = "aid:dpop:${config.issuer}:${config.clientId}"; val persistence = config.dpopKeyPersistence ?: config.platform.dpopPersistence
        if (config.persistDpopKey && persistence != null) persistence.load(storage, name)?.let { dpopKey = it; return it }
        val created = config.platform.generateDpopKey()
        if (config.persistDpopKey && persistence != null) persistence.save(created, storage, name)
        dpopKey = created; return created
    }
    protected fun verifyIdToken(token: String, accessToken: String?, code: String?, nonce: String?, nonceRequired: Boolean, maxAgeSeconds: Long?, requireHashes: Boolean): Map<String, Any?> {
        val pieces = token.split('.'); if (pieces.size != 3) throw AceIDError.token("Malformed ID token")
        val header = jwtHeader(pieces[0]); val algorithm = header["alg"] as? String ?: throw AceIDError.token("Missing alg")
        if (algorithm !in config.allowedSigningAlgorithms || algorithm !in AceIDJwtAlgorithms.asymmetric) throw AceIDError.token("Algorithm is not allowed")
        for (name in listOf("jwk", "jku", "x5u", "x5c", "crit")) if (header.containsKey(name)) throw AceIDError.token("Forbidden JWS header $name")
        val jwks = jwksDocument()
        val claims = config.platform.verifyJwt(token, jwks.first, jwks.second, config.issuer, config.clientId, config.allowedSigningAlgorithms, currentTimeMillis() / 1000, config.clockSkewSeconds)
        if ((claims["iat"] as? Number) == null) throw AceIDError.token("ID token requires iat")
        if ((nonceRequired || nonce != null) && (nonce == null || !secureEqual(nonce, claims["nonce"] as? String))) throw AceIDError.token("ID token nonce mismatch")
        maxAgeSeconds?.let { value ->
            val auth = claims["auth_time"] as? Number
            if (auth == null || currentTimeMillis() / 1000 - auth.toLong() > value + config.clockSkewSeconds) throw AceIDError.token("auth_time exceeds max_age")
        }
        verifyTokenHashes(claims, header, accessToken, code, requireHashes); return claims
    }
    private fun jwtHeader(part: String): Map<String, Any?> = AceIDJson.parseObject(AceIDPkce.base64UrlDecode(part).decodeToString())
    private fun verifyTokenHashes(claims: Map<String, Any?>, header: Map<String, Any?>, accessToken: String?, code: String?, require: Boolean) {
        AceIDTokenHashes.verify(claims, header, accessToken, code, require, config.platform)
    }
    private fun saveSession(value: AceIDSession) { storage.set("aid:session", AceIDJson.stringify(value.toMap())); session = value; state = AceIDSessionState("authenticated", value) }
    @Suppress("UNCHECKED_CAST")
    private fun loadSession(): AceIDSession? {
        val raw = storage.get("aid:session") ?: return null
        return runCatching { AceIDSession.fromMap(AceIDJson.parseObject(raw)) }.getOrNull()?.takeIf { it.issuer == config.issuer && it.clientId == config.clientId }
    }
    private fun assertTenant(value: AceIDSession) { if (value.issuer != config.issuer || value.clientId != config.clientId) throw AceIDError.token("Session tenant mismatch") }
    @Suppress("UNCHECKED_CAST")
    private fun loadTransaction(): Map<String, Any?>? = storage.get("aid:transaction")?.let { runCatching { AceIDJson.parseObject(it) }.getOrNull() }
    private fun secureEqual(a: String?, b: String?): Boolean {
        if (a == null || b == null || a.length != b.length) return false
        var result = 0; for (index in a.indices) result = result or (a[index].code xor b[index].code)
        return result == 0
    }
    private fun origin(url: String): String = runCatching { AceIDUrl.parse(url).origin }.getOrDefault(url)
    private fun authorizationScheme(type: String?) = if (type.equals("DPoP", true)) "DPoP" else "Bearer"
    private fun formEncode(form: Map<String, String>): ByteArray = AceIDRedirect.formEncode(form).encodeToByteArray()
    private fun base64Standard(value: ByteArray): String {
        val encoded = AceIDPkce.base64Url(value).replace('-', '+').replace('_', '/')
        return encoded + "=".repeat((4 - encoded.length % 4) % 4)
    }
}

expect fun delay(milliseconds: Long)
