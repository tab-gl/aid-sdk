package cc.acebase.aceid

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Dependency-free executable tests for the shared KMP client and JVM actual adapter. */
object ProtocolTest {
    @JvmStatic fun main(args: Array<String>) {
        authorizationCallbackAndExport()
        formPostAndSilentError()
        dpopNonceRetry()
        parClientFlow()
        deviceFlow()
        privateKeyAssertion()
        ecVerification()
        encryptedStorage()
        dpopPersistence()
        commonVectors()
        RoadmapVectorTest.run()
        println("KMP/JVM protocol tests passed")
    }

    private fun authorizationCallbackAndExport() {
        val fixture = Fixture(); val storage = MemoryStorage(); val client = fixture.client(storage)
        val request = client.createAuthorizationRequest()
        check(request.authorizationUrl.contains("code_challenge=")) { "PKCE challenge missing" }
        val state = AceIDRedirect.parseCallback(request.authorizationUrl)["state"]!!
        val result = client.handleCallback("https://app.example.test/cb?code=code-1&state=$state")
        check(result.session.user.sub == "user-1" && client.isAuthenticated()) { "callback did not authenticate" }
        val exported = client.exportSession()
        val restored = fixture.client(MemoryStorage()); val imported = restored.importSession(exported)
        check(imported.sid == "session-1" && imported.tokens.accessToken == "access-1") { "session export did not round trip" }
        var rejected = false
        try { restored.importSession(exported.replace("user-1", "user-2")) } catch (_: AceIDError) { rejected = true }
        check(rejected) { "tampered export accepted" }
    }

    private fun formPostAndSilentError() {
        val fixture = Fixture(); val storage = MemoryStorage(); val client = fixture.client(storage)
        val request = client.createAuthorizationRequest(); val state = AceIDRedirect.parseCallback(request.authorizationUrl)["state"]!!
        check(client.handleCallbackFormPost("code=code-1&state=$state").session.user.sub == "user-1") { "form_post callback failed" }
        val silent = client.signInSilently(); check(silent.authorizationUrl.contains("prompt=none")) { "prompt=none missing" }
        val silentState = AceIDRedirect.parseCallback(silent.authorizationUrl)["state"]!!
        var typed = false
        try { client.handleCallback("https://app.example.test/cb?error=login_required&state=$silentState") } catch (e: AceIDError) { typed = e.code == "AUTHENTICATION_ERROR" }
        check(typed) { "silent error was not typed" }
    }

    private fun dpopNonceRetry() {
        val fixture = Fixture(); val storage = MemoryStorage(); var tokenCalls = 0
        val transport = HttpTransport { request ->
            if (request.url.endsWith("/token")) {
                tokenCalls++
                if (tokenCalls == 1) json(400, mapOf("error" to "invalid_dpop_proof"), mapOf("DPoP-Nonce" to "provider-nonce")) else fixture.token(request, storage)
            } else fixture.dispatch(request, storage)
        }
        val client = fixture.client(storage, dpop = true, transport = transport)
        val request = client.createAuthorizationRequest(); val state = AceIDRedirect.parseCallback(request.authorizationUrl)["state"]!!
        client.handleCallback("https://app.example.test/cb?code=code-1&state=$state")
        check(tokenCalls == 2) { "DPoP nonce challenge was not retried exactly once: $tokenCalls" }
        val platform = defaultPlatform(); val key = platform.generateDpopKey(); val proof = platform.dpopProof(key, "POST", "https://identity.example.test/token", "provider-nonce")
        val payload = AceIDJson.parseObject(String(AceIDPkce.base64UrlDecode(proof.split('.')[1])))
        check(payload["nonce"] == "provider-nonce" && payload["htm"] == "POST") { "DPoP proof claims are wrong" }
    }

    private fun parClientFlow() {
        val fixture = Fixture(); val storage = MemoryStorage()
        val client = fixture.client(storage, dpop = true, usePar = true)
        val request = client.createAuthorizationRequest()
        check(fixture.parRequests.size == 2) { "PAR client did not retry exactly once" }
        check(fixture.parRequests[0].body.contentEquals(fixture.parRequests[1].body)) { "PAR client retry changed body" }
        for (parRequest in fixture.parRequests) {
            val proof = parRequest.headers["DPoP"] ?: error("PAR request has no DPoP proof")
            val claims = AceIDJson.parseObject(String(AceIDPkce.base64UrlDecode(proof.split('.')[1])))
            check(claims["htm"] == "POST" && claims["htu"] == "${fixture.issuer}/par") { "PAR DPoP binding is wrong" }
            check(!claims.containsKey("ath")) { "PAR DPoP proof contains ath" }
        }
        check(request.authorizationUrl.contains("request_uri=")) { "PAR request_uri missing from authorize URL" }
    }

    private fun deviceFlow() {
        val fixture = Fixture()
        val matching = deviceClient(fixture, "client-1")
        val tokens = matching.pollDeviceToken(deviceAuthorization(), AceIDCancellation())
        check(tokens.accessToken == "device-access" && matching.isAuthenticated()) { "device approval did not create a session" }
        check(matching.getSession()?.user?.sub == "user-1") { "device session subject mismatch" }
        val wrong = deviceClient(fixture, "other-client")
        var rejected = false
        try { wrong.pollDeviceToken(deviceAuthorization(), AceIDCancellation()) } catch (_: AceIDError) { rejected = true }
        check(rejected && !wrong.isAuthenticated()) { "device token with wrong audience was accepted" }
        val updates = mutableListOf<String>()
        val polling = deviceClient(fixture, "client-1", listOf("authorization_pending", "slow_down", "authorization_pending"))
        polling.pollDeviceToken(deviceAuthorization(), AceIDCancellation(), onPoll = { update ->
            updates += "${update.status}:${update.intervalSeconds}"
        }, intervalOverride = 0.0)
        check(updates == listOf("Pending:0.0", "SlowDown:5.0", "ApprovedOnPhone:5.0")) { "device poll sequence mismatch: $updates" }
        for (deviceError in listOf("access_denied", "expired_token")) {
            val terminal = deviceClient(fixture, "client-1", listOf(deviceError))
            var terminalRejected = false
            try { terminal.pollDeviceToken(deviceAuthorization(), AceIDCancellation(), intervalOverride = 0.0) } catch (e: AceIDError) { terminalRejected = e.oauthError == deviceError }
            check(terminalRejected && !terminal.isAuthenticated()) { "terminal device error was not typed: $deviceError" }
        }
    }

    private fun deviceClient(fixture: Fixture, audience: String, pollErrors: List<String> = emptyList()): AceIDClient {
        var tokenCalls = 0
        val transport = HttpTransport { request ->
            if (java.net.URI(request.url).path == "/token") {
                val call = tokenCalls++
                if (call < pollErrors.size) return@HttpTransport json(400, mapOf("error" to pollErrors[call]))
                val now = System.currentTimeMillis() / 1000
                val claims = linkedMapOf<String, Any?>(
                    "iss" to fixture.issuer, "sub" to "user-1", "aud" to audience,
                    "iat" to now, "exp" to now + 3600, "auth_time" to now, "at_hash" to hash("device-access"),
                )
                val idToken = sign("RS256", fixture.rsa, claims, "key-1")
                json(200, mapOf("access_token" to "device-access", "token_type" to "Bearer", "id_token" to idToken, "expires_in" to 3600))
            } else fixture.dispatch(request, MemoryStorage())
        }
        return AceIDClient(AceIDConfig(
            issuer = fixture.issuer, clientId = "client-1", redirectUri = "https://app.example.test/cb",
            storage = MemoryStorage(), httpTransport = transport, usePar = false,
        ))
    }

    private fun deviceAuthorization(): DeviceAuthorization = DeviceAuthorization.fromOAuth(mapOf(
        "device_code" to "device-secret", "user_code" to "ABCD1234",
        "verification_uri" to "https://identity.example.test/device",
        "verification_uri_complete" to "https://identity.example.test/device?user_code=ABCD-1234",
        "expires_in" to 600, "interval" to 0,
    )).copy(intervalSeconds = 0.0, expiresAt = System.currentTimeMillis() + 600_000)

    private fun privateKeyAssertion() {
        val generator = KeyPairGenerator.getInstance("RSA"); generator.initialize(2048); val pair = generator.generateKeyPair()
        val platform = defaultPlatform(); val assertion = ClientAssertion(pair.private, "RS256", "key-1", 300)
        val endpoint = "https://identity.example.test/token"; val token = platform.createClientAssertion("client-1", assertion, endpoint)
        val public = pair.public as RSAPublicKey
        val jwk = mapOf<String, Any?>("kty" to "RSA", "kid" to "key-1", "alg" to "RS256", "n" to AceIDPkce.base64Url(unsigned(public.modulus)), "e" to AceIDPkce.base64Url(unsigned(public.publicExponent)))
        val claims = platform.verifyJwt(token, endpoint, mapOf("keys" to listOf(jwk)), "client-1", endpoint, listOf("RS256"), System.currentTimeMillis() / 1000, 60)
        check(claims["sub"] == "client-1") { "assertion subject mismatch" }
        var audience = false
        try { platform.verifyJwt(token, endpoint, mapOf("keys" to listOf(jwk)), "client-1", "https://other.example.test/token", listOf("RS256"), System.currentTimeMillis() / 1000, 60) } catch (_: AceIDError) { audience = true }
        check(audience) { "wrong assertion audience accepted" }
    }

    private fun ecVerification() {
        val generator = KeyPairGenerator.getInstance("EC"); generator.initialize(ECGenParameterSpec("secp256r1")); val pair = generator.generateKeyPair()
        val now = System.currentTimeMillis() / 1000
        val claims = linkedMapOf<String, Any?>("iss" to "https://identity.example.test", "sub" to "user-1", "aud" to "client-1", "iat" to now, "exp" to now + 60)
        val token = sign("ES256", pair, claims, "ec-1")
        val public = pair.public as ECPublicKey
        val jwk = mapOf<String, Any?>("kty" to "EC", "crv" to "P-256", "kid" to "ec-1", "alg" to "ES256", "x" to AceIDPkce.base64Url(unsigned(public.w.affineX)), "y" to AceIDPkce.base64Url(unsigned(public.w.affineY)))
        val verified = defaultPlatform().verifyJwt(token, "https://identity.example.test/jwks", mapOf("keys" to listOf(jwk)), "https://identity.example.test", "client-1", listOf("ES256"), now, 60)
        check(verified["sub"] == "user-1") { "EC JWT verification failed" }
    }

    private fun encryptedStorage() {
        val backing = MemoryStorage(); val storage = EncryptedFileStorage(backing, ByteArray(32) { 2 })
        storage.set("session", "secret-value")
        check(storage.get("session") == "secret-value") { "encrypted storage round trip failed" }
        val raw = backing.get("encrypted:session")!!
        check(!raw.contains("secret-value") && !raw.contains("privateKey")) { "plaintext storage value was exposed" }
        val index = raw.length / 2; val tampered = raw.substring(0, index) + (if (raw[index] == 'A') 'B' else 'A') + raw.substring(index + 1)
        backing.set("encrypted:session", tampered)
        var rejected = false
        try { storage.get("session") } catch (_: AceIDError) { rejected = true }
        check(rejected) { "tampered encrypted storage accepted" }
    }

    private fun dpopPersistence() {
        val backing = MemoryStorage(); val persistence = JvmDpopKeyPersistence(ByteArray(32) { 1 }); val platform = defaultPlatform()
        val original = platform.generateDpopKey(); persistence.save(original, backing, "tenant")
        val loaded = persistence.load(backing, "tenant")!!
        check(loaded.material is KeyPair) { "DPoP key did not round trip" }
        val raw = backing.get("dpop:tenant")!!
        check(!raw.contains("privateKey")) { "DPoP private key stored in clear" }
        val index = raw.length / 2; val tampered = raw.substring(0, index) + (if (raw[index] == 'A') 'B' else 'A') + raw.substring(index + 1)
        backing.set("dpop:tenant", tampered)
        var rejected = false
        try { persistence.load(backing, "tenant") } catch (_: AceIDError) { rejected = true }
        check(rejected) { "tampered DPoP key accepted" }
    }

    private fun commonVectors() {
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        check(AceIDPkce.codeChallenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") { "RFC 7636 vector failed" }
        check(AceIDPkce.base64UrlDecode("Zg").decodeToString() == "f") { "base64url decode failed" }
        check(AceIDPkce.base64UrlDecode("Zg==").decodeToString() == "f") { "padded base64url decode failed" }
        for (value in listOf("Zh", "Zg=", "Zg===", "Zm9v====", "Zg+")) {
            var rejected = false
            try { AceIDPkce.base64UrlDecode(value) } catch (_: IllegalArgumentException) { rejected = true }
            check(rejected) { "non-canonical base64url accepted: $value" }
        }
        val body = "code=abc123&state=xyz789"
        val callback = AceIDRedirect.callbackUrlFromFormPost(body, "https://app.example.test/callback")
        check(AceIDRedirect.parseCallback(callback)["code"] == "abc123") { "form post vector failed" }
        var duplicate = false
        try { AceIDRedirect.callbackUrlFromFormPost("code=one&code=two&state=xyz", "https://app.example.test/callback") } catch (_: Exception) { duplicate = true }
        check(duplicate) { "duplicate callback parameter accepted" }
        val value = mapOf<String, Any?>("text" to "a\n\"b", "number" to 42L, "items" to listOf(true, null))
        check(AceIDJson.parseObject(AceIDJson.stringify(value)) == value) { "JSON round trip failed" }
    }

    private fun json(status: Int, value: Map<String, Any?>, headers: Map<String, String> = emptyMap()) = AceIDHttpResponse(status, headers, AceIDJson.stringify(value).toByteArray())
    private fun unsigned(value: BigInteger): ByteArray { val bytes = value.toByteArray(); return if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes }
    private fun hash(value: String): String { val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray()); return AceIDPkce.base64Url(digest.copyOf(digest.size / 2)) }
    internal fun sign(algorithm: String, pair: KeyPair, claims: Map<String, Any?>, kid: String): String {
        val header = mapOf<String, Any?>("alg" to algorithm, "typ" to "JWT", "kid" to kid)
        val input = AceIDPkce.base64Url(AceIDJson.stringify(header).toByteArray()) + "." + AceIDPkce.base64Url(AceIDJson.stringify(claims).toByteArray())
        val signer = Signature.getInstance(if (algorithm == "ES256") "SHA256withECDSA" else "SHA256withRSA"); signer.initSign(pair.private); signer.update(input.toByteArray()); val signature = signer.sign()
        return input + "." + AceIDPkce.base64Url(if (algorithm == "ES256") derToRaw(signature, 32) else signature)
    }
    private fun derToRaw(der: ByteArray, size: Int): ByteArray {
        var offset = 2; if (der[1].toInt() and 128 != 0) offset += der[1].toInt() and 127
        offset++; val rLength = der[offset++].toInt() and 255; val r = BigInteger(der.copyOfRange(offset, offset + rLength)); offset += rLength; offset++
        val sLength = der[offset++].toInt() and 255; val s = BigInteger(der.copyOfRange(offset, offset + sLength))
        return fixed(r.toByteArray(), size) + fixed(s.toByteArray(), size)
    }
    private fun fixed(value: ByteArray, size: Int): ByteArray { val raw = if (value.size > 1 && value[0] == 0.toByte()) value.copyOfRange(1, value.size) else value; return ByteArray(size - raw.size) + raw }

    private class Fixture {
        val issuer = "https://identity.example.test"
        val rsa: KeyPair = KeyPairGenerator.getInstance("RSA").also { it.initialize(2048) }.generateKeyPair()
        val parRequests = mutableListOf<AceIDHttpRequest>()
        fun client(storage: MemoryStorage, dpop: Boolean = false, transport: HttpTransport? = null, usePar: Boolean = false): AceIDClient = AceIDClient(AceIDConfig(
            issuer = issuer, clientId = "client-1", redirectUri = "https://app.example.test/cb", storage = storage,
            httpTransport = transport ?: HttpTransport { request -> dispatch(request, storage) }, usePar = usePar, dpop = dpop))
        fun dispatch(request: AceIDHttpRequest, storage: MemoryStorage): AceIDHttpResponse = when (java.net.URI(request.url).path) {
            "/.well-known/openid-configuration" -> json(200, discovery())
            "/jwks" -> json(200, mapOf("keys" to listOf(publicJwk())))
            "/par" -> {
                parRequests += request
                if (parRequests.size == 1) json(503, mapOf("error" to "temporarily_unavailable"), mapOf("Retry-After" to "0"))
                else json(200, mapOf("request_uri" to "urn:ietf:params:oauth:request_uri:abc"))
            }
            "/token" -> token(request, storage)
            "/userinfo" -> json(200, mapOf("sub" to "user-1", "email" to "user@example.test"))
            else -> json(404, mapOf("error" to "not_found"))
        }
        fun token(request: AceIDHttpRequest, storage: MemoryStorage): AceIDHttpResponse {
            val transaction = AceIDJson.parseObject(storage.get("aid:transaction") ?: return json(400, mapOf("error" to "missing_transaction")))
            val now = System.currentTimeMillis() / 1000; val access = "access-1"
            val claims = linkedMapOf<String, Any?>("iss" to issuer, "sub" to "user-1", "aud" to "client-1", "nonce" to transaction["nonce"], "sid" to "session-1", "iat" to now, "exp" to now + 3600, "auth_time" to now, "at_hash" to hash(access), "c_hash" to hash("code-1"))
            val idToken = sign("RS256", rsa, claims, "key-1")
            return json(200, mapOf("access_token" to access, "token_type" to "Bearer", "refresh_token" to "refresh-1", "id_token" to idToken, "expires_in" to 3600))
        }
        private fun discovery() = linkedMapOf<String, Any?>("issuer" to issuer, "authorization_endpoint" to "$issuer/authorize", "token_endpoint" to "$issuer/token", "userinfo_endpoint" to "$issuer/userinfo", "jwks_uri" to "$issuer/jwks", "end_session_endpoint" to "$issuer/logout", "revocation_endpoint" to "$issuer/revoke", "introspection_endpoint" to "$issuer/introspect", "device_authorization_endpoint" to "$issuer/device", "pushed_authorization_request_endpoint" to "$issuer/par")
        private fun publicJwk(): Map<String, Any?> { val key = rsa.public as RSAPublicKey; return mapOf("kty" to "RSA", "kid" to "key-1", "alg" to "RS256", "n" to AceIDPkce.base64Url(unsigned(key.modulus)), "e" to AceIDPkce.base64Url(unsigned(key.publicExponent))) }
    }
}
