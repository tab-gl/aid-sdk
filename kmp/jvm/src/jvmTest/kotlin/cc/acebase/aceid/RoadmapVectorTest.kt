package cc.acebase.aceid

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey

/** Executes the shared roadmap vectors against the common KMP implementation. */
object RoadmapVectorTest {
    @Suppress("UNCHECKED_CAST") private fun map(value: Any?): Map<String, Any?> = value as Map<String, Any?>
    @Suppress("UNCHECKED_CAST") private fun list(value: Any?): List<Any?> = value as List<Any?>

    fun run() {
        val vectors = vectors("roadmap-vectors.json")
        val oidc = vectors("oidc-vectors.json")
        httpPolicies(oidc)
        oidcRedirects(oidc)
        deviceFlow(map(oidc["device_flow"]))
        par(map(vectors["par"]))
        dpopShapes(map(vectors["par"]), map(vectors["dpop_nonce"]))
        tokenHashes(map(vectors["token_hashes"]))
        formPost(map(vectors["form_post"]))
        sessionExport(map(vectors["session_export"]))
        logout(map(vectors["backchannel_logout"]))
        introspection(map(vectors["introspection"]))
    }

    private fun httpPolicies(vectors: Map<String, Any?>) {
        for (item in list(vectors["retryable_http_status"])) {
            val tc = map(item)
            check(AceIDHttpPolicy.isRetryableStatus((tc["status"] as Number).toInt()) == tc["retryable"]) { "retryable status ${tc["status"]}" }
        }
        val spec = map(vectors["retry_after_parsing"])
        val now = (spec["referenceNowMs"] as Number).toLong()
        for (item in list(spec["cases"])) {
            val tc = map(item)
            val actual = AceIDHttpPolicy.parseRetryAfterMs(tc["header"] as String, now)
            val expected = (tc["expectedMs"] as? Number)?.toLong()
            check(actual == expected) { "Retry-After ${tc["id"]} => $actual" }
        }
    }

    private fun oidcRedirects(vectors: Map<String, Any?>) {
        for (item in list(vectors["issuer_normalization"])) {
            val tc = map(item)
            val valid = tc["valid"] as Boolean
            try {
                val actual = AceIDRedirect.normalizeIssuer(tc["input"] as String)
                check(valid && actual == tc["expected"]) { "issuer ${tc["id"]} => $actual" }
            } catch (_: Exception) { check(!valid) { "issuer ${tc["id"]} rejected valid input" } }
        }
        for (item in list(vectors["return_to_validation"])) {
            val tc = map(item)
            val valid = tc["valid"] as Boolean
            @Suppress("UNCHECKED_CAST") val origins = tc["additionalOrigins"] as List<String>
            try {
                val actual = AceIDRedirect.normalizeReturnTo(tc["returnTo"] as String?, tc["redirectUri"] as String, origins)
                check(valid && actual == tc["expected"]) { "returnTo ${tc["id"]} => $actual" }
            } catch (_: Exception) { check(!valid) { "returnTo ${tc["id"]} rejected valid input" } }
        }
        for (item in list(vectors["callback_url_validation"])) {
            val tc = map(item)
            val valid = tc["valid"] as Boolean
            @Suppress("UNCHECKED_CAST") val origins = tc["additionalOrigins"] as List<String>
            try {
                AceIDRedirect.assertCallbackUrl(tc["callbackUrl"] as String, tc["redirectUri"] as String, origins)
                check(valid) { "callback ${tc["id"]} accepted invalid input" }
            } catch (_: Exception) { check(!valid) { "callback ${tc["id"]} rejected valid input" } }
        }
        for (item in list(vectors["dns_rebinding_validation"])) {
            val tc = map(item)
            val valid = tc["valid"] as Boolean
            @Suppress("UNCHECKED_CAST") val addresses = tc["addresses"] as List<String>
            try {
                AceIDRedirect.validateResolvedHostAddresses(tc["hostname"] as String, addresses)
                check(valid) { "DNS ${tc["id"]} accepted invalid input" }
            } catch (_: Exception) { check(!valid) { "DNS ${tc["id"]} rejected valid input" } }
        }
        for (input in listOf("https://id.example.com\\foo", "https://id.example.com..", "https://exa_mple.com", "https://éxample.com")) {
            rejects("malformed issuer $input") { AceIDRedirect.normalizeIssuer(input) }
        }
        check(AceIDRedirect.normalizeIssuer("https://id.example.com./") == "https://id.example.com.") { "single trailing dot was not preserved" }
    }

    private fun deviceFlow(spec: Map<String, Any?>) {
        for (item in list(spec["request_parse"])) {
            val tc = map(item)
            if (tc["expectedValid"] == false) {
                rejects("device request ${tc["id"]}") { DeviceAuthorization.fromOAuth(map(tc["payload"]), 1_000_000) }
                continue
            }
            val parsed = DeviceAuthorization.fromOAuth(map(tc["payload"]), 1_000_000)
            val expected = map(tc["expected"])
            check(parsed.userCode == expected["userCode"]) { "device user code ${tc["id"]}" }
            check(parsed.formattedUserCode == expected["formattedUserCode"]) { "device formatted code ${tc["id"]}" }
            check(parsed.expiresIn == (expected["expiresIn"] as Number).toDouble()) { "device expiry ${tc["id"]}" }
            check(parsed.expiresAt == 1_000_000L + ((expected["expiresIn"] as Number).toDouble() * 1000).toLong()) { "device expiresAt ${tc["id"]}" }
            check(parsed.intervalSeconds == (expected["intervalSeconds"] as Number).toDouble()) { "device interval ${tc["id"]}" }
        }
        for (item in list(spec["user_code_formatting"])) {
            val tc = map(item)
            check(DeviceAuthorization.formatUserCode(tc["input"] as String) == tc["expected"]) { "device formatting ${tc["id"]}" }
        }
        for (item in list(spec["poll_sequence"])) {
            val sequence = map(item)
            var interval = 5.0
            for (stepItem in list(sequence["steps"])) {
                val step = map(stepItem)
                val body = map(step["body"])
                val deviceError = DeviceAuthorization.errorFromPayload(body)
                if ((step["httpStatus"] as Number).toInt() == 200) {
                    check(step["expectedState"] == "ApprovedOnPhone" && body["access_token"] is String) { "device approval vector" }
                } else if (deviceError == "authorization_pending") {
                    check(step["expectedState"] == "Pending" && (step["delaySeconds"] as Number).toDouble() == interval) { "device pending vector" }
                } else if (deviceError == "slow_down") {
                    interval += 5
                    check(step["expectedState"] == "SlowDown" && (step["delaySeconds"] as Number).toDouble() == interval) { "device slow-down vector" }
                } else error("unexpected device poll error")
            }
        }
        for (item in list(spec["terminal_errors"])) {
            val tc = map(item)
            check(DeviceAuthorization.errorFromPayload(mapOf("error" to tc["error"])) == tc["error"]) { "device terminal error ${tc["id"]}" }
            check(tc["retryable"] == false) { "device terminal error retryable ${tc["id"]}" }
        }
        val generator = KeyPairGenerator.getInstance("RSA").also { it.initialize(2048) }
        val pair = generator.generateKeyPair()
        val public = pair.public as RSAPublicKey
        val jwk = mapOf<String, Any?>(
            "kty" to "RSA", "kid" to "key-1", "alg" to "RS256",
            "n" to AceIDPkce.base64Url(unsigned(public.modulus)), "e" to AceIDPkce.base64Url(unsigned(public.publicExponent)),
        )
        val jwks = mapOf("keys" to listOf(jwk))
        val now = System.currentTimeMillis() / 1000
        for (item in list(spec["id_token_audience"])) {
            val tc = map(item)
            val claims = linkedMapOf<String, Any?>(
                "iss" to "https://identity.example.test", "sub" to "user-1", "aud" to tc["aud"],
                "exp" to now + 600, "iat" to now - 10,
            )
            val token = ProtocolTest.sign("RS256", pair, claims, "key-1")
            var valid = true
            try {
                defaultPlatform().verifyJwt(token, "", jwks, "https://identity.example.test", tc["clientId"] as String, listOf("RS256"), now, 60)
            } catch (_: AceIDError) { valid = false }
            check(valid == (tc["expectedValid"] as Boolean)) { "device audience ${tc["id"]}" }
        }
    }

    private fun unsigned(value: java.math.BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
    }

    private fun par(spec: Map<String, Any?>) {
        val config = AceIDConfig(issuer = "https://identity.example.test", clientId = "client-1", maxRetries = 1)
        @Suppress("UNCHECKED_CAST") val parameters = map(spec["request"]) as Map<String, String>
        for (item in list(spec["retry_cases"])) {
            val tc = map(item)
            val status = (tc["status"] as Number).toInt()
            val retry = tc["retry"] as Boolean
            val success = status in 200..299
            var calls = 0
            val bodies = mutableListOf<String>()
            val requestFactory: (String, Map<String, String>) -> AceIDHttpRequest = { endpoint, form ->
                AceIDHttpRequest("POST", endpoint, body = AceIDRedirect.formEncode(form).toByteArray())
            }
            val sender: (AceIDHttpRequest) -> AceIDHttpResponse = { request ->
                calls++
                bodies += request.body.decodeToString()
                if (calls == 1 && !success) {
                    val headers = if (tc["retryAfter"] == null) emptyMap() else mapOf("Retry-After" to tc["retryAfter"] as String)
                    json(status, mapOf("error" to "temporarily_unavailable"), headers)
                } else json(if (success && calls == 1 || calls > 1) 200 else status, mapOf("request_uri" to "urn:ietf:params:oauth:request_uri:abc"))
            }
            try {
                val url = AceIDPar.request(config, spec["endpoint"] as String, "https://identity.example.test/authorize?client_id=old&request_uri=old&foo=bar", parameters, requestFactory, sender) { }
                check(!retry || calls == 2) { "PAR retry count for ${tc["id"]}" }
                check(success || retry) { "PAR accepted non-retryable response ${tc["id"]}" }
                check(url.contains("foo=bar") && url.windowed(10).count { it == "client_id=" } == 1 && url.windowed(12).count { it == "request_uri=" } == 1) { "PAR authorize query collision for ${tc["id"]}" }
            } catch (_: AceIDError) {
                check(!success && !retry) { "PAR rejected retryable response ${tc["id"]}" }
                check(calls == 1) { "PAR retried without an allowed hint for ${tc["id"]}" }
            }
            if (calls == 2) check(bodies[0] == bodies[1]) { "PAR retry changed its body for ${tc["id"]}" }
        }
    }

    private fun dpopShapes(par: Map<String, Any?>, nonce: Map<String, Any?>) {
        val platform = defaultPlatform()
        val pair = platform.generateDpopKey()
        val parSpec = map(par["dpop"])
        val parProof = AceIDJson.parseObject(String(AceIDPkce.base64UrlDecode(platform.dpopProof(pair, parSpec["method"] as String, parSpec["htu"] as String, null).split('.')[1])))
        for (field in list(parSpec["requiredPayload"])) check(parProof.containsKey(field as String)) { "PAR DPoP missing $field" }
        for (field in list(parSpec["forbiddenPayload"])) check(!parProof.containsKey(field as String)) { "PAR DPoP contains $field" }
        val nonceProof = AceIDJson.parseObject(String(AceIDPkce.base64UrlDecode(platform.dpopProof(pair, nonce["method"] as String, nonce["url"] as String, nonce["nonce"] as String).split('.')[1])))
        for (field in list(nonce["requiredPayload"])) check(nonceProof.containsKey(field as String)) { "nonce DPoP missing $field" }
        check(nonceProof["nonce"] == nonce["nonce"]) { "DPoP nonce missing" }
        for (field in list(nonce["forbiddenHeader"])) check(!nonceProof.containsKey(field as String)) { "DPoP contains $field" }
    }

    private fun json(status: Int, value: Map<String, Any?>, headers: Map<String, String> = emptyMap()) =
        AceIDHttpResponse(status, headers, AceIDJson.stringify(value).toByteArray())

    private fun tokenHashes(spec: Map<String, Any?>) {
        for (item in list(spec["cases"])) {
            val tc = map(item)
            AceIDTokenHashes.verify(
                mapOf("at_hash" to tc["atHash"], "c_hash" to tc["cHash"]), mapOf("alg" to tc["alg"]),
                spec["accessToken"] as String, spec["authorizationCode"] as String, true,
            )
        }
        for (item in list(spec["invalid"])) {
            val tc = map(item)
            val first = map(list(spec["cases"])[0])
            val claims = linkedMapOf<String, Any?>("at_hash" to first["atHash"], "c_hash" to first["cHash"])
            var access = spec["accessToken"] as String
            var code = spec["authorizationCode"] as String
            if (tc["id"] == "wrong-access-token") access = tc["value"] as String
            if (tc["id"] == "wrong-code") code = tc["value"] as String
            if (tc["value"] == null) claims.remove(tc["claim"] as String) else claims[tc["claim"] as String] = tc["value"]
            rejects("token hash ${tc["id"]}") {
                AceIDTokenHashes.verify(claims, mapOf("alg" to "RS256"), access, code, true)
            }
        }
    }

    private fun formPost(spec: Map<String, Any?>) {
        for (item in list(spec["cases"])) {
            val tc = map(item)
            val redirect = (tc["redirectUri"] ?: spec["redirectUri"]) as String
            if (tc["valid"] != true) {
                rejects("form_post ${tc["id"]}") { AceIDRedirect.callbackUrlFromFormPost(tc["body"] as String, redirect) }
                continue
            }
            val query = AceIDRedirect.parseCallback(AceIDRedirect.callbackUrlFromFormPost(tc["body"] as String, redirect))
            map(tc["expectedQuery"]).forEach { (key, value) -> check(value == query[key]) { "form_post ${tc["id"]} $key" } }
        }
    }

    private fun sessionExport(spec: Map<String, Any?>) {
        val session = LinkedHashMap(map(spec["validSession"]))
        val envelope = linkedMapOf<String, Any?>("format" to spec["format"], "version" to spec["version"], "session" to session)
        val parsed = AceIDSessionExport.parse(AceIDJson.stringify(envelope))
        AceIDSessionExport.assertTenant(parsed, session["issuer"] as String, session["clientId"] as String)
        rejects("session tenant") { AceIDSessionExport.assertTenant(parsed, "https://other.example.test", session["clientId"] as String) }
        for (item in list(spec["invalid"])) {
            val tc = map(item)
            val value = LinkedHashMap(envelope)
            value["session"] = LinkedHashMap(session)
            val patch = map(tc["patch"])
            if (tc["id"] == "cross-tenant") {
                @Suppress("UNCHECKED_CAST") val target = value["session"] as MutableMap<String, Any?>
                target.putAll(map(patch["session"]))
            } else if (patch.containsKey("session")) value["session"] = patch["session"]
            else value.putAll(patch)
            val raw = AceIDJson.stringify(value)
            rejects("session export ${tc["id"]}") {
                val candidate = AceIDSessionExport.parse(raw)
                AceIDSessionExport.assertTenant(candidate, session["issuer"] as String, session["clientId"] as String)
            }
        }
    }

    private fun logout(spec: Map<String, Any?>) {
        val valid = map(spec["validPayload"])
        AceIDLogoutToken.validateClaims(valid)
        for (item in list(spec["invalidPayloads"])) {
            val tc = map(item)
            val payload = LinkedHashMap(valid)
            (tc["remove"] as? List<*>)?.forEach { payload.remove(it as String) }
            (tc["set"] as? Map<*, *>)?.forEach { (key, value) -> payload[key as String] = value }
            rejects("logout ${tc["id"]}") { AceIDLogoutToken.validateClaims(payload) }
        }
    }

    private fun introspection(spec: Map<String, Any?>) {
        for (item in list(spec["cases"])) {
            val tc = map(item)
            val payload = map(tc["payload"])
            if (tc["expectedError"] == true) {
                rejects("introspection ${tc["id"]}") {
                    AceIDIntrospection.parse(payload, spec["clientId"] as String, (spec["nowSeconds"] as Number).toDouble())
                }
            } else {
                val result = AceIDIntrospection.parse(payload, spec["clientId"] as String, (spec["nowSeconds"] as Number).toDouble())
                check(result.active == tc["expectedActive"]) { "introspection ${tc["id"]}" }
            }
        }
    }

    private fun vectors(name: String): Map<String, Any?> {
        val direct = Path.of("conformance", name)
        val parent = Path.of("..", "conformance", name)
        val path = if (Files.exists(direct)) direct else parent
        check(Files.exists(path)) { "$name not found" }
        return AceIDJson.parseObject(Files.readString(path))
    }

    private fun rejects(id: String, block: () -> Unit) {
        var rejected = false
        try { block() } catch (_: Throwable) { rejected = true }
        check(rejected) { "$id accepted invalid input" }
    }
}
