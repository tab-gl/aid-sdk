package tab.aid.sdk

import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class AceIDTest {

    @Test
    fun transactionTimestampValidationRejectsExpiredAndFutureTransactions() {
        val now = 1_000_000L
        fun transaction(createdAt: Long) = AidTransaction(
            state = "state",
            nonce = "nonce",
            codeVerifier = "verifier",
            redirectUri = "com.example.app:/callback",
            createdAt = createdAt,
        )
        assertTrue(transaction(now).hasValidTimestamp(nowMillis = now))
        assertTrue(transaction(now - AceID.DEFAULT_TRANSACTION_TTL_MS).hasValidTimestamp(nowMillis = now))
        assertFalse(transaction(0L).hasValidTimestamp(nowMillis = now))
        assertFalse(transaction(now + AceID.MAX_TRANSACTION_FUTURE_SKEW_MS + 1).hasValidTimestamp(nowMillis = now))
        assertFalse(transaction(now - AceID.DEFAULT_TRANSACTION_TTL_MS - 1).hasValidTimestamp(nowMillis = now))
    }

    @Test
    fun authorizationOptionsSupportStepUpHints() {
        val options = AidAuthorizationOptions(
            prompt = "login consent", loginHint = "alice@example.test", maxAgeSeconds = 0,
            acrValues = listOf("urn:ace:loa:2"), uiLocales = listOf("en-US", "fr-FR"),
            additionalParameters = mapOf("organization" to "acme"),
        )
        assertEquals("login consent", options.prompt)
        assertEquals(0L, options.maxAgeSeconds)
        assertEquals(listOf("urn:ace:loa:2"), options.acrValues)
        assertEquals("acme", options.additionalParameters["organization"])
    }

    @Test(expected = AidConfigurationException::class)
    fun authorizationOptionsRejectSecurityParameterOverrides() {
        AidAuthorizationOptions(additionalParameters = mapOf("STATE" to "attacker-controlled"))
    }

    @Test(expected = AidConfigurationException::class)
    fun authorizationOptionsRejectNegativeMaxAge() {
        AidAuthorizationOptions(maxAgeSeconds = -1)
    }

    @Test
    fun idTokenValidationRequiresIssuedAtAndChecksAuthorizedParty() {
        val now = 1_000_000L
        AidJwtVerifier.validateIssuedAtAndAuthorizedParty(
            org.json.JSONObject("""{"iat":999990,"aud":"client"}"""), "client", now,
        )
        assertTrue(runCatching {
            AidJwtVerifier.validateIssuedAtAndAuthorizedParty(
                org.json.JSONObject("""{"aud":"client"}"""), "client", now,
            )
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateIssuedAtAndAuthorizedParty(
                org.json.JSONObject("""{"iat":1001000,"aud":"client"}"""), "client", now,
            )
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateIssuedAtAndAuthorizedParty(
                org.json.JSONObject("""{"iat":999990,"aud":"client","azp":"other"}"""), "client", now,
            )
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateIssuedAtAndAuthorizedParty(
                org.json.JSONObject("""{"iat":999990,"aud":["client","other"]}"""), "client", now,
            )
        }.exceptionOrNull() is AidException)
        AidJwtVerifier.validateAuthenticationTime(
            org.json.JSONObject("""{"auth_time":999990}"""), 60L, now,
        )
        assertTrue(runCatching {
            AidJwtVerifier.validateAuthenticationTime(org.json.JSONObject("{}"), 60L, now)
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateAuthenticationTime(
                org.json.JSONObject("""{"auth_time":999000}"""), 30L, now,
            )
        }.exceptionOrNull() is AidException)
    }

    @Test
    fun idTokenTimeClaimsRequireNumericExpiryAndRejectExpiredOrFutureNotBefore() {
        val now = 1_000_000L
        AidJwtVerifier.validateTimeClaims(
            org.json.JSONObject("""{"exp":1000100,"nbf":999999}"""), now,
        )
        assertTrue(runCatching {
            AidJwtVerifier.validateTimeClaims(org.json.JSONObject("""{"exp":"1000100"}"""), now)
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateTimeClaims(org.json.JSONObject("""{"exp":999000}"""), now)
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateTimeClaims(
                org.json.JSONObject("""{"exp":1000100,"nbf":1000100}"""), now,
            )
        }.exceptionOrNull() is AidException)
        assertTrue(runCatching {
            AidJwtVerifier.validateTimeClaims(
                org.json.JSONObject("""{"exp":1000100,"nbf":"999999"}"""), now,
            )
        }.exceptionOrNull() is AidException)
    }

    @Test
    fun deviceUserCodeIsFormattedInGroupsOfFour() {
        assertEquals("ABCD-1234", AidDeviceFlow.formatUserCode("ABCD1234"))
        assertEquals("ABCD-1234", AidDeviceFlow.formatUserCode("ABCD-1234"))
        assertEquals("ABCD-1234", AidDeviceFlow.formatUserCode("abcd1234"))
        assertEquals("ABCD-1234-EFGH", AidDeviceFlow.formatUserCode("ABCD1234EFGH"))
        assertEquals("ABC", AidDeviceFlow.formatUserCode("ABC"))
        assertEquals("ABC", AidDeviceFlow.formatUserCode("A B-C"))
    }

    @Test
    fun deviceAuthorizationResponseIsValidated() {
        val payload = org.json.JSONObject(
            """
            {
              "device_code": "secret-device-code",
              "user_code": "ABCD1234",
              "verification_uri": "https://identity.example.com/device",
              "verification_uri_complete": "https://identity.example.com/device?user_code=ABCD-1234",
              "expires_in": 600,
              "interval": 5
            }
            """.trimIndent(),
        )
        val authorization = AidDeviceFlow.parseDeviceAuthorization(payload, nowSeconds = 1_000L)
        assertEquals("secret-device-code", authorization.deviceCode)
        assertEquals("ABCD1234", authorization.userCode)
        assertEquals("ABCD-1234", authorization.formattedUserCode)
        assertEquals(600L, authorization.expiresInSeconds)
        assertEquals(1_600L, authorization.expiresAt)
        assertEquals(5L, authorization.intervalSeconds)

        val missingExpiry = org.json.JSONObject(payload.toString())
        missingExpiry.remove("expires_in")
        assertTrue(
            runCatching { AidDeviceFlow.parseDeviceAuthorization(missingExpiry, 1_000L) }
                .exceptionOrNull() is AidTokenEndpointException,
        )
        val missingCode = org.json.JSONObject(payload.toString())
        missingCode.remove("user_code")
        assertTrue(
            runCatching { AidDeviceFlow.parseDeviceAuthorization(missingCode, 1_000L) }
                .exceptionOrNull() is AidTokenEndpointException,
        )
        val zeroInterval = org.json.JSONObject(payload.toString()).put("interval", 0)
        assertEquals(5L, AidDeviceFlow.parseDeviceAuthorization(zeroInterval, 1_000L).intervalSeconds)
    }

    @Test
    fun devicePollErrorsAreClassified() {
        fun error(code: String) = AidDeviceFlow.deviceErrorFromPayload(
            org.json.JSONObject("""{"error":"$code"}"""),
        )
        assertEquals("authorization_pending", error("authorization_pending"))
        assertEquals("slow_down", error("slow_down"))
        assertEquals("access_denied", error("access_denied"))
        assertEquals("expired_token", error("expired_token"))
        assertEquals(null, error("invalid_grant"))
        assertEquals(null, AidDeviceFlow.deviceErrorFromPayload(org.json.JSONObject("{}")))
    }

    @Test
    fun pushedAuthorizationResponseRequiresRequestUri() {
        val pushed = AidTokenClient.parseParResponse(
            org.json.JSONObject("""{"request_uri":"urn:example:par-1","expires_in":60}"""),
        )
        assertEquals("urn:example:par-1", pushed.requestUri)
        assertEquals(60L, pushed.expiresInSeconds)
        assertEquals(
            90L,
            AidTokenClient.parseParResponse(org.json.JSONObject("""{"request_uri":"urn:x"}""")).expiresInSeconds,
        )
        assertTrue(
            runCatching { AidTokenClient.parseParResponse(org.json.JSONObject("{}")) }
                .exceptionOrNull() is AidTokenEndpointException,
        )
    }

    private fun base64Url(bytes: ByteArray): String =
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun jwt(payload: String): String {
        val header = base64Url("""{"alg":"RS256"}""".toByteArray(Charsets.UTF_8))
        val body = base64Url(payload.toByteArray(Charsets.UTF_8))
        return "$header.$body.signature"
    }

    @Test
    fun sessionExpiryInfoComesFromTokenClaims() {
        val now = 1_000_000L
        val tokens = AidTokens(
            accessToken = "access",
            expiresAt = now + 300,
            expiresInSeconds = 300,
            obtainedAt = now,
            refreshToken = jwt("""{"exp":2000000}"""),
            idToken = jwt("""{"exp":1500000}"""),
        )
        val info = AidSessionExpiry.info(tokens, now)
        assertEquals(now + 300, info.accessTokenExpiresAt)
        assertEquals(2_000_000L, info.refreshTokenExpiresAt)
        assertEquals(1_500_000L, info.idTokenExpiresAt)
        assertEquals(300L, info.secondsRemaining)
        assertTrue(info.expiryKnown)
        assertTrue(info.canRefresh)
        assertEquals(null, AidSessionExpiry.jwtExp("opaque-token"))
        assertEquals(null, AidSessionExpiry.jwtExp(null))
    }

    @Test
    fun dpopProofHasTheRequiredShape() {
        fun decodeJson(segment: String): org.json.JSONObject =
            org.json.JSONObject(String(java.util.Base64.getUrlDecoder().decode(segment), Charsets.UTF_8))

        val keyPair = AidDpopKeyPair.create()
        val proof = keyPair.createProof("post", "https://identity.example.com/token", "access-token", nowSeconds = 1_700_000_000L)
        val parts = proof.split('.')
        assertEquals(3, parts.size)

        val header = decodeJson(parts[0])
        assertEquals("dpop+jwt", header.getString("typ"))
        assertEquals("ES256", header.getString("alg"))
        assertFalse(header.has("kid"))
        val jwk = header.getJSONObject("jwk")
        assertEquals("EC", jwk.getString("kty"))
        assertEquals("P-256", jwk.getString("crv"))
        assertEquals(43, jwk.getString("x").length)
        assertEquals(43, jwk.getString("y").length)
        assertFalse(jwk.has("d"))

        val payload = decodeJson(parts[1])
        assertEquals("POST", payload.getString("htm"))
        assertEquals("https://identity.example.com/token", payload.getString("htu"))
        assertEquals(1_700_000_000L, payload.getLong("iat"))
        assertTrue(payload.has("jti"))
        val expectedAth = base64Url(
            java.security.MessageDigest.getInstance("SHA-256")
                .digest("access-token".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(expectedAth, payload.getString("ath"))

        // The signature is raw r || s, 64 bytes for P-256.
        assertEquals(64, java.util.Base64.getUrlDecoder().decode(parts[2]).size)

        // Thumbprint recomputation (RFC 7636 canonical member order).
        val canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${jwk.getString("x")}\",\"y\":\"${jwk.getString("y")}\"}"
        val expectedThumbprint = base64Url(
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8)),
        )
        assertEquals(expectedThumbprint, keyPair.thumbprint)

        // Without an access token there is no ath claim.
        val anonymous = decodeJson(keyPair.createProof("GET", "https://identity.example.com/token").split('.')[1])
        assertFalse(anonymous.has("ath"))
    }

    @Test
    fun derSignatureConversionStripsSignBytes() {
        val r = ByteArray(32) { 0x01 }
        val s = ByteArray(32) { 0x02 }
        val der = byteArrayOf(0x30, 0x45, 0x02, 0x21, 0x00) + r + byteArrayOf(0x02, 0x20) + s
        val raw = AidDpopKeyPair.derToRaw(der)
        assertEquals(64, raw.size)
        assertTrue(raw.copyOfRange(0, 32).all { it == 0x01.toByte() })
        assertTrue(raw.copyOfRange(32, 64).all { it == 0x02.toByte() })

        val short = byteArrayOf(0x30, 0x08, 0x02, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x04)
        val shortRaw = AidDpopKeyPair.derToRaw(short)
        assertEquals(0x01.toByte(), shortRaw[30])
        assertEquals(0x02.toByte(), shortRaw[31])
        assertEquals(0x03.toByte(), shortRaw[62])
        assertEquals(0x04.toByte(), shortRaw[63])
    }

    @Test
    fun oversizedIdTokenIsRejectedBeforeParsing() {
        assertTrue(runCatching {
            AidJwtVerifier.validateTokenSize("a".repeat(AidJwtVerifier.MAX_ID_TOKEN_BYTES + 1))
        }.exceptionOrNull() is AidException)
        AidJwtVerifier.validateTokenSize("a".repeat(AidJwtVerifier.MAX_ID_TOKEN_BYTES))
    }

    @Test
    fun configurationIsExposed() {
        val aid = AceID(
            issuer = "https://issuer.example.com",
            clientId = "client",
            redirectUri = "com.example.app:/oauth2redirect",
        )

        assertEquals("https://issuer.example.com", aid.issuer)
        assertEquals("client", aid.clientId)
        assertEquals("com.example.app:/oauth2redirect", aid.redirectUri)
    }
}
