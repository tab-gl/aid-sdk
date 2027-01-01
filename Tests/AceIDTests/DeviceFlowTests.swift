import XCTest
import CryptoKit
@testable import AceID

final class DeviceFlowTests: XCTestCase {
    private func makeConfig() throws -> AceIDConfiguration {
        try AceIDConfiguration(
            issuer: URL(string: "https://identity.example.com")!,
            clientID: "client",
            redirectURI: URL(string: "com.example.app:/oauth/callback")!
        )
    }

    func testUserCodeFormatting() {
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("ABCD1234"), "ABCD-1234")
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("ABCD-1234"), "ABCD-1234")
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("abcd1234"), "ABCD-1234")
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("ABCD1234EFGH"), "ABCD-1234-EFGH")
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("ABC"), "ABC")
        XCTAssertEqual(AceIDDeviceFlow.formatUserCode("A B-C"), "ABC")
    }

    func testDeviceAuthorizationParsing() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let json: [String: Any] = [
            "device_code": "secret-device-code",
            "user_code": "ABCD1234",
            "verification_uri": "https://identity.example.com/device",
            "verification_uri_complete": "https://identity.example.com/device?user_code=ABCD-1234",
            "expires_in": 600,
            "interval": 5,
        ]
        let authorization = try AceIDDeviceFlow.parseDeviceAuthorization(json: json, now: now)
        XCTAssertEqual(authorization.deviceCode, "secret-device-code")
        XCTAssertEqual(authorization.userCode, "ABCD1234")
        XCTAssertEqual(authorization.formattedUserCode, "ABCD-1234")
        XCTAssertEqual(authorization.expiresInSeconds, 600)
        XCTAssertEqual(authorization.expiresAt, now.addingTimeInterval(600))
        XCTAssertEqual(authorization.intervalSeconds, 5)

        var missingExpiry = json
        missingExpiry.removeValue(forKey: "expires_in")
        XCTAssertThrowsError(try AceIDDeviceFlow.parseDeviceAuthorization(json: missingExpiry, now: now)) { error in
            XCTAssertTrue(error is AceIDError)
        }
        var missingCode = json
        missingCode.removeValue(forKey: "user_code")
        XCTAssertThrowsError(try AceIDDeviceFlow.parseDeviceAuthorization(json: missingCode, now: now))
        var zeroInterval = json
        zeroInterval["interval"] = 0
        XCTAssertEqual(
            try AceIDDeviceFlow.parseDeviceAuthorization(json: zeroInterval, now: now).intervalSeconds,
            5
        )
    }

    private func jwt(payload: String) -> String {
        func encode(_ value: String) -> String {
            aceIDBase64URL(Data(value.utf8))
        }
        return "\(encode("{\"alg\":\"RS256\"}")).\(encode(payload)).signature"
    }

    func testJWTExpExtraction() {
        XCTAssertEqual(
            AceIDDeviceFlow.jwtExp(jwt(payload: "{\"exp\":2000000}")),
            Date(timeIntervalSince1970: 2_000_000)
        )
        XCTAssertNil(AceIDDeviceFlow.jwtExp("opaque-token"))
        XCTAssertNil(AceIDDeviceFlow.jwtExp(nil))
        XCTAssertNil(AceIDDeviceFlow.jwtExp(jwt(payload: "{\"sub\":\"user-1\"}")))
    }

    func testRawTokenParsing() {
        let tokens = AceIDRawTokens.parse(json: [
            "access_token": "access",
            "token_type": "Bearer",
            "expires_in": 300,
            "refresh_token": "refresh",
            "id_token": "id",
            "scope": "openid",
        ])
        XCTAssertEqual(tokens?.accessToken, "access")
        XCTAssertEqual(tokens?.expiresInSeconds, 300)
        XCTAssertEqual(tokens?.oidParameters["access_token"] as? NSString, "access" as NSString)
        XCTAssertNil(AceIDRawTokens.parse(json: ["token_type": "Bearer"]))
    }

    func testSessionInfo() throws {
        let session = AceIDSession(
            accessToken: "access",
            refreshToken: jwt(payload: "{\"exp\":2000000}"),
            idToken: jwt(payload: "{\"exp\":1500000}"),
            tokenType: "Bearer",
            expirationDate: Date(timeIntervalSince1970: 1_000_300),
            claims: [:],
            obtainedAt: Date(timeIntervalSince1970: 1_000_000),
            idTokenExpiresAt: AceIDDeviceFlow.jwtExp(jwt(payload: "{\"exp\":1500000}")),
            refreshTokenExpiresAt: AceIDDeviceFlow.jwtExp(jwt(payload: "{\"exp\":2000000}"))
        )
        let info = session.sessionInfo
        XCTAssertEqual(info.accessTokenExpiresAt, Date(timeIntervalSince1970: 1_000_300))
        XCTAssertEqual(info.idTokenExpiresAt, Date(timeIntervalSince1970: 1_500_000))
        XCTAssertEqual(info.refreshTokenExpiresAt, Date(timeIntervalSince1970: 2_000_000))
        XCTAssertTrue(info.expiryKnown)
        XCTAssertTrue(info.canRefresh)
    }

    func testDPoPProofShapeAndSignature() throws {
        func decodeJSON(_ segment: String) throws -> [String: Any] {
            let data = try XCTUnwrap(AceIDDeviceFlow.decodeBase64URL(segment))
            return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
        }

        let keyPair = AceIDDpopKeyPair()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let proof = keyPair.createProof(
            method: "post",
            url: "https://identity.example.com/token",
            accessToken: "access-token",
            now: now
        )
        let parts = proof.split(separator: ".").map(String.init)
        XCTAssertEqual(parts.count, 3)

        let header = try decodeJSON(parts[0])
        XCTAssertEqual(header["typ"] as? String, "dpop+jwt")
        XCTAssertEqual(header["alg"] as? String, "ES256")
        XCTAssertNil(header["kid"])
        let jwk = try XCTUnwrap(header["jwk"] as? [String: Any])
        XCTAssertEqual(jwk["kty"] as? String, "EC")
        XCTAssertEqual(jwk["crv"] as? String, "P-256")
        XCTAssertEqual((jwk["x"] as? String)?.count, 43)
        XCTAssertEqual((jwk["y"] as? String)?.count, 43)
        XCTAssertNil(jwk["d"])

        let payload = try decodeJSON(parts[1])
        XCTAssertEqual(payload["htm"] as? String, "POST")
        XCTAssertEqual(payload["htu"] as? String, "https://identity.example.com/token")
        XCTAssertEqual((payload["iat"] as? NSNumber)?.intValue, 1_700_000_000)
        XCTAssertNotNil(payload["jti"])
        let expectedAth = aceIDBase64URL(Data([UInt8](SHA256.hash(data: Data("access-token".utf8)))))
        XCTAssertEqual(payload["ath"] as? String, expectedAth)

        // The signature verifies against the advertised public key.
        let x = try XCTUnwrap(AceIDDeviceFlow.decodeBase64URL(jwk["x"] as? String ?? ""))
        let y = try XCTUnwrap(AceIDDeviceFlow.decodeBase64URL(jwk["y"] as? String ?? ""))
        var rawPoint = Data([0x04])
        rawPoint.append(x)
        rawPoint.append(y)
        var rawXY = Data()
        rawXY.append(x)
        rawXY.append(y)
        // CryptoKit's rawRepresentation spelling changed across SDKs: some
        // builds expect the X9.63 point (0x04 || x || y), others the bare
        // coordinates (x || y). Accept whichever this toolchain takes.
        let publicKey: P256.Signing.PublicKey
        if let prefixed = try? P256.Signing.PublicKey(rawRepresentation: rawPoint) {
            publicKey = prefixed
        } else {
            publicKey = try P256.Signing.PublicKey(rawRepresentation: rawXY)
        }
        let signatureData = try XCTUnwrap(AceIDDeviceFlow.decodeBase64URL(parts[2]))
        XCTAssertEqual(signatureData.count, 64)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: signatureData)
        XCTAssertTrue(try publicKey.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8)))

        // Thumbprint recomputation (RFC 7636 canonical member order).
        let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(jwk["x"] as? String ?? "")\",\"y\":\"\(jwk["y"] as? String ?? "")\"}"
        XCTAssertEqual(keyPair.thumbprint, aceIDBase64URL(Data([UInt8](SHA256.hash(data: Data(canonical.utf8))))))

        // Without an access token there is no ath claim.
        let anonymous = try decodeJSON(
            keyPair.createProof(method: "GET", url: "https://identity.example.com/token", now: now)
                .split(separator: ".").map(String.init)[1]
        )
        XCTAssertNil(anonymous["ath"])
    }

    func testConfigurationProactiveAndDPoPDefaults() throws {
        let config = try makeConfig()
        XCTAssertFalse(config.dpop)
        XCTAssertEqual(config.refreshAheadSeconds, 120)
        XCTAssertThrowsError(try AceIDConfiguration(
            issuer: URL(string: "https://identity.example.com")!,
            clientID: "client",
            redirectURI: URL(string: "com.example.app:/oauth/callback")!,
            refreshAheadSeconds: -1
        ))
    }

    @MainActor
    func testCancelWithoutPollReturnsFalse() throws {
        let client = AceIDClient(configuration: try makeConfig())
        XCTAssertFalse(client.cancelDeviceAuthorization())
        XCTAssertFalse(client.lastSignOutRevoked)
    }
}
