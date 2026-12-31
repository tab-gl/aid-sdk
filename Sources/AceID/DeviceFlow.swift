import Foundation
import CryptoKit
import AppAuth

/// Device authorization response (RFC 8628 §3.2), normalized for the app.
///
/// `deviceCode` is a secret: it is sent only to the token endpoint and must
/// never be logged. `formattedUserCode` is the human-facing grouping
/// (`ABCD-1234`) the provider's page shows.
public struct AceIDDeviceAuthorization: Sendable {
    public let deviceCode: String
    public let userCode: String
    public let formattedUserCode: String
    public let verificationURI: URL
    public let verificationURIComplete: URL
    /// Seconds, as the provider reported them.
    public let expiresInSeconds: TimeInterval
    public let expiresAt: Date
    public let intervalSeconds: Int
}

/// Polling state machine: pending, then (slowDown), then approvedOnPhone.
public enum AceIDDevicePollStatus: Sendable {
    case pending
    case slowDown
    case approvedOnPhone
}

/// First-class waiting state emitted while a device poll is in flight.
public struct AceIDDevicePollUpdate: Sendable {
    public let status: AceIDDevicePollStatus
    /// The interval the poller will wait before the next attempt, in seconds.
    public let intervalSeconds: TimeInterval
    public let expiresAt: Date
}

/// A pushed authorization request (RFC 9126).
public struct AceIDPushedAuthorization: Sendable {
    public let requestUri: String
    public let expiresInSeconds: TimeInterval
}

/// Credential-free expiry view of a session. Safe to log or display.
///
/// `refreshTokenExpiresAt` / `idTokenExpiresAt` are nil when the tokens are
/// opaque or carry no `exp` claim — "unknown" is reported as nil rather than
/// guessed. These values are observability only and are never trusted for a
/// security decision.
public struct AceIDSessionInfo: Sendable {
    public let accessTokenExpiresAt: Date
    public let refreshTokenExpiresAt: Date?
    public let idTokenExpiresAt: Date?
    public let secondsRemaining: TimeInterval?
    public let expiryKnown: Bool
    public let canRefresh: Bool
}

public extension AceIDSession {
    /// Credential-free expiry view of this session.
    var sessionInfo: AceIDSessionInfo {
        AceIDSessionInfo(
            accessTokenExpiresAt: expirationDate,
            refreshTokenExpiresAt: refreshTokenExpiresAt,
            idTokenExpiresAt: idTokenExpiresAt,
            secondsRemaining: expirationDate.timeIntervalSinceNow,
            expiryKnown: expirationDate.timeIntervalSince1970 > 0,
            canRefresh: !(refreshToken ?? "").isEmpty
        )
    }
}

/// RFC 8628 helpers shared by the device methods.
enum AceIDDeviceFlow {
    /// OAuth device-flow error codes returned by the token endpoint (§3.5).
    static let errorCodes = ["authorization_pending", "slow_down", "access_denied", "expired_token"]
    static let deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

    /// Group a user code the way the provider's page shows it (`ABCD-1234`).
    ///
    /// The raw code is uppercased, stripped of existing separators, and chunked
    /// in groups of four. A short code is returned as-is rather than padded,
    /// because padding would change what the person must type.
    static func formatUserCode(_ userCode: String) -> String {
        let cleaned = userCode.filter { $0.isLetter || $0.isNumber }.uppercased()
        if cleaned.isEmpty { return userCode }
        var groups: [String] = []
        var remainder = cleaned[...]
        while !remainder.isEmpty {
            let chunk = remainder.prefix(4)
            groups.append(String(chunk))
            remainder = remainder.dropFirst(chunk.count)
        }
        return groups.joined(separator: "-")
    }

    /// Parse and validate a device authorization response (§3.2).
    static func parseDeviceAuthorization(json: [String: Any], now: Date) throws -> AceIDDeviceAuthorization {
        func requiredString(_ name: String) throws -> String {
            guard let value = json[name] as? String, !value.isEmpty else {
                throw AceIDError.invalidDeviceAuthorization("Device authorization response is missing \"\(name)\".")
            }
            return value
        }
        func requiredURL(_ name: String) throws -> URL {
            let value = try requiredString(name)
            guard let url = URL(string: value) else {
                throw AceIDError.invalidDeviceAuthorization("Device authorization response has an invalid \"\(name)\".")
            }
            return url
        }
        let userCode = try requiredString("user_code")
        guard let expiresIn = (json["expires_in"] as? NSNumber)?.doubleValue,
              expiresIn.isFinite, expiresIn > 0 else {
            throw AceIDError.invalidDeviceAuthorization("Device authorization response has an invalid \"expires_in\".")
        }
        let interval = (json["interval"] as? NSNumber)?.doubleValue
        return AceIDDeviceAuthorization(
            deviceCode: try requiredString("device_code"),
            userCode: userCode,
            formattedUserCode: formatUserCode(userCode),
            verificationURI: try requiredURL("verification_uri"),
            verificationURIComplete: try requiredURL("verification_uri_complete"),
            expiresInSeconds: expiresIn,
            expiresAt: now.addingTimeInterval(expiresIn),
            intervalSeconds: Int(interval ?? 0) > 0 ? Int(interval ?? 5) : 5
        )
    }

    /// Best-effort `exp` extraction from a JWT-shaped token, for observability
    /// only — never trusted for a security decision. Nil for opaque tokens.
    static func jwtExp(_ token: String?) -> Date? {
        guard let token, !token.isEmpty else { return nil }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = decodeBase64URL(String(parts[1])),
              let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let exp = claims["exp"] as? NSNumber else { return nil }
        let seconds = exp.doubleValue
        guard seconds.isFinite, seconds >= 0 else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }

    static func decodeBase64URL(_ value: String) -> Data? {
        var base64 = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        return Data(base64Encoded: base64)
    }
}

func aceIDBase64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// Tokens parsed from a token-endpoint JSON body, before OIDAuthState adoption.
struct AceIDRawTokens {
    let accessToken: String
    let tokenType: String
    let expiresInSeconds: TimeInterval?
    let refreshToken: String?
    let idToken: String?
    let scope: String?

    static func parse(json: [String: Any]) -> AceIDRawTokens? {
        guard let accessToken = json["access_token"] as? String, !accessToken.isEmpty else { return nil }
        return AceIDRawTokens(
            accessToken: accessToken,
            tokenType: (json["token_type"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Bearer",
            expiresInSeconds: (json["expires_in"] as? NSNumber)?.doubleValue,
            refreshToken: json["refresh_token"] as? String,
            idToken: json["id_token"] as? String,
            scope: json["scope"] as? String
        )
    }

    /// Parameters for `OIDTokenResponse(request:parameters:)`.
    var oidParameters: [String: NSObject] {
        var parameters: [String: NSObject] = [
            "access_token": accessToken as NSString,
            "token_type": tokenType as NSString,
        ]
        if let expiresInSeconds { parameters["expires_in"] = NSNumber(value: expiresInSeconds) }
        if let refreshToken { parameters["refresh_token"] = refreshToken as NSString }
        if let idToken { parameters["id_token"] = idToken as NSString }
        if let scope { parameters["scope"] = scope as NSString }
        return parameters
    }
}

/// An ephemeral P-256 key pair that mints RFC 9449 DPoP proofs.
///
/// Opt-in only (`dpop` in the configuration). The proof is an ES256 JWS with
/// the public JWK in the header and no `kid`. The key lives in memory for the
/// client's lifetime and is never persisted, so a bound token only works with
/// proofs from the process that obtained it — the same trade-off the other
/// Ace ID SDKs make. Note AppAuth performs the code exchange and refreshes
/// internally without a header hook, so proofs cover the SDK's own requests
/// (device authorization, PAR, device poll, revocation); AppAuth-issued
/// tokens are used with their issued `Bearer` scheme.
struct AceIDDpopKeyPair {
    private let privateKey: P256.Signing.PrivateKey
    let publicJWK: [String: String]

    init() {
        let key = P256.Signing.PrivateKey()
        privateKey = key
        let point = key.publicKey.x963Representation
        let x = point.dropFirst().prefix(32)
        let y = point.dropFirst(33)
        publicJWK = [
            "kty": "EC",
            "crv": "P-256",
            "x": aceIDBase64URL(Data(x)),
            "y": aceIDBase64URL(Data(y)),
        ]
    }

    /// The RFC 7636 JWK thumbprint of the public key.
    var thumbprint: String {
        let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(publicJWK["x"] ?? "")\",\"y\":\"\(publicJWK["y"] ?? "")\"}"
        return aceIDBase64URL(Data(canonical.utf8))
    }

    func createProof(method: String, url: String, accessToken: String? = nil, now: Date = Date()) -> String {
        let header: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": publicJWK]
        var payload: [String: Any] = [
            "htm": method.uppercased(),
            "htu": url,
            "iat": NSNumber(value: Int(now.timeIntervalSince1970)),
            "jti": UUID().uuidString,
        ]
        if let accessToken, !accessToken.isEmpty {
            payload["ath"] = aceIDBase64URL(Data([UInt8](SHA256.hash(data: Data(accessToken.utf8)))))
        }
        let signingInput = aceIDBase64URL(jsonData(header)) + "." + aceIDBase64URL(jsonData(payload))
        let signature = try! privateKey.signature(for: Data(signingInput.utf8))
        return signingInput + "." + aceIDBase64URL(signature.rawRepresentation)
    }

    private func jsonData(_ object: [String: Any]) -> Data {
        // Serializing a fixed string/number dictionary cannot fail in practice.
        try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
}

/// Endpoints read from the discovery document for the SDK's own requests.
struct AceIDDiscoveryEndpoints {
    let tokenEndpoint: URL
    let authorizationEndpoint: URL?
    let deviceAuthorizationEndpoint: URL?
    let pushedAuthorizationRequestEndpoint: URL?
    let revocationEndpoint: URL?
    let grantTypesSupported: [String]
}

extension AceIDClient {
    /// Fetch and validate the discovery document for SDK-issued requests.
    ///
    /// The token endpoint is required and must be a safe endpoint; optional
    /// endpoints that are missing or unsafe are reported as nil (the feature
    /// is then unavailable) rather than failing the whole fetch.
    func fetchDiscoveryEndpoints(completion: @escaping (Result<AceIDDiscoveryEndpoints, Error>) -> Void) {
        let issuer = configuration.issuer
        var discoveryURL = issuer
        discoveryURL.appendPathComponent(".well-known")
        discoveryURL.appendPathComponent("openid-configuration")
        var request = URLRequest(
            url: discoveryURL,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: 10
        )
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        URLSession.shared.dataTask(with: request) { data, response, error in
            let result: Result<AceIDDiscoveryEndpoints, Error>
            if let error {
                result = .failure(error)
            } else if let response = response as? HTTPURLResponse,
                      (200...299).contains(response.statusCode),
                      let data, data.count <= 1_000_000,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let issuerString = json["issuer"] as? String,
                      AceIDIDTokenVerifier.sameIssuer(issuerString, issuer.absoluteString),
                      let tokenString = json["token_endpoint"] as? String,
                      let tokenEndpoint = URL(string: tokenString),
                      Self.isSafeEndpoint(tokenEndpoint, issuer: issuer) {
                func optionalEndpoint(_ name: String) -> URL? {
                    guard let value = json[name] as? String, let url = URL(string: value),
                          Self.isSafeEndpoint(url, issuer: issuer) else { return nil }
                    return url
                }
                result = .success(AceIDDiscoveryEndpoints(
                    tokenEndpoint: tokenEndpoint,
                    authorizationEndpoint: optionalEndpoint("authorization_endpoint"),
                    deviceAuthorizationEndpoint: optionalEndpoint("device_authorization_endpoint"),
                    pushedAuthorizationRequestEndpoint: optionalEndpoint("pushed_authorization_request_endpoint"),
                    revocationEndpoint: optionalEndpoint("revocation_endpoint"),
                    grantTypesSupported: json["grant_types_supported"] as? [String] ?? []
                ))
            } else {
                result = .failure(AceIDError.invalidDiscoveryResponse)
            }
            DispatchQueue.main.async { completion(result) }
        }.resume()
    }

    /// Map a failed token-endpoint response to a typed error carrying the
    /// OAuth error code when the provider supplied one.
    nonisolated static func tokenEndpointError(data: Data?, response: URLResponse?) -> Error {
        if let data,
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let code = json["error"] as? String, !code.isEmpty {
            return AceIDError.tokenEndpoint(code)
        }
        return AceIDError.httpFailure((response as? HTTPURLResponse)?.statusCode ?? 0)
    }

    func dpopProofHeader(method: String, url: URL, accessToken: String?) -> String? {
        dpopKeyPair?.createProof(method: method, url: url.absoluteString, accessToken: accessToken)
    }

    func formEncodedRequest(url: URL, fields: [String: String], accessTokenForDPoP: String? = nil) -> URLRequest {
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let proof = dpopProofHeader(method: "POST", url: url, accessToken: accessTokenForDPoP) {
            request.setValue(proof, forHTTPHeaderField: "DPoP")
        }
        request.httpBody = fields.map { "\(Self.formEscape($0.key))=\(Self.formEscape($0.value))" }
            .sorted().joined(separator: "&").data(using: .utf8)
        return request
    }

    /// Push authorization parameters (RFC 9126 §2). Never retried: a PAR
    /// request is a stateful POST and a retry would push the same request twice.
    func pushAuthorizationRequest(
        _ parameters: [String: String],
        at endpoint: URL,
        completion: @escaping (Result<AceIDPushedAuthorization, Error>) -> Void
    ) {
        let request = formEncodedRequest(url: endpoint, fields: parameters)
        URLSession.shared.dataTask(with: request) { data, response, error in
            let result: Result<AceIDPushedAuthorization, Error>
            if let error {
                result = .failure(error)
            } else if let response = response as? HTTPURLResponse,
                      (200...299).contains(response.statusCode),
                      let data,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let requestUri = json["request_uri"] as? String, !requestUri.isEmpty {
                let expiresIn = (json["expires_in"] as? NSNumber)?.doubleValue
                result = .success(AceIDPushedAuthorization(
                    requestUri: requestUri,
                    expiresInSeconds: (expiresIn ?? 0) > 0 ? (expiresIn ?? 90) : 90
                ))
            } else if let response = response as? HTTPURLResponse, (200...299).contains(response.statusCode) {
                result = .failure(AceIDError.invalidDiscoveryResponse)
            } else {
                result = .failure(Self.tokenEndpointError(data: data, response: response))
            }
            DispatchQueue.main.async { completion(result) }
        }.resume()
    }

    /// Request a device authorization code (RFC 8628 §3.1) for a second screen.
    ///
    /// Show `formattedUserCode` with the verification URI, then call
    /// `pollDeviceToken` to wait for approval on the person's phone. No
    /// browser is opened.
    public func requestDeviceAuthorization(
        completion: @escaping (Result<AceIDDeviceAuthorization, Error>) -> Void
    ) {
        fetchDiscoveryEndpoints { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let endpoints):
                guard let endpoint = endpoints.deviceAuthorizationEndpoint else {
                    completion(.failure(AceIDError.invalidDeviceAuthorization(
                        "The identity provider does not advertise a device_authorization_endpoint."
                    )))
                    return
                }
                if !endpoints.grantTypesSupported.isEmpty,
                   !endpoints.grantTypesSupported.contains(AceIDDeviceFlow.deviceGrantType) {
                    completion(.failure(AceIDError.invalidDiscoveryResponse))
                    return
                }
                let request = self.formEncodedRequest(url: endpoint, fields: [
                    "client_id": self.configuration.clientID,
                    "scope": self.configuration.scopes.joined(separator: " "),
                ])
                URLSession.shared.dataTask(with: request) { data, response, error in
                    let outcome: Result<AceIDDeviceAuthorization, Error>
                    if let error {
                        outcome = .failure(error)
                    } else if let response = response as? HTTPURLResponse,
                              (200...299).contains(response.statusCode),
                              let data,
                              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                        outcome = Result { try AceIDDeviceFlow.parseDeviceAuthorization(json: json, now: Date()) }
                    } else if let response = response as? HTTPURLResponse, (200...299).contains(response.statusCode) {
                        outcome = .failure(AceIDError.invalidDeviceAuthorization(
                            "Device authorization response is not valid JSON."
                        ))
                    } else {
                        outcome = .failure(Self.tokenEndpointError(data: data, response: response))
                    }
                    DispatchQueue.main.async { completion(outcome) }
                }.resume()
            }
        }
    }

    /// Poll until the person approves the code on their phone, then store and
    /// return the session.
    ///
    /// `onPoll` receives `.pending`, then (`.slowDown`), then
    /// `.approvedOnPhone`. Denial and expiry fail with
    /// `AceIDError.tokenEndpoint` carrying the OAuth code. Calling
    /// `cancelDeviceAuthorization()` (for example from `onPoll`) stops the
    /// wait with `AceIDError.deviceAuthorizationCancelled`; a poll already on
    /// the wire may still land and its result is discarded.
    ///
    /// `intervalOverride` replaces the provider's polling interval (mainly for
    /// tests); `slow_down` still adds five seconds on top of it.
    public func pollDeviceToken(
        _ authorization: AceIDDeviceAuthorization,
        onPoll: ((AceIDDevicePollUpdate) -> Void)? = nil,
        intervalOverride: TimeInterval? = nil,
        completion: @escaping (Result<AceIDSession, Error>) -> Void
    ) {
        if let intervalOverride, !(intervalOverride.isFinite && intervalOverride > 0) {
            completion(.failure(AceIDError.invalidConfiguration(
                "intervalOverride must be a positive finite number of seconds."
            )))
            return
        }
        devicePollEpoch += 1
        let epoch = devicePollEpoch
        devicePollActive = true
        var interval = intervalOverride ?? TimeInterval(authorization.intervalSeconds)

        func currentUpdate(_ status: AceIDDevicePollStatus) -> AceIDDevicePollUpdate {
            AceIDDevicePollUpdate(status: status, intervalSeconds: interval, expiresAt: authorization.expiresAt)
        }

        func scheduleNext() {
            DispatchQueue.main.asyncAfter(deadline: .now() + interval) {
                attempt()
            }
        }

        func attempt() {
            guard self.devicePollActive, self.devicePollEpoch == epoch else {
                completion(.failure(AceIDError.deviceAuthorizationCancelled))
                return
            }
            if Date() >= authorization.expiresAt {
                self.finishDevicePoll(epoch: epoch)
                completion(.failure(AceIDError.tokenEndpoint("expired_token")))
                return
            }
            guard let endpoints = self.devicePollEndpoints else {
                self.finishDevicePoll(epoch: epoch)
                completion(.failure(AceIDError.invalidDiscoveryResponse))
                return
            }
            self.performDevicePollAttempt(tokenEndpoint: endpoints.tokenEndpoint, deviceCode: authorization.deviceCode) { outcome in
                guard self.devicePollActive, self.devicePollEpoch == epoch else {
                    completion(.failure(AceIDError.deviceAuthorizationCancelled))
                    return
                }
                switch outcome {
                case .failure(let error):
                    self.finishDevicePoll(epoch: epoch)
                    completion(.failure(error))
                case .success(.pending):
                    onPoll?(currentUpdate(.pending))
                    scheduleNext()
                case .success(.slowDown):
                    interval += 5
                    onPoll?(currentUpdate(.slowDown))
                    scheduleNext()
                case .success(.approved(let rawTokens)):
                    guard let idToken = rawTokens.idToken else {
                        self.finishDevicePoll(epoch: epoch)
                        completion(.failure(AceIDError.invalidIDToken(
                            "The token response did not contain an ID token."
                        )))
                        return
                    }
                    AceIDIDTokenVerifier.validate(
                        token: idToken,
                        issuer: self.configuration.issuer,
                        clientID: self.configuration.clientID,
                        expectedNonce: nil
                    ) { validation in
                        DispatchQueue.main.async {
                            guard self.devicePollActive, self.devicePollEpoch == epoch else {
                                completion(.failure(AceIDError.deviceAuthorizationCancelled))
                                return
                            }
                            switch validation {
                            case .failure(let error):
                                self.finishDevicePoll(epoch: epoch)
                                completion(.failure(error))
                            case .success(let claims):
                                do {
                                    let session = try self.adoptTokenResponse(
                                        parameters: rawTokens.oidParameters,
                                        endpoints: endpoints,
                                        grantType: AceIDDeviceFlow.deviceGrantType,
                                        refreshToken: rawTokens.refreshToken,
                                        additionalParameters: ["device_code": authorization.deviceCode],
                                        obtainedAt: Date(),
                                        claims: claims
                                    )
                                    self.finishDevicePoll(epoch: epoch)
                                    onPoll?(currentUpdate(.approvedOnPhone))
                                    completion(.success(session))
                                } catch {
                                    self.finishDevicePoll(epoch: epoch)
                                    completion(.failure(error))
                                }
                            }
                        }
                    }
                }
            }
        }

        fetchDiscoveryEndpoints { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.finishDevicePoll(epoch: epoch)
                completion(.failure(error))
            case .success(let endpoints):
                self.devicePollEndpoints = endpoints
                attempt()
            }
        }
    }

    /// Stop an in-flight `pollDeviceToken` without signing in.
    ///
    /// Returns whether a poll was running. The poll completes with
    /// `AceIDError.deviceAuthorizationCancelled` on its next step; a token
    /// request already on the wire is allowed to finish and its result
    /// discarded.
    @discardableResult
    public func cancelDeviceAuthorization() -> Bool {
        guard devicePollActive else { return false }
        devicePollEpoch += 1
        devicePollActive = false
        return true
    }

    func finishDevicePoll(epoch: Int) {
        if devicePollEpoch == epoch {
            devicePollActive = false
        }
    }

    /// One device-token poll (§3.4). `authorization_pending` and `slow_down`
    /// come back as outcomes, not errors; terminal denials and every other
    /// provider error fail with `AceIDError.tokenEndpoint` carrying the OAuth
    /// code. Never retried: a timed-out poll may already have redeemed the code.
    func performDevicePollAttempt(
        tokenEndpoint: URL,
        deviceCode: String,
        completion: @escaping (Result<AceIDDevicePollOutcome, Error>) -> Void
    ) {
        let request = formEncodedRequest(url: tokenEndpoint, fields: [
            "grant_type": AceIDDeviceFlow.deviceGrantType,
            "device_code": deviceCode,
            "client_id": configuration.clientID,
        ])
        URLSession.shared.dataTask(with: request) { data, response, error in
            let outcome: Result<AceIDDevicePollOutcome, Error>
            if let error {
                outcome = .failure(error)
            } else if let response = response as? HTTPURLResponse,
                      (200...299).contains(response.statusCode),
                      let data,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let rawTokens = AceIDRawTokens.parse(json: json) {
                outcome = .success(.approved(rawTokens))
            } else if let data,
                      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let code = json["error"] as? String,
                      AceIDDeviceFlow.errorCodes.contains(code) {
                switch code {
                case "authorization_pending":
                    outcome = .success(.pending)
                case "slow_down":
                    outcome = .success(.slowDown)
                default:
                    outcome = .failure(AceIDError.tokenEndpoint(code))
                }
            } else {
                outcome = .failure(Self.tokenEndpointError(data: data, response: response))
            }
            DispatchQueue.main.async { completion(outcome) }
        }.resume()
    }

    /// Adopt tokens obtained elsewhere (for example by a companion surface)
    /// as this device's session.
    ///
    /// The ID token is verified exactly like a browser sign-in's, without a
    /// nonce (the other surface owns it). When `expectedSubject` is given, its
    /// value must match the verified ID token. `expiresIn` defaults to the ID
    /// token's remaining lifetime when it carries an `exp` claim.
    public func importSession(
        accessToken: String,
        refreshToken: String?,
        idToken: String,
        tokenType: String = "Bearer",
        expiresIn: TimeInterval? = nil,
        expectedSubject: String? = nil,
        completion: @escaping (Result<AceIDSession, Error>) -> Void
    ) {
        guard !accessToken.isEmpty else {
            completion(.failure(AceIDError.invalidConfiguration("accessToken must not be empty.")))
            return
        }
        AceIDIDTokenVerifier.validate(
            token: idToken,
            issuer: configuration.issuer,
            clientID: configuration.clientID,
            expectedNonce: nil
        ) { [weak self] validation in
            guard let self else { return }
            switch validation {
            case .failure(let error):
                completion(.failure(error))
            case .success(let claims):
                if let expectedSubject, claims["sub"] != expectedSubject {
                    completion(.failure(AceIDError.invalidIDToken(
                        "Imported session subject does not match the expected user."
                    )))
                    return
                }
                let effectiveExpiresIn = expiresIn
                    ?? AceIDDeviceFlow.jwtExp(idToken)?.timeIntervalSince(Date())
                guard let effectiveExpiresIn, effectiveExpiresIn > 0 else {
                    completion(.failure(AceIDError.invalidConfiguration(
                        "importSession requires expiresIn when the ID token carries no usable exp claim."
                    )))
                    return
                }
                fetchDiscoveryEndpoints { result in
                    switch result {
                    case .failure(let error):
                        completion(.failure(error))
                    case .success(let endpoints):
                        var parameters: [String: NSObject] = [
                            "access_token": accessToken as NSString,
                            "token_type": tokenType as NSString,
                            "id_token": idToken as NSString,
                            "expires_in": NSNumber(value: effectiveExpiresIn),
                            "scope": self.configuration.scopes.joined(separator: " ") as NSString,
                        ]
                        if let refreshToken {
                            parameters["refresh_token"] = refreshToken as NSString
                        }
                        do {
                            let session = try self.adoptTokenResponse(
                                parameters: parameters,
                                endpoints: endpoints,
                                grantType: OIDGrantTypeRefreshToken,
                                refreshToken: refreshToken,
                                additionalParameters: [:],
                                obtainedAt: Date(),
                                claims: claims
                            )
                            completion(.success(session))
                        } catch {
                            completion(.failure(error))
                        }
                    }
                }
            }
        }
    }

    /// Credential-free expiry view of the stored session, or nil when signed out.
    public func sessionInfo() throws -> AceIDSessionInfo? {
        try currentSession()?.sessionInfo
    }

    /// AppAuth's token request/response dictionaries are
    /// `NSDictionary<NSString*, id<NSCopying>>`, imported as
    /// `[String: any NSCopying & NSObjectProtocol]`. Plain `NSObject` values
    /// do not satisfy `NSCopying` statically, so values are narrowed to the
    /// concrete Foundation types that do (NSString, NSNumber, arrays).
    private func appAuthParameters(
        _ parameters: [String: NSObject]
    ) -> [String: any NSCopying & NSObjectProtocol] {
        var out: [String: any NSCopying & NSObjectProtocol] = [:]
        for (key, value) in parameters {
            if let string = value as? NSString {
                out[key] = string
            } else if let number = value as? NSNumber {
                out[key] = number
            } else if let array = value as? NSArray {
                out[key] = array
            } else if let dict = value as? NSDictionary {
                out[key] = dict
            } else {
                out[key] = NSString(string: "\(value)")
            }
        }
        return out
    }

    /// Persist tokens received outside a browser flow as an `OIDAuthState`, so
    /// later refreshes run through AppAuth exactly like a browser sign-in.
    func adoptTokenResponse(
        parameters: [String: NSObject],
        endpoints: AceIDDiscoveryEndpoints,
        grantType: String,
        refreshToken: String?,
        additionalParameters: [String: String],
        obtainedAt: Date,
        claims: [String: String]
    ) throws -> AceIDSession {
        let authorizationEndpoint: URL = endpoints.authorizationEndpoint ?? configuration.issuer
        let serviceConfiguration: OIDServiceConfiguration = OIDServiceConfiguration(
            authorizationEndpoint: authorizationEndpoint,
            tokenEndpoint: endpoints.tokenEndpoint,
            issuer: configuration.issuer,
            registrationEndpoint: nil,
            endSessionEndpoint: nil
        )
        let tokenRequest: OIDTokenRequest = OIDTokenRequest(
            configuration: serviceConfiguration,
            grantType: grantType,
            authorizationCode: nil,
            redirectURL: configuration.redirectURI,
            clientID: configuration.clientID,
            clientSecret: nil,
            scope: configuration.scopes.joined(separator: " "),
            refreshToken: refreshToken,
            codeVerifier: nil,
            additionalParameters: additionalParameters.isEmpty ? nil : additionalParameters,
            additionalHeaders: nil
        )
        let tokenResponse: OIDTokenResponse = OIDTokenResponse(request: tokenRequest, parameters: appAuthParameters(parameters))
        let authState: OIDAuthState = OIDAuthState(
            authorizationResponse: nil,
            tokenResponse: tokenResponse,
            registrationResponse: nil
        )
        sessionGeneration = UUID()
        try persist(authState)
        guard let accessToken = tokenResponse.accessToken else {
            throw AceIDError.missingSession
        }
        let expiresIn = (parameters["expires_in"] as? NSNumber)?.doubleValue
        let expirationDate = tokenResponse.accessTokenExpirationDate
            ?? expiresIn.map { obtainedAt.addingTimeInterval($0) }
        guard let expirationDate else {
            throw AceIDError.missingSession
        }
        return AceIDSession(
            accessToken: accessToken,
            refreshToken: tokenResponse.refreshToken,
            idToken: tokenResponse.idToken,
            tokenType: tokenResponse.tokenType ?? "Bearer",
            expirationDate: expirationDate,
            claims: claims,
            obtainedAt: obtainedAt,
            idTokenExpiresAt: AceIDDeviceFlow.jwtExp(tokenResponse.idToken),
            refreshTokenExpiresAt: AceIDDeviceFlow.jwtExp(tokenResponse.refreshToken)
        )
    }
}

/// One device-token poll attempt: approved, still waiting, or asked to slow down.
enum AceIDDevicePollOutcome {
    case approved(AceIDRawTokens)
    case pending
    case slowDown
}
   claims: claims,
            obtainedAt: obtainedAt,
            idTokenExpiresAt: AceIDDeviceFlow.jwtExp(tokenResponse.idToken),
            refreshTokenExpiresAt: AceIDDeviceFlow.jwtExp(tokenResponse.refreshToken)
        )
    }
}

/// One device-token poll attempt: approved, still waiting, or asked to slow down.
enum AceIDDevicePollOutcome {
    case approved(AceIDRawTokens)
    case pending
    case slowDown
}
