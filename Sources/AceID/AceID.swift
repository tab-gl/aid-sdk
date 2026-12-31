import Foundation
import Security
import CryptoKit
import AppAuth
#if canImport(UIKit)
import UIKit
#endif

public enum AceIDError: Error, LocalizedError {
    case invalidConfiguration(String)
    case missingAuthorizationFlow
    case missingSession
    case revocationEndpointUnavailable
    case invalidDiscoveryResponse
    case invalidIDToken(String)
    case httpFailure(Int)
    case secureStorageFailure(OSStatus)
    /// Token-endpoint OAuth error code (e.g. `access_denied` during a device poll).
    case tokenEndpoint(String)
    case invalidDeviceAuthorization(String)
    case deviceAuthorizationCancelled

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let message): return message
        case .missingAuthorizationFlow: return "No authorization flow is pending."
        case .missingSession: return "No authenticated session is available."
        case .revocationEndpointUnavailable: return "The identity provider does not advertise a token revocation endpoint."
        case .invalidDiscoveryResponse: return "The identity provider returned invalid discovery metadata."
        case .invalidIDToken(let message): return message
        case .httpFailure(let status): return "The identity provider returned HTTP status \(status)."
        case .secureStorageFailure(let status): return "Secure storage operation failed (OSStatus \(status))."
        case .tokenEndpoint(let code): return "The identity provider returned token error \(code)."
        case .invalidDeviceAuthorization(let message): return message
        case .deviceAuthorizationCancelled: return "Device sign-in polling was cancelled."
        }
    }
}

public struct AceIDConfiguration: Sendable {
    public let issuer: URL
    public let clientID: String
    public let redirectURI: URL
    public let scopes: [String]
    /// Opt in to RFC 9449 DPoP proofs on SDK-issued token requests.
    public let dpop: Bool
    /// Seconds before access-token expiry at which `validAccessToken` refreshes
    /// proactively. `0` disables proactive refresh.
    public let refreshAheadSeconds: TimeInterval

    public init(issuer: URL, clientID: String, redirectURI: URL, scopes: [String] = ["openid", "profile", "email"], dpop: Bool = false, refreshAheadSeconds: TimeInterval = 120) throws {
        guard refreshAheadSeconds.isFinite && refreshAheadSeconds >= 0 else {
            throw AceIDError.invalidConfiguration("refreshAheadSeconds must be a finite, non-negative number of seconds.")
        }
        guard !clientID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw AceIDError.invalidConfiguration("clientID must not be empty.")
        }
        guard let scheme = issuer.scheme?.lowercased(), issuer.host != nil,
              issuer.user == nil, issuer.password == nil, issuer.query == nil, issuer.fragment == nil else {
            throw AceIDError.invalidConfiguration("issuer must be an absolute URL without credentials, query, or fragment.")
        }
        let loopback = ["localhost", "127.0.0.1", "::1"].contains(issuer.host?.lowercased() ?? "")
        guard scheme == "https" || (scheme == "http" && loopback) else {
            throw AceIDError.invalidConfiguration("issuer must use HTTPS (HTTP loopback is allowed for development).")
        }
        guard Self.isSafeRedirectURI(redirectURI) else {
            throw AceIDError.invalidConfiguration("redirectURI must use HTTPS or a registered custom scheme; HTTP is allowed only for loopback development.")
        }
        let normalizedClientID = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedClientID.contains(where: { $0.isWhitespace }) else {
            throw AceIDError.invalidConfiguration("clientID must not contain whitespace.")
        }
        self.issuer = issuer
        self.clientID = normalizedClientID
        self.redirectURI = redirectURI
        self.dpop = dpop
        self.refreshAheadSeconds = refreshAheadSeconds
        var uniqueScopes: [String] = []
        for rawScope in scopes {
            let scope = rawScope.trimmingCharacters(in: .whitespacesAndNewlines)
            if scope.isEmpty { continue }
            guard !scope.contains(where: { $0.isWhitespace }) else {
                throw AceIDError.invalidConfiguration("Each scope must be a single non-empty scope token.")
            }
            if !uniqueScopes.contains(scope) { uniqueScopes.append(scope) }
        }
        self.scopes = uniqueScopes.contains("openid") ? uniqueScopes : ["openid"] + uniqueScopes
    }

    static func isSafeRedirectURI(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              !scheme.isEmpty,
              url.user == nil,
              url.password == nil,
              url.fragment == nil,
              !["javascript", "data", "file", "ftp", "blob", "about"].contains(scheme) else {
            return false
        }
        if scheme == "https" { return url.host != nil }
        if scheme == "http" {
            return ["localhost", "127.0.0.1", "::1"].contains(url.host?.lowercased() ?? "")
        }
        return true
    }

    static func isAllowedLogoutRedirect(_ url: URL, configuredRedirectURI: URL) -> Bool {
        isSafeRedirectURI(url) && url == configuredRedirectURI
    }
}

public protocol AceIDStateStore: Sendable {
    func read() throws -> Data?
    func write(_ data: Data) throws
    func clear() throws
}

public struct AceIDKeychainStore: AceIDStateStore {
    private let service: String
    private let account: String

    public init(service: String = Bundle.main.bundleIdentifier ?? "tab.aceid.sdk", account: String = "session") {
        self.service = service
        self.account = account
    }

    public func read() throws -> Data? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else {
            throw AceIDError.secureStorageFailure(status)
        }
        return data
    }

    public func write(_ data: Data) throws {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var query = baseQuery
            attributes.forEach { query[$0.key] = $0.value }
            let addStatus = SecItemAdd(query as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw AceIDError.secureStorageFailure(addStatus) }
        } else if status != errSecSuccess {
            throw AceIDError.secureStorageFailure(status)
        }
    }

    public func clear() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AceIDError.secureStorageFailure(status)
        }
    }

    private var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }
}

public struct AceIDSession: Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let idToken: String?
    public let tokenType: String
    public let expirationDate: Date
    /// Claims from a cryptographically verified ID token. Restored synchronous sessions
    /// leave this empty rather than exposing claims decoded from an unverified token.
    public let claims: [String: String]
    /// When the tokens were received, when known (device sign-in and imports).
    public let obtainedAt: Date?
    /// ID-token expiry from its `exp` claim, when present. Observability only;
    /// verification never trusts this value.
    public let idTokenExpiresAt: Date?
    /// Refresh-token expiry when the token is a JWT with an `exp` claim.
    public let refreshTokenExpiresAt: Date?

    public init(accessToken: String, refreshToken: String?, idToken: String?, tokenType: String, expirationDate: Date, claims: [String: String], obtainedAt: Date? = nil, idTokenExpiresAt: Date? = nil, refreshTokenExpiresAt: Date? = nil) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.tokenType = tokenType
        self.expirationDate = expirationDate
        self.claims = claims
        self.obtainedAt = obtainedAt
        self.idTokenExpiresAt = idTokenExpiresAt
        self.refreshTokenExpiresAt = refreshTokenExpiresAt
    }
}

@MainActor
public final class AceIDClient {
    public let configuration: AceIDConfiguration
    let storage: AceIDStateStore
    var cachedAuthState: OIDAuthState?
    /// Invalidates refresh and verification callbacks whenever local auth state changes.
    var sessionGeneration = UUID()
    /// Whether the provider accepted the most recent sign-out revocation.
    public private(set) var lastSignOutRevoked = false
    let dpopKeyPair: AceIDDpopKeyPair?
    var devicePollEpoch = 0
    var devicePollActive = false
    var devicePollEndpoints: AceIDDiscoveryEndpoints?
    var lastProactiveRefreshAttempt: Date?
    #if canImport(UIKit)
    private var authorizationFlow: OIDExternalUserAgentSession?
    private var authorizationGeneration = UUID()
    #endif

    public init(configuration: AceIDConfiguration, storage: AceIDStateStore? = nil) {
        self.configuration = configuration
        self.storage = storage ?? AceIDKeychainStore(account: Self.storageAccount(for: configuration))
        self.dpopKeyPair = configuration.dpop ? AceIDDpopKeyPair() : nil
    }

    /// Keep credentials for different issuer/client pairs in separate Keychain accounts.
    private static func storageAccount(for configuration: AceIDConfiguration) -> String {
        let identity = Data("\(configuration.issuer.absoluteString)\u{0}\(configuration.clientID)".utf8)
        let digest = SHA256.hash(data: identity)
        return "session." + digest.map { String(format: "%02x", $0) }.joined()
    }

    nonisolated static func areSafeAdditionalAuthorizationParameters(_ parameters: [String: String]) -> Bool {
        let reserved: Set<String> = [
            "client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
            "code_challenge", "code_challenge_method", "code_verifier", "grant_type",
            "request", "request_uri"
        ]
        return parameters.allSatisfy { entry in
            let key = entry.key
            let value = entry.value
            return key.range(of: "^[A-Za-z][A-Za-z0-9_.:-]*$", options: .regularExpression) != nil &&
                !reserved.contains(key.lowercased()) &&
                !value.isEmpty &&
                !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        }
    }

    #if canImport(UIKit)
    public func signIn(
        presenting viewController: UIViewController,
        additionalParameters: [String: String] = [:],
        prefersEphemeralSession: Bool = false,
        completion: @escaping (Result<AceIDSession, Error>) -> Void
    ) {
        guard Self.areSafeAdditionalAuthorizationParameters(additionalParameters) else {
            completion(.failure(AceIDError.invalidConfiguration("Additional authorization parameters cannot override OAuth security parameters.")))
            return
        }
        let requestedMaxAge: Int?
        if let parameter = additionalParameters.first(where: { $0.key.lowercased() == "max_age" }) {
            guard parameter.key == "max_age", let parsed = Int(parameter.value), parsed >= 0 else {
                completion(.failure(AceIDError.invalidConfiguration("max_age must be a non-negative integer in seconds.")))
                return
            }
            requestedMaxAge = parsed
        } else {
            requestedMaxAge = nil
        }
        let generation = UUID()
        authorizationGeneration = generation
        sessionGeneration = UUID()
        OIDAuthorizationService.discoverConfiguration(forIssuer: configuration.issuer) { [weak self] service, error in
            DispatchQueue.main.async {
                guard let self else { return }
                guard self.authorizationGeneration == generation else {
                    completion(.failure(AceIDError.missingAuthorizationFlow))
                    return
                }
                if let error { completion(.failure(error)); return }
                guard let service,
                      Self.isValidServiceConfiguration(service, expectedIssuer: self.configuration.issuer) else {
                    completion(.failure(AceIDError.invalidDiscoveryResponse))
                    return
                }
                let present: (OIDAuthorizationRequest) -> Void = { request in
                    self.authorizationFlow = OIDAuthState.authState(
                        byPresenting: request,
                        presenting: viewController,
                        prefersEphemeralSession: prefersEphemeralSession
                    ) { [weak self] state, authError in
                        guard let self else { return }
                        DispatchQueue.main.async {
                            defer { self.authorizationFlow = nil }
                            guard self.authorizationGeneration == generation else {
                                completion(.failure(AceIDError.missingAuthorizationFlow))
                                return
                            }
                            if let authError { completion(.failure(authError)); return }
                            guard let state else {
                                completion(.failure(AceIDError.missingSession))
                                return
                            }
                            guard let idToken = state.lastTokenResponse?.idToken else {
                                try? self.storage.clear()
                                completion(.failure(AceIDError.invalidIDToken("The token response did not contain an ID token.")))
                                return
                            }
                            guard let expectedNonce = state.lastAuthorizationResponse.request.nonce else {
                                try? self.storage.clear()
                                completion(.failure(AceIDError.invalidIDToken("Authorization response is missing the OIDC nonce.")))
                                return
                            }
                            AceIDIDTokenVerifier.validate(
                                token: idToken,
                                issuer: self.configuration.issuer,
                                clientID: self.configuration.clientID,
                                expectedNonce: expectedNonce,
                                maxAgeSeconds: requestedMaxAge
                            ) { validation in
                                DispatchQueue.main.async {
                                    guard self.authorizationGeneration == generation else {
                                        completion(.failure(AceIDError.missingAuthorizationFlow))
                                        return
                                    }
                                    switch validation {
                                    case .failure(let error):
                                        try? self.storage.clear()
                                        completion(.failure(error))
                                    case .success(let claims):
                                        do {
                                            try self.persist(state)
                                            guard let session = Self.makeSession(from: state, claims: claims) else {
                                                try? self.storage.clear()
                                                completion(.failure(AceIDError.missingSession))
                                                return
                                            }
                                            completion(.success(session))
                                        } catch {
                                            completion(.failure(error))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let baseRequest = OIDAuthorizationRequest(
                    configuration: service,
                    clientId: self.configuration.clientID,
                    scopes: self.configuration.scopes,
                    redirectURL: self.configuration.redirectURI,
                    responseType: OIDResponseTypeCode,
                    additionalParameters: additionalParameters.isEmpty ? nil : additionalParameters
                )
                // Pushed authorization requests (RFC 9126) when the provider
                // advertises them: push the parameters first so the browser
                // URL carries only request_uri. AppAuth has no PAR support, so
                // the pushed request URI rides in the authorization endpoint
                // of a rebuilt service configuration, reusing the state, nonce
                // and PKCE values AppAuth generated for `baseRequest`.
                guard self.authorizationGeneration == generation else {
                    completion(.failure(AceIDError.missingAuthorizationFlow))
                    return
                }
                self.fetchDiscoveryEndpoints { endpointsResult in
                    guard self.authorizationGeneration == generation else {
                        completion(.failure(AceIDError.missingAuthorizationFlow))
                        return
                    }
                    guard case .success(let endpoints) = endpointsResult,
                          let parEndpoint = endpoints.pushedAuthorizationRequestEndpoint,
                          let stateValue = baseRequest.state,
                          let nonce = baseRequest.nonce,
                          let codeVerifier = baseRequest.codeVerifier,
                          let codeChallenge = baseRequest.codeChallenge else {
                        // No PAR endpoint (or discovery unavailable): the plain
                        // authorize URL is the documented fallback.
                        present(baseRequest)
                        return
                    }
                    var parameters: [String: String] = [
                        "response_type": OIDResponseTypeCode,
                        "client_id": self.configuration.clientID,
                        "redirect_uri": self.configuration.redirectURI.absoluteString,
                        "scope": self.configuration.scopes.joined(separator: " "),
                        "state": stateValue,
                        "nonce": nonce,
                        "code_challenge": codeChallenge,
                        "code_challenge_method": baseRequest.codeChallengeMethod ?? "S256",
                    ]
                    for (key, value) in additionalParameters { parameters[key] = value }
                    self.pushAuthorizationRequest(parameters, at: parEndpoint) { pushedResult in
                        switch pushedResult {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(let pushed):
                            var components = URLComponents(url: service.authorizationEndpoint, resolvingAgainstBaseURL: false)
                            components?.queryItems = [URLQueryItem(name: "request_uri", value: pushed.requestUri)]
                            guard let parAuthorizationURL = components?.url else {
                                completion(.failure(AceIDError.invalidDiscoveryResponse))
                                return
                            }
                            let parConfiguration = OIDServiceConfiguration(
                                authorizationEndpoint: parAuthorizationURL,
                                tokenEndpoint: service.tokenEndpoint,
                                issuer: service.issuer,
                                registrationEndpoint: nil,
                                endSessionEndpoint: service.endSessionEndpoint
                            )
                            let parRequest = OIDAuthorizationRequest(
                                configuration: parConfiguration,
                                clientId: self.configuration.clientID,
                                clientSecret: nil,
                                scope: self.configuration.scopes.joined(separator: " "),
                                redirectURL: self.configuration.redirectURI,
                                responseType: OIDResponseTypeCode,
                                state: stateValue,
                                nonce: nonce,
                                codeVerifier: codeVerifier,
                                codeChallenge: codeChallenge,
                                codeChallengeMethod: baseRequest.codeChallengeMethod ?? "S256",
                                additionalParameters: nil
                            )
                            present(parRequest)
                        }
                    }
                }
            }
        }
    }

    @discardableResult
    public func resumeAuthorizationFlow(with url: URL) -> Bool {
        guard let flow = authorizationFlow else { return false }
        let resumed = flow.resumeExternalUserAgentFlow(with: url)
        if resumed { authorizationFlow = nil }
        return resumed
    }

    /// Performs provider logout in the external user agent when an end-session endpoint exists.
    /// Local credentials are cleared whether the provider redirects successfully or returns an error.
    ///
    /// When `revoke` is true (the default), the stored refresh/access tokens are
    /// revoked first and the outcome recorded in `lastSignOutRevoked`; local
    /// sign-out proceeds either way.
    public func signOut(
        presenting viewController: UIViewController,
        postLogoutRedirectURI: URL? = nil,
        additionalParameters: [String: String] = [:],
        revoke: Bool = true,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard additionalParameters.keys.allSatisfy({
            !["id_token_hint", "post_logout_redirect_uri", "state"].contains($0.lowercased())
        }) else {
            completion(.failure(AceIDError.invalidConfiguration("Additional logout parameters cannot override OIDC logout security parameters.")))
            return
        }
        if let postLogoutRedirectURI {
            guard AceIDConfiguration.isAllowedLogoutRedirect(
                    postLogoutRedirectURI,
                    configuredRedirectURI: configuration.redirectURI
                  ) else {
                completion(.failure(AceIDError.invalidConfiguration("postLogoutRedirectURI must exactly match the configured, registered redirect URI.")))
                return
            }
        }
        // Invalidate discovery, browser authorization, and token-validation callbacks so
        // a late sign-in response cannot recreate a session after sign-out.
        authorizationGeneration = UUID()
        sessionGeneration = UUID()
        cachedAuthState = nil
        authorizationFlow?.cancel()
        authorizationFlow = nil
        cancelDeviceAuthorization()

        // Capture the ID token for the browser logout hint before any clearing.
        let idToken: String?
        do {
            idToken = try loadAuthState()?.lastTokenResponse?.idToken
        } catch {
            try? storage.clear()
            completion(.failure(error))
            return
        }

        let finish: () -> Void = { [weak self] in
            guard let self else { return }
            do {
                // Clear the local session before opening the browser so process termination
                // cannot leave the user locally authenticated after they requested logout.
                try self.storage.clear()
            } catch {
                completion(.failure(error))
                return
            }
            guard let idToken, let postLogoutRedirectURI else {
                completion(.success(()))
                return
            }
            OIDAuthorizationService.discoverConfiguration(forIssuer: self.configuration.issuer) { [weak self] service, discoveryError in
                DispatchQueue.main.async {
                    guard let self else { return }
                    if let discoveryError {
                        try? self.storage.clear()
                        completion(.failure(discoveryError))
                        return
                    }
                    guard let service,
                          Self.isValidServiceConfiguration(service, expectedIssuer: self.configuration.issuer) else {
                        try? self.storage.clear()
                        completion(.failure(AceIDError.invalidDiscoveryResponse))
                        return
                    }
                    guard service.endSessionEndpoint != nil else {
                        do { try self.storage.clear(); completion(.success(())) }
                        catch { completion(.failure(error)) }
                        return
                    }
                    let request = OIDEndSessionRequest(
                        configuration: service,
                        idTokenHint: idToken,
                        postLogoutRedirectURL: postLogoutRedirectURI,
                        additionalParameters: additionalParameters.isEmpty ? nil : additionalParameters
                    )
                    guard let externalUserAgent = OIDExternalUserAgentIOS(presenting: viewController) else {
                        try? self.storage.clear()
                        completion(.failure(AceIDError.invalidConfiguration("Unable to create a secure external user agent.")))
                        return
                    }
                    self.authorizationFlow = OIDAuthorizationService.present(
                        request,
                        externalUserAgent: externalUserAgent
                    ) { [weak self] _, logoutError in
                        guard let self else { return }
                        DispatchQueue.main.async {
                            self.authorizationFlow = nil
                            do { try self.storage.clear() }
                            catch { completion(.failure(error)); return }
                            if let logoutError { completion(.failure(logoutError)) }
                            else { completion(.success(())) }
                        }
                    }
                }
            }
        }

        if revoke {
            // revokeTokens clears local state and bumps the session generation;
            // `finish` then runs the browser logout with the captured hint.
            self.revokeTokens { [weak self] result in
                guard let self else { return }
                self.lastSignOutRevoked = (try? result.get()) != nil
                finish()
            }
        } else {
            lastSignOutRevoked = false
            finish()
        }
    }

    #endif

    public func currentSession() throws -> AceIDSession? {
        guard let state = try loadAuthState() else { return nil }
        guard state.isAuthorized else {
            sessionGeneration = UUID()
            cachedAuthState = nil
            try storage.clear()
            return nil
        }
        return Self.makeSession(from: state)
    }

    /// Returns a valid access token, refreshing through AppAuth when necessary.
    /// The updated OIDAuthState (including rotated refresh tokens) is persisted before success.
    public func validAccessToken(
        leeway: TimeInterval = 60,
        completion: @escaping (Result<String, Error>) -> Void
    ) {
        guard leeway.isFinite, leeway >= 0, leeway <= 600 else {
            completion(.failure(AceIDError.invalidConfiguration("Token leeway must be between 0 and 600 seconds.")))
            return
        }
        do {
            guard let state = try loadAuthState() else {
                completion(.failure(AceIDError.missingSession))
                return
            }
            let generation = sessionGeneration
            let previousIDToken = state.lastTokenResponse?.idToken
            if let expiry = state.lastTokenResponse?.accessTokenExpirationDate,
               expiry.timeIntervalSinceNow <= leeway {
                state.setNeedsTokenRefresh()
            } else if configuration.refreshAheadSeconds > 0,
                      let expiry = state.lastTokenResponse?.accessTokenExpirationDate,
                      expiry.timeIntervalSinceNow <= configuration.refreshAheadSeconds,
                      state.lastTokenResponse?.refreshToken != nil,
                      lastProactiveRefreshAttempt.map({ Date().timeIntervalSince($0) >= 30 }) ?? true {
                // Refresh ahead of expiry while the token is still usable. The
                // 30-second guard bounds retries against a failing provider;
                // AppAuth coalesces concurrent refreshes into one request.
                lastProactiveRefreshAttempt = Date()
                state.setNeedsTokenRefresh()
            }
            state.performAction() { [weak self] accessToken, freshIDToken, error in
                guard let self else { return }
                if let error {
                    guard self.sessionGeneration == generation else {
                        completion(.failure(AceIDError.missingSession))
                        return
                    }
                    if !state.isAuthorized {
                        self.sessionGeneration = UUID()
                        self.cachedAuthState = nil
                        try? self.storage.clear()
                    }
                    completion(.failure(error))
                    return
                }
                guard let accessToken else {
                    completion(.failure(AceIDError.missingSession))
                    return
                }
                let persistAndComplete: () -> Void = {
                    guard self.sessionGeneration == generation else {
                        completion(.failure(AceIDError.missingSession))
                        return
                    }
                    do {
                        try self.persist(state)
                        completion(.success(accessToken))
                    } catch {
                        completion(.failure(error))
                    }
                }
                if let freshIDToken, freshIDToken != previousIDToken {
                    AceIDIDTokenVerifier.validate(
                        token: freshIDToken,
                        issuer: self.configuration.issuer,
                        clientID: self.configuration.clientID,
                        expectedNonce: nil
                    ) { validation in
                        DispatchQueue.main.async {
                            guard self.sessionGeneration == generation else {
                                completion(.failure(AceIDError.missingSession))
                                return
                            }
                            switch validation {
                            case .failure(let error):
                                self.sessionGeneration = UUID()
                                self.cachedAuthState = nil
                                try? self.storage.clear()
                                completion(.failure(error))
                            case .success:
                                persistAndComplete()
                            }
                        }
                    }
                } else {
                    persistAndComplete()
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    /// Synchronous cache-only accessor. Use the completion-based overload for automatic refresh.
    public func cachedAccessToken(leeway: TimeInterval = 60) throws -> String {
        guard leeway.isFinite, leeway >= 0, leeway <= 600 else {
            throw AceIDError.invalidConfiguration("Token leeway must be between 0 and 600 seconds.")
        }
        guard let session = try currentSession(),
              session.expirationDate.timeIntervalSinceNow > leeway else {
            throw AceIDError.missingSession
        }
        return session.accessToken
    }

    /// Revokes refresh and access tokens through the provider's advertised RFC 7009 endpoint.
    /// Local state is cleared before network revocation so a failed request cannot restore a local session.
    public func revokeTokens(completion: @escaping (Result<Void, Error>) -> Void) {
        do {
            guard let state = try loadAuthState(),
                  let response = state.lastTokenResponse,
                  response.accessToken != nil else {
                completion(.failure(AceIDError.missingSession))
                return
            }
            let tokens = [
                response.refreshToken.map { ($0, "refresh_token") },
                response.accessToken.map { ($0, "access_token") }
            ].compactMap { $0 }
            // Invalidate in-flight refreshes and remove local credentials immediately.
            sessionGeneration = UUID()
            cachedAuthState = nil
            try storage.clear()
            discoverRevocationEndpoint { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let endpoint):
                    self.revoke(tokens, at: endpoint, index: 0, accessToken: response.accessToken, completion: completion)
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    /// Signs out locally, revoking tokens first when `revoke` is true (the default).
    ///
    /// Local state is always cleared and any in-flight device poll cancelled;
    /// the completion succeeds even when revocation fails — read
    /// `lastSignOutRevoked` for the provider's answer. With `revoke` false this
    /// is equivalent to `clearSession()` without contacting the provider.
    public func signOut(revoke: Bool = true, completion: @escaping (Result<Void, Error>) -> Void) {
        cancelDeviceAuthorization()
        #if canImport(UIKit)
        authorizationGeneration = UUID()
        authorizationFlow?.cancel()
        authorizationFlow = nil
        #endif
        if revoke {
            revokeTokens { [weak self] result in
                guard let self else {
                    completion(.success(()))
                    return
                }
                self.lastSignOutRevoked = (try? result.get()) != nil
                completion(.success(()))
            }
        } else {
            lastSignOutRevoked = false
            do {
                try clearSession()
                completion(.success(()))
            } catch {
                completion(.failure(error))
            }
        }
    }

    /// Clears local session state without contacting the provider.
    public func clearSession() throws {
        cancelDeviceAuthorization()
        sessionGeneration = UUID()
        cachedAuthState = nil
        #if canImport(UIKit)
        authorizationGeneration = UUID()
        authorizationFlow?.cancel()
        authorizationFlow = nil
        #endif
        try storage.clear()
    }

    private func loadAuthState() throws -> OIDAuthState? {
        if let cachedAuthState { return cachedAuthState }
        guard let data = try storage.read() else { return nil }
        do {
            let state = try NSKeyedUnarchiver.unarchivedObject(ofClass: OIDAuthState.self, from: data)
            cachedAuthState = state
            return state
        } catch {
            cachedAuthState = nil
            try? storage.clear()
            throw AceIDError.invalidConfiguration("Stored authorization state could not be decoded securely.")
        }
    }

    func persist(_ state: OIDAuthState) throws {
        let data = try NSKeyedArchiver.archivedData(withRootObject: state, requiringSecureCoding: true)
        try storage.write(data)
        cachedAuthState = state
    }

    nonisolated static func normalizedIssuer(_ url: URL) -> String {
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        while let path = components?.path, path.hasSuffix("/"), !path.isEmpty {
            components?.path = String(path.dropLast())
        }
        return components?.string ?? url.absoluteString
    }

    nonisolated static func isSafeEndpoint(_ endpoint: URL, issuer: URL) -> Bool {
        // OAuth endpoint URLs may legitimately include a fixed query component.
        guard endpoint.host != nil, endpoint.user == nil, endpoint.password == nil,
              endpoint.fragment == nil else { return false }
        if endpoint.scheme?.lowercased() == "https" { return true }
        return isLoopbackIssuer(issuer) && isLoopbackHTTP(endpoint)
    }

    nonisolated static func isValidServiceConfiguration(
        _ service: OIDServiceConfiguration,
        expectedIssuer: URL
    ) -> Bool {
        guard let discoveredIssuer = service.issuer,
              normalizedIssuer(discoveredIssuer) == normalizedIssuer(expectedIssuer) else { return false }
        return isSafeEndpoint(service.authorizationEndpoint, issuer: expectedIssuer)
            && isSafeEndpoint(service.tokenEndpoint, issuer: expectedIssuer)
            && (service.endSessionEndpoint.map { isSafeEndpoint($0, issuer: expectedIssuer) } ?? true)
    }

    static func makeSession(from state: OIDAuthState, claims: [String: String]? = nil) -> AceIDSession? {
        guard let response = state.lastTokenResponse,
              let accessToken = response.accessToken,
              let expiry = response.accessTokenExpirationDate else { return nil }
        return AceIDSession(
            accessToken: accessToken,
            refreshToken: response.refreshToken,
            idToken: response.idToken,
            tokenType: response.tokenType ?? "Bearer",
            expirationDate: expiry,
            claims: claims ?? [:],
            idTokenExpiresAt: AceIDDeviceFlow.jwtExp(response.idToken),
            refreshTokenExpiresAt: AceIDDeviceFlow.jwtExp(response.refreshToken)
        )
    }

    private func discoverRevocationEndpoint(completion: @escaping (Result<URL, Error>) -> Void) {
        fetchDiscoveryEndpoints { result in
            switch result {
            case .success(let endpoints):
                if let endpoint = endpoints.revocationEndpoint {
                    completion(.success(endpoint))
                } else {
                    completion(.failure(AceIDError.revocationEndpointUnavailable))
                }
            case .failure:
                // Preserve the historical revocation error surface: any failed
                // discovery means "no usable revocation endpoint".
                completion(.failure(AceIDError.revocationEndpointUnavailable))
            }
        }
    }

    func revoke(
        _ tokens: [(String, String)],
        at endpoint: URL,
        index: Int,
        accessToken: String? = nil,
        firstError: Error? = nil,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard index < tokens.count else {
            if let firstError { completion(.failure(firstError)) }
            else { completion(.success(())) }
            return
        }
        var request = URLRequest(url: endpoint, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let proof = dpopProofHeader(method: "POST", url: endpoint, accessToken: accessToken) {
            request.setValue(proof, forHTTPHeaderField: "DPoP")
        }
        let (token, hint) = tokens[index]
        let fields = [
            "token": token,
            "token_type_hint": hint,
            "client_id": configuration.clientID
        ]
        request.httpBody = fields.map { "\(Self.formEscape($0.key))=\(Self.formEscape($0.value))" }
            .sorted().joined(separator: "&").data(using: .utf8)
        URLSession.shared.dataTask(with: request) { [weak self] _, response, error in
            let result: Result<Void, Error>
            if let error {
                result = .failure(error)
            } else if let response = response as? HTTPURLResponse {
                result = (200...299).contains(response.statusCode)
                    ? .success(())
                    : .failure(AceIDError.httpFailure(response.statusCode))
            } else {
                result = .failure(AceIDError.invalidDiscoveryResponse)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .failure(let error):
                    // Try every token even if one revocation fails, then report the first error.
                    self.revoke(
                        tokens,
                        at: endpoint,
                        index: index + 1,
                        accessToken: accessToken,
                        firstError: firstError ?? error,
                        completion: completion
                    )
                case .success:
                    self.revoke(
                        tokens,
                        at: endpoint,
                        index: index + 1,
                        accessToken: accessToken,
                        firstError: firstError,
                        completion: completion
                    )
                }
            }
        }.resume()
    }

    nonisolated static func formEscape(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._*")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
    }

    nonisolated static func isLoopbackIssuer(_ issuer: URL) -> Bool {
        issuer.scheme?.lowercased() == "http" &&
        ["localhost", "127.0.0.1", "::1"].contains(issuer.host?.lowercased() ?? "")
    }

    nonisolated static func isLoopbackHTTP(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "http" &&
        ["localhost", "127.0.0.1", "::1"].contains(url.host?.lowercased() ?? "")
    }

}
