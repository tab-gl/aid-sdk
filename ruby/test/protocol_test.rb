# frozen_string_literal: true

require_relative "../lib/ace_id"

module ProtocolTest
  module_function
  def assert(condition, message)
    raise "Assertion failed: #{message}" unless condition
  end
  def assert_raises(error_class)
    begin
      yield
    rescue error_class
      return true
    end
    raise "Expected #{error_class}"
  end
  def response(status, payload, headers = {})
    AceID::Http::Response.new(status: status, headers: headers, body: JSON.generate(payload))
  end

  def self.rsa_key
    @rsa_key ||= OpenSSL::PKey::RSA.generate(2048)
  end

  def self.ec_key_pair
    @ec_key_pair ||= AceID::Dpop.generate_key_pair
  end

  class Fixture
    attr_accessor :storage
    attr_reader :issuer, :rsa
    def initialize
      @issuer = "https://identity.example.test"
      @rsa = ProtocolTest.rsa_key
    end
    def client(storage)
      self.storage = storage
      AceID::Client.new(AceID::Config.new(issuer: @issuer, client_id: "client-1", redirect_uri: "https://app.example.test/cb", storage: storage, transport: MockTransport.new(self, storage), use_par: false))
    end
    class MockTransport
      def initialize(fixture, storage)
        @fixture = fixture
        @storage = storage
      end
      def call(request)
        path = URI.parse(request.url).path
        case path
        when "/.well-known/openid-configuration" then response(200, discovery)
        when "/jwks" then response(200, { "keys" => [public_jwk] })
        when "/token"
          transaction = JSON.parse(@storage.get("aid:transaction"))
          now = Time.now.to_i
          access = "access-1"
          claims = { "iss" => @fixture.issuer, "sub" => "user-1", "aud" => "client-1", "nonce" => transaction["nonce"], "sid" => "session-1", "iat" => now, "exp" => now + 3600, "auth_time" => now, "at_hash" => AceID::Jwt.token_hash(access, "RS256"), "c_hash" => AceID::Jwt.token_hash("code-1", "RS256") }
          id_token = AceID::Jwt.create(claims, @fixture.rsa, "RS256", kid: "key-1")
          response(200, { "access_token" => access, "token_type" => "Bearer", "refresh_token" => "refresh-1", "id_token" => id_token, "expires_in" => 3600 })
        when "/userinfo" then response(200, { "sub" => "user-1", "email" => "user@example.test" })
        else response(404, { "error" => "not_found" })
        end
      end
      def response(status, payload, headers = {}) = ProtocolTest.response(status, payload, headers)
      private
      def discovery
        { "issuer" => @fixture.issuer, "authorization_endpoint" => "#{@fixture.issuer}/authorize", "token_endpoint" => "#{@fixture.issuer}/token", "userinfo_endpoint" => "#{@fixture.issuer}/userinfo", "jwks_uri" => "#{@fixture.issuer}/jwks", "end_session_endpoint" => "#{@fixture.issuer}/logout", "revocation_endpoint" => "#{@fixture.issuer}/revoke", "introspection_endpoint" => "#{@fixture.issuer}/introspect", "device_authorization_endpoint" => "#{@fixture.issuer}/device" }
      end
      def public_jwk
        AceID::Jwt.rsa_public_jwk(@fixture.rsa, kid: "key-1").merge("alg" => "RS256")
      end
    end
  end

  def self.run
    fixture = Fixture.new
    storage = AceID::Storage::Memory.new
    client = fixture.client(storage)
    request = client.create_authorization_request
    assert(request.authorization_url.include?("code_challenge="), "PKCE challenge")
    state = AceID::Redirect.parse_callback(request.authorization_url)["state"]
    result = client.handle_callback(request_uri: "https://app.example.test/cb?code=code-1&state=#{state}")
    assert(result.session.user.sub == "user-1", "callback subject")
    assert(client.authenticated?, "authenticated session")
    exported = client.export_session
    restored = fixture.client(AceID::Storage::Memory.new)
    imported = restored.import_session(exported)
    assert(imported.sid == "session-1", "session sid")
    assert_raises(AceID::Errors::Error) { restored.import_session(exported.sub("user-1", "user-2")) }

    request = client.create_authorization_request
    state = AceID::Redirect.parse_callback(request.authorization_url)["state"]
    client.handle_callback_form_post("code=code-1&state=#{state}")
    silent = client.sign_in_silently
    assert(silent.authorization_url.include?("prompt=none"), "silent prompt")
    silent_state = AceID::Redirect.parse_callback(silent.authorization_url)["state"]
    assert_raises(AceID::Errors::AuthenticationError) { client.handle_callback(request_uri: "https://app.example.test/cb?error=login_required&state=#{silent_state}") }

    test_redirect_vectors
    test_id_token_claim_vectors
    test_token_hash_vectors
    test_http_vectors
    test_form_post_vectors
    test_dpop_nonce_vector
    test_session_export_vectors
    test_logout_and_introspection_vectors
    test_par_retry_and_dpop
    test_device_flow_vectors
    test_dpop
    test_assertions
    test_ec
    test_ed25519
    test_encrypted_storage
    test_refresh_binding
    test_server_client
    puts "Ruby protocol tests passed"
  end

  def self.redirect_vectors
    raw = if const_defined?(:REDIRECT_VECTORS_JSON, false)
      const_get(:REDIRECT_VECTORS_JSON, false)
    else
      File.read(File.expand_path("../../conformance/oidc-vectors.json", __dir__))
    end
    JSON.parse(raw)
  end

  def self.test_redirect_vectors
    vectors = redirect_vectors
    failures = []
    vectors["issuer_normalization"].each do |entry|
      begin
        actual = AceID::Redirect.normalize_issuer(entry["input"])
        failures << "issuer #{entry["id"]}: #{actual.inspect}" if !entry["valid"] || actual != entry["expected"]
      rescue StandardError => e
        failures << "issuer #{entry["id"]}: #{e.class}: #{e.message}" if entry["valid"]
      end
    end
    vectors["return_to_validation"].each do |entry|
      begin
        actual = AceID::Redirect.normalize_return_to(entry["returnTo"], entry["redirectUri"], entry["additionalOrigins"])
        failures << "return #{entry["id"]}: #{actual.inspect}" if !entry["valid"] || actual != entry["expected"]
      rescue StandardError => e
        failures << "return #{entry["id"]}: #{e.class}: #{e.message}" if entry["valid"]
      end
    end
    vectors["callback_url_validation"].each do |entry|
      begin
        AceID::Redirect.assert_callback_url(entry["callbackUrl"], entry["redirectUri"], entry["additionalOrigins"])
        failures << "callback #{entry["id"]}: accepted invalid" unless entry["valid"]
      rescue StandardError => e
        failures << "callback #{entry["id"]}: #{e.class}: #{e.message}" if entry["valid"]
      end
    end
    raise "Redirect vector failures: #{failures.join("; ")}" unless failures.empty?
  end

  def self.roadmap_vectors
    raw = if const_defined?(:ROADMAP_VECTORS_JSON, false)
      const_get(:ROADMAP_VECTORS_JSON, false)
    else
      File.read(File.expand_path("../../conformance/roadmap-vectors.json", __dir__))
    end
    JSON.parse(raw)
  end

  def self.test_token_hash_vectors
    spec = roadmap_vectors["token_hashes"]
    spec["cases"].each do |entry|
      AceID::Jwt.verify_token_hashes({ "at_hash" => entry["atHash"], "c_hash" => entry["cHash"] }, { "alg" => entry["alg"] }, access_token: spec["accessToken"], authorization_code: spec["authorizationCode"], require: true)
    end
    spec["invalid"].each do |entry|
      payload = { "at_hash" => spec["cases"][0]["atHash"], "c_hash" => spec["cases"][0]["cHash"] }
      access_token = spec["accessToken"]
      code = spec["authorizationCode"]
      access_token = entry["value"] if entry["id"] == "wrong-access-token"
      code = entry["value"] if entry["id"] == "wrong-code"
      entry["value"].nil? ? payload.delete(entry["claim"]) : payload[entry["claim"]] = entry["value"]
      assert_raises(AceID::Errors::TokenError) do
        AceID::Jwt.verify_token_hashes(payload, { "alg" => "RS256" }, access_token: access_token, authorization_code: code, require: true)
      end
    end
  end

  def self.test_id_token_claim_vectors
    spec = redirect_vectors["id_token_claims"]
    now = Time.now.to_i
    failures = []
    spec["cases"].each do |entry|
      claims = {}
      entry["claims"].each do |key, value|
        mapped = { "expOffset" => "exp", "iatOffset" => "iat", "nbfOffset" => "nbf", "authTimeOffset" => "auth_time" }[key] || key
        claims[mapped] = key.end_with?("Offset") ? now + value : value
      end
      begin
        AceID::Jwt.validate_id_token_claims(claims, issuer: spec["issuer"], audience: spec["audience"], nonce: entry["nonce"], nonce_required: entry.fetch("nonceRequired", true), skew: spec["clockToleranceSeconds"], max_age_seconds: entry["maxAgeSeconds"], now: now)
        failures << "claims #{entry["id"]}: accepted invalid" unless entry["valid"]
      rescue AceID::Errors::Error => e
        failures << "claims #{entry["id"]}: #{e.class}: #{e.message}" if entry["valid"]
      end
    end
    raise "ID token claim vector failures: #{failures.join("; ")}" unless failures.empty?
  end

  def self.test_http_vectors
    spec = redirect_vectors["retry_after_parsing"]
    spec["cases"].each do |entry|
      actual = AceID::Http.parse_retry_after_ms(entry["header"], now_ms: spec["referenceNowMs"])
      assert(actual == entry["expectedMs"], "Retry-After #{entry["id"]}: #{actual.inspect}")
    end
    redirect_vectors["retryable_http_status"].each do |entry|
      actual = AceID::Http.is_retryable_status(entry["status"])
      assert(actual == entry["retryable"], "retryable status #{entry["status"]}")
    end
    redirect_vectors["signing_algorithms"].each do |entry|
      allowed = entry["allowed"] || AceID::Jwt::ALGORITHMS
      if entry["valid"]
        actual = AceID::Jwt.resolve_algorithms(entry["advertised"], allowed: allowed)
        assert(actual == entry["expected"], "signing algorithms #{entry["id"]}")
      else
        assert_raises(AceID::Errors::TokenError) { AceID::Jwt.resolve_algorithms(entry["advertised"], allowed: allowed) }
      end
    end
  end

  def self.test_form_post_vectors
    spec = roadmap_vectors["form_post"]
    spec["cases"].each do |entry|
      redirect_uri = entry["redirectUri"] || spec["redirectUri"]
      if entry["valid"]
        callback = AceID::Redirect.callback_url_from_form_post(entry["body"], redirect_uri)
        query = URI.decode_www_form(URI.parse(callback).query.to_s).group_by(&:first).transform_values { |values| values.map(&:last) }
        entry["expectedQuery"].each do |key, value|
          assert(query[key] == [value], "form_post #{entry["id"]} #{key}")
        end
      else
        assert_raises(AceID::Errors::Error) do
          AceID::Redirect.callback_url_from_form_post(entry["body"], redirect_uri)
        end
      end
    end
  end

  def self.test_dpop_nonce_vector
    spec = roadmap_vectors["dpop_nonce"]
    pair = ProtocolTest.ec_key_pair
    proof = AceID::Dpop.proof(pair, method: spec["method"], url: spec["url"], nonce: spec["nonce"], now: 1_700_000_000)
    header, payload = AceID::Jwt.decode(proof)
    spec["requiredPayload"].each { |field| assert(payload.key?(field), "DPoP payload #{field}") }
    spec["forbiddenHeader"].each { |field| assert(!header.key?(field), "DPoP header #{field}") }
    assert(payload["nonce"] == spec["nonce"], "DPoP nonce")
    assert(!payload.key?("ath"), "DPoP access-token hash must be absent")
  end

  def self.test_session_export_vectors
    spec = roadmap_vectors["session_export"]
    envelope = JSON.generate({ "format" => spec["format"], "version" => spec["version"], "session" => spec["validSession"] })
    parsed = AceID::SessionExport.parse(envelope)
    AceID::SessionExport.assert_tenant!(parsed, spec["validSession"]["issuer"], spec["validSession"]["clientId"])
    assert_raises(AceID::Errors::SessionError) do
      AceID::SessionExport.assert_tenant!(parsed, "https://other.example.test", spec["validSession"]["clientId"])
    end
    spec["invalid"].each do |entry|
      value = JSON.parse(envelope)
      case entry["id"]
      when "wrong-format" then value["format"] = entry["patch"]["format"]
      when "wrong-version" then value["version"] = entry["patch"]["version"]
      when "missing-user", "missing-access-token" then value["session"] = entry["patch"]["session"]
      else value["session"]["issuer"] = entry["patch"]["session"]["issuer"]
      end
      assert_raises(AceID::Errors::SessionError) do
        parsed_value = AceID::SessionExport.parse(JSON.generate(value))
        AceID::SessionExport.assert_tenant!(parsed_value, spec["validSession"]["issuer"], spec["validSession"]["clientId"])
      end
    end
  end

  def self.test_logout_vectors
    logout = roadmap_vectors["backchannel_logout"]
    AceID::Logout.validate_claims(logout["validPayload"])
    logout["invalidPayloads"].each do |entry|
      payload = JSON.parse(JSON.generate(logout["validPayload"]))
      (entry["remove"] || []).each { |field| payload.delete(field) }
      payload.merge!(entry["set"] || {})
      assert_raises(AceID::Errors::TokenError) { AceID::Logout.validate_claims(payload) }
    end
  end

  def self.test_introspection_vectors
    spec = roadmap_vectors["introspection"]
    spec["cases"].each do |entry|
      if entry["expectedError"]
        assert_raises(AceID::Errors::TokenError) do
          AceID::Introspection.parse(entry["payload"], client_id: spec["clientId"], now: spec["nowSeconds"])
        end
      else
        result = AceID::Introspection.parse(entry["payload"], client_id: spec["clientId"], now: spec["nowSeconds"])
        assert(result.active == entry["expectedActive"], "introspection #{entry["id"]}")
      end
    end
  end

  def self.test_logout_and_introspection_vectors
    test_logout_vectors
    test_introspection_vectors
  end

  def self.test_par_retry_and_dpop
    spec = roadmap_vectors["par"]
    spec["retry_cases"].each do |entry|
      allowed = AceID::Http.is_retryable_status(entry["status"]) && !AceID::Http.parse_retry_after_ms(entry["retryAfter"]).nil?
      assert(allowed == entry["retry"], "PAR retry vector #{entry["id"]}")
    end

    calls = []
    transport = Object.new
    transport.define_singleton_method(:call) do |request|
      path = URI.parse(request.url).path
      if path == "/.well-known/openid-configuration"
        ProtocolTest.response(200, {
          "issuer" => "https://identity.example.test",
          "authorization_endpoint" => "https://identity.example.test/authorize",
          "token_endpoint" => "https://identity.example.test/token",
          "jwks_uri" => "https://identity.example.test/jwks",
          "pushed_authorization_request_endpoint" => "https://identity.example.test/par"
        })
      elsif path == "/par"
        calls << request
        if calls.length == 1
          ProtocolTest.response(503, { "error" => "temporarily_unavailable" }, { "Retry-After" => "0" })
        else
          ProtocolTest.response(201, { "request_uri" => "urn:example:request", "expires_in" => 60 })
        end
      else
        ProtocolTest.response(404, { "error" => "not_found" })
      end
    end
    client = AceID::Client.new(AceID::Config.new(
      issuer: "https://identity.example.test", client_id: "client-1",
      redirect_uri: "https://app.example.test/cb", storage: AceID::Storage::Memory.new,
      transport: transport, dpop: true, use_par: true, client_secret: "secret"
    ))
    request = client.create_authorization_request
    assert(calls.length == 2, "PAR transient retry")
    expected_auth = "Basic #{Base64.strict_encode64("client-1:secret")}"
    calls.each { |call| assert(call.headers["Authorization"] == expected_auth, "PAR client authentication") }
    assert(calls[0].body == calls[1].body, "PAR retry must preserve form body")
    proofs = calls.map { |call| AceID::Jwt.decode(call.headers.fetch("DPoP")) }
    proofs.each do |header, payload|
      assert(header["typ"] == "dpop+jwt" && header["alg"] == "ES256", "PAR DPoP header")
      assert(payload["htm"] == "POST" && payload["htu"] == spec["dpop"]["htu"], "PAR DPoP claims")
      assert(!payload.key?("ath"), "PAR DPoP must not include ath")
    end
    assert(proofs[0][1]["jti"] != proofs[1][1]["jti"], "PAR retry must use a fresh proof")
    assert(request.authorization_url.include?("request_uri="), "PAR authorization URL")
  end

  def self.test_device_flow_vectors
    spec = redirect_vectors["device_flow"]
    spec["request_parse"].each do |entry|
      if entry["expectedValid"] == false
        assert_raises(AceID::Errors::TokenError) { AceID::DeviceAuthorization.from_oauth(entry["payload"], now_ms: 0) }
        next
      end
      authorization = AceID::DeviceAuthorization.from_oauth(entry["payload"], now_ms: 0)
      expected = entry["expected"]
      assert(authorization.user_code == expected["userCode"], "device user code")
      assert(authorization.formatted_user_code == expected["formattedUserCode"], "device formatted code")
      if expected.key?("verificationUri")
        assert(authorization.verification_uri == expected["verificationUri"], "device verification URI")
      end
      if expected.key?("verificationUriComplete")
        assert(authorization.verification_uri_complete == expected["verificationUriComplete"], "device complete URI")
      end
      assert(authorization.expires_in == expected["expiresIn"], "device expiry")
      assert(authorization.interval_seconds == expected["intervalSeconds"], "device interval")
    end
    spec["user_code_formatting"].each do |entry|
      payload = spec["request_parse"][0]["payload"].merge("user_code" => entry["input"])
      authorization = AceID::DeviceAuthorization.from_oauth(payload, now_ms: 0)
      assert(authorization.formatted_user_code == entry["expected"], "user code formatting #{entry["id"]}")
    end
  end

  def self.test_dpop
    pair = ProtocolTest.ec_key_pair
    calls = []
    delegate = lambda do |request|
      calls << request
      if calls.length == 1
        response(400, { "error" => "invalid_dpop_proof" }, { "DPoP-Nonce" => "provider-nonce" })
      else
        response(200, { "access_token" => "ok" })
      end
    end
    transport = AceID::Dpop::NonceTransport.new(delegate, -> { pair }, AceID::Dpop::NonceCache.new)
    result = transport.call(AceID::Http::Request.new(method: "POST", url: "https://identity.example.test/token", headers: {}, body: nil, timeout: 1))
    assert(result.status == 200 && calls.length == 2, "DPoP nonce retry")
    assert(AceID::Jwt.decode(calls[1].headers["DPoP"])[1]["nonce"] == "provider-nonce", "DPoP nonce claim")
    backing = AceID::Storage::Memory.new
    persistence = AceID::Dpop::EncryptedKeyPersistence.new(backing, "\x01" * 32)
    persistence.save("tenant", pair)
    assert(persistence.load("tenant").thumbprint == pair.thumbprint, "DPoP persistence")
    raw = backing.get("dpop:tenant")
    assert(!raw.include?("privateKey"), "DPoP private key is encrypted")
    index = raw.length / 2
    tampered = raw.dup
    tampered[index] = tampered[index] == "A" ? "B" : "A"
    backing.set("dpop:tenant", tampered)
    assert_raises(AceID::Errors::StorageError) { persistence.load("tenant") }
  end

  def self.test_assertions
    key = ProtocolTest.rsa_key
    token = AceID::ClientAssertion.create("client-1", private_key: key, algorithm: "RS256", audience: "https://identity.example.test/token", now: 1_700_000_000)
    claims = AceID::ClientAssertion.validate(token, public_key: key.public_key, client_id: "client-1", audience: "https://identity.example.test/token", now: 1_700_000_000)
    assert(claims["sub"] == "client-1", "assertion subject")
    assert_raises(AceID::Errors::TokenError) { AceID::ClientAssertion.validate(token, public_key: key.public_key, client_id: "client-1", audience: "https://other.example.test/token", now: 1_700_000_000) }
    pss = AceID::ClientAssertion.create("client-1", private_key: key, algorithm: "PS256", audience: "https://identity.example.test/token", now: 1_700_000_000)
    pss_claims = AceID::ClientAssertion.validate(pss, public_key: key.public_key, client_id: "client-1", audience: "https://identity.example.test/token", now: 1_700_000_000)
    assert(pss_claims["sub"] == "client-1", "PS256 client assertion")
    assert(AceID::PKCE.base64url_decode("Zg") == "f", "canonical base64url")
    assert(AceID::PKCE.base64url_decode("Zg==") == "f", "canonical padded base64url")
    assert(AceID::PKCE.base64url_decode("Zm8=") == "fo", "canonical padded base64url")
    assert_raises(ArgumentError) { AceID::PKCE.base64url_decode("Zh") }
    ["Zg=", "Zg===", "Zm9v====", "Zg+"].each { |value| assert_raises(ArgumentError) { AceID::PKCE.base64url_decode(value) } }
  end

  def self.test_ec
    pair = ProtocolTest.ec_key_pair
    now = Time.now.to_i
    claims = { "iss" => "https://identity.example.test", "sub" => "user-1", "aud" => "client-1", "iat" => now, "exp" => now + 60 }
    token = AceID::Jwt.create(claims, pair.private_key, "ES256", kid: "ec-1")
    _header, payload = AceID::Jwt.verify(token, public_key: AceID::Jwt.ec_public_key(pair.public_jwk), issuer: "https://identity.example.test", audience: "client-1", algorithms: ["ES256"], now: now)
    assert(payload["sub"] == "user-1", "EC JWT")
  end

  def self.test_ed25519
    private_key = OpenSSL::PKey.read("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIGmEb9dSdRVNMMDhEJlqv80cu20/VJEBycLLz3e1f2PO\n-----END PRIVATE KEY-----\n")
    claims = { "iss" => "https://identity.example.test", "sub" => "user-1", "aud" => "client-1", "iat" => 1_700_000_000, "exp" => 1_700_000_060 }
    token = AceID::Jwt.create(claims, private_key, "EdDSA", kid: "ed-1")
    public_key = AceID::Jwt.okp_public_key({ "kty" => "OKP", "crv" => "Ed25519", "x" => "Oh-VmEaSY8b6V1i6UOZ8CTnU4dnAesOFrXXhwnEx21k" })
    _header, payload = AceID::Jwt.verify(token, public_key: public_key, issuer: "https://identity.example.test", audience: "client-1", algorithms: ["EdDSA"], now: 1_700_000_000)
    assert(payload["sub"] == "user-1", "Ed25519 JWT")
  end

  def self.test_refresh_binding
    key = ProtocolTest.rsa_key
    issuer = "https://identity.example.test"
    now = Time.now.to_i
    initial_claims = {
      "iss" => issuer, "sub" => "user-1", "aud" => "client-1", "nonce" => "nonce-1",
      "sid" => "session-1", "iat" => now, "exp" => now + 3600,
      "at_hash" => AceID::Jwt.token_hash("access-1", "RS256")
    }
    initial_token = AceID::Jwt.create(initial_claims, key, "RS256", kid: "key-1")
    initial_tokens = AceID::Tokens.new(
      access_token: "access-1", token_type: "Bearer", id_token: initial_token,
      refresh_token: "refresh-1", expires_in: 3600
    )
    initial_session = AceID::Session.new(
      user: AceID::User.from_claims(initial_claims), tokens: initial_tokens,
      nonce: "nonce-1", auth_time: now, issuer: issuer, client_id: "client-1", sid: "session-1"
    )
    storage = AceID::Storage::Memory.new
    storage.set("aid:session", JSON.generate(initial_session.to_h))
    subject = "user-1"
    sid = "session-1"
    omit_id_token = false
    transport = Object.new
    transport.define_singleton_method(:call) do |request|
      path = URI.parse(request.url).path
      case path
      when "/.well-known/openid-configuration"
        ProtocolTest.response(200, {
          "issuer" => issuer, "authorization_endpoint" => "#{issuer}/authorize",
          "token_endpoint" => "#{issuer}/token", "jwks_uri" => "#{issuer}/jwks"
        })
      when "/jwks"
        ProtocolTest.response(200, { "keys" => [AceID::Jwt.rsa_public_jwk(key, kid: "key-1").merge("alg" => "RS256")] })
      when "/token"
        claims = initial_claims.merge(
          "sub" => subject, "sid" => sid, "iat" => Time.now.to_i, "exp" => Time.now.to_i + 3600,
          "at_hash" => AceID::Jwt.token_hash("access-2", "RS256")
        )
        payload = { "access_token" => "access-2", "token_type" => "Bearer", "refresh_token" => "refresh-2" }
        payload["id_token"] = AceID::Jwt.create(claims, key, "RS256", kid: "key-1") unless omit_id_token
        ProtocolTest.response(200, payload)
      else
        ProtocolTest.response(404, { "error" => "not_found" })
      end
    end
    client = AceID::Client.new(AceID::Config.new(
      issuer: issuer, client_id: "client-1", redirect_uri: "https://app.example.test/cb",
      storage: storage, transport: transport, use_par: false
    ))
    refreshed = client.refresh
    assert(refreshed.tokens.access_token == "access-2", "refresh access token")
    previous_id_token = refreshed.tokens.id_token

    subject = "other-user"
    assert_raises(AceID::Errors::TokenError) { client.refresh }
    assert(client.session.tokens.access_token == "access-2", "failed refresh must not replace session")

    subject = "user-1"
    sid = "other-session"
    assert_raises(AceID::Errors::TokenError) { client.refresh }

    sid = "session-1"
    omit_id_token = true
    preserved = client.refresh
    assert(preserved.tokens.id_token == previous_id_token, "omitted refresh ID token must be retained")
    assert_raises(AceID::Errors::TokenError) do
      client.import_session(
        tokens: initial_tokens,
        user: AceID::User.new(sub: "other-user", claims: { "sub" => "other-user" })
      )
    end
  end

  def self.test_server_client
    issuer = "https://identity.example.test"
    transport = Object.new
    transport.define_singleton_method(:call) do |_request|
      ProtocolTest.response(200, {
        "issuer" => issuer,
        "authorization_endpoint" => "#{issuer}/authorize",
        "token_endpoint" => "#{issuer}/token"
      })
    end
    client = AceID::ServerClient.new(AceID::Config.new(
      issuer: issuer, client_id: "client-1", client_secret: "secret",
      redirect_uri: "https://app.example.test/cb", transport: transport
    ))
    url = client.authorization_url(redirect_uri: "https://app.example.test/cb", state: "state-1")
    assert(url.include?("state=state-1"), "server authorization URL")
    assert(!url.include?("secret"), "server authorization URL must not contain credentials")
    assert_raises(AceID::Errors::ConfigurationError) do
      client.authorization_url(
        redirect_uri: "https://app.example.test/cb", state: "state-1", extra: { client_id: "other" }
      )
    end
    assert_raises(AceID::Errors::ConfigurationError) do
      client.authorization_url(redirect_uri: "http://evil.example.test/cb", state: "state-1")
    end
  end

  def self.test_encrypted_storage
    backing = AceID::Storage::Memory.new
    storage = AceID::Storage::EncryptedFileStorage.new(backing, "\x02" * 32)
    storage.set("session", "secret")
    assert(storage.get("session") == "secret", "encrypted storage round trip")
    raw = backing.get("encrypted:session")
    index = raw.length / 2
    tampered = raw.dup
    tampered[index] = tampered[index] == "A" ? "B" : "A"
    backing.set("encrypted:session", tampered)
    assert_raises(AceID::Errors::StorageError) { storage.get("session") }
  end
end

ProtocolTest.run if $PROGRAM_NAME == __FILE__
