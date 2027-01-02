# frozen_string_literal: true

require "json"
require "uri"
require "base64"

module AceID
  class Client
    attr_reader :config
    def initialize(config = nil, **kwargs)
      @config = config || Config.new(**kwargs)
      @storage = @config.storage
      @transport = @config.transport
      @session = load_session
      @state = SessionState.new(status: @session ? "authenticated" : "unauthenticated", session: @session, error: nil)
      @listeners = Hash.new { |hash, key| hash[key] = [] }
      @dpop_nonces = Dpop::NonceCache.new
      @jwks = JwksCache.new(transport: @transport)
      @transaction_ttl = 600_000
    end

    def on(event, &listener)
      @listeners[event] << listener
      -> { @listeners[event].delete(listener) }
    end
    def emit(event, payload) = @listeners[event].each { |listener| listener.call(payload) }
    def session = @session
    def current_session = @session
    def user = @session&.user
    def access_token = @session&.tokens&.access_token
    def authenticated? = !@session.nil?
    def auth_state = @state

    def discovery
      @discovery ||= begin
        response = @transport.call(Http::Request.new(method: "GET", url: "#{@config.issuer}/.well-known/openid-configuration", headers: { "Accept" => "application/json" }, body: nil, timeout: @config.request_timeout))
        raise Errors::DiscoveryError, "Discovery request failed: HTTP #{response.status}" unless (200...300).cover?(response.status)
        document = response.json
        actual_issuer = document["issuer"]
        unless actual_issuer.is_a?(String) && !actual_issuer.empty?
          raise Errors::DiscoveryError, "Discovery document is missing issuer"
        end
        begin
          normalized_issuer = Redirect.normalize_issuer(actual_issuer)
        rescue Errors::Error => e
          raise Errors::DiscoveryError, "Invalid discovery issuer: #{e.message}"
        end
        unless normalized_issuer == @config.issuer
          raise Errors::DiscoveryError, "Discovery issuer mismatch"
        end
        %w[authorization_endpoint token_endpoint].each do |name|
          value = document[name]
          raise Errors::DiscoveryError, "Discovery document is missing #{name}" unless value.is_a?(String) && !value.empty?
          validate_endpoint!(value, name)
        end
        %w[userinfo_endpoint jwks_uri revocation_endpoint end_session_endpoint introspection_endpoint device_authorization_endpoint pushed_authorization_request_endpoint].each do |name|
          validate_endpoint!(document[name], name) if document.key?(name) && !document[name].nil?
        end
        document
      rescue Errors::Error
        raise
      rescue StandardError => e
        raise Errors::DiscoveryError, "Invalid discovery document: #{e.class}: #{e.message}"
      end
    end
    def invalidate_discovery = @discovery = nil

    def create_authorization_request(options = nil)
      options = AuthorizationOptions.new(**options) if options.is_a?(Hash)
      document = discovery
      state = AceID::PKCE.random_string(32)
      nonce = AceID::PKCE.random_string(32)
      verifier = AceID::PKCE.code_verifier
      challenge = AceID::PKCE.code_challenge(verifier)
      return_to = options&.return_to && Redirect.normalize_return_to(options.return_to, @config.redirect_uri, @config.additional_redirect_origins)
      parameters = { "response_type" => "code", "client_id" => @config.client_id, "redirect_uri" => @config.redirect_uri, "scope" => @config.scope, "state" => state, "nonce" => nonce, "code_challenge" => challenge, "code_challenge_method" => "S256" }.merge(options&.to_h || {})
      reserved = %w[client_id redirect_uri response_type scope state nonce code_challenge code_challenge_method code_verifier grant_type request request_uri]
      if options&.additional_parameters&.keys&.any? { |key| reserved.include?(key.to_s.downcase) }
        raise Errors::ConfigurationError, "additional_parameters cannot override reserved parameters"
      end
      authorization_url = if @config.use_par && document["pushed_authorization_request_endpoint"]
        par_endpoint = document["pushed_authorization_request_endpoint"]
        par_parameters = parameters.dup
        par_headers = {}
        apply_client_auth(par_parameters, par_headers, par_endpoint)
        Par.request(
          @config,
          endpoint: par_endpoint,
          authorization_endpoint: document["authorization_endpoint"],
          parameters: par_parameters,
          headers: par_headers,
          perform: method(:perform)
        )
      else
        append_query(document["authorization_endpoint"], parameters)
      end
      transaction = { "state" => state, "nonce" => nonce, "codeVerifier" => verifier, "redirectUri" => @config.redirect_uri, "createdAt" => (Time.now.to_f * 1000).to_i, "silent" => options&.prompt == "none", "returnTo" => return_to, "maxAgeSeconds" => options&.max_age }.compact
      @storage.set("aid:transaction", JSON.generate(transaction))
      AuthorizationRequest.new(authorization_url: authorization_url, state: state, nonce: nonce, code_verifier: verifier, code_challenge: challenge)
    end
    def sign_in(options = nil) = create_authorization_request(options).authorization_url
    def sign_in_silently(options = nil)
      options = AuthorizationOptions.new(**options) if options.is_a?(Hash)
      raise Errors::ConfigurationError, "sign_in_silently manages prompt=none" if options&.prompt
      values = options ? { login_hint: options.login_hint, max_age: options.max_age, acr_values: options.acr_values, ui_locales: options.ui_locales, claims: options.claims, response_mode: options.response_mode, additional_parameters: options.additional_parameters, return_to: options.return_to } : {}
      create_authorization_request(AuthorizationOptions.new(**values.merge(prompt: "none")))
    end

    def handle_callback(request_uri:)
      Redirect.assert_callback_url(request_uri, @config.redirect_uri, @config.additional_redirect_origins)
      parameters = Redirect.parse_callback(request_uri)
      if parameters["iss"] && Redirect.normalize_issuer(parameters["iss"]) != @config.issuer
        raise Errors::CallbackError, "Callback issuer mismatch"
      end
      raise Errors::CallbackError, "Callback contains error and code" if parameters["error"] && parameters["code"]
      transaction = load_transaction
      if parameters["error"]
        raise Errors::CallbackError, "Missing authorization transaction" unless transaction && secure_equal?(transaction["state"], parameters["state"])
        @storage.remove("aid:transaction")
        if transaction["silent"] && %w[login_required interaction_required account_selection_required consent_required].include?(parameters["error"])
          raise Errors::AuthenticationError.new("Silent authorization failed: #{parameters["error"]}", details: { reason: parameters["error"] })
        end
        raise Errors::CallbackError, "Authorization error: #{parameters["error"]}"
      end
      code = parameters["code"]
      state = parameters["state"]
      raise Errors::CallbackError, "Missing code or state" unless code && state && transaction && secure_equal?(transaction["state"], state)
      created = transaction["createdAt"].to_i
      if created > (Time.now.to_f * 1000).to_i || (Time.now.to_f * 1000).to_i - created > @transaction_ttl || transaction["redirectUri"] != @config.redirect_uri
        @storage.remove("aid:transaction")
        raise Errors::CallbackError, "Authorization transaction expired or does not match"
      end
      begin
        form = { "grant_type" => "authorization_code", "code" => code, "redirect_uri" => @config.redirect_uri, "client_id" => @config.client_id, "code_verifier" => transaction["codeVerifier"] }
        tokens = Tokens.from_oauth(post_form(discovery["token_endpoint"], form))
        raise Errors::TokenError, "Token response is missing id_token" unless tokens.id_token
        claims = verify_id_token(tokens.id_token, access_token: tokens.access_token, authorization_code: code, nonce: transaction["nonce"], nonce_required: true, max_age_seconds: transaction["maxAgeSeconds"], require_hashes: true)
        next_session = Session.new(user: User.from_claims(claims), tokens: tokens, nonce: transaction["nonce"], auth_time: claims["auth_time"], issuer: @config.issuer, client_id: @config.client_id, sid: claims["sid"])
        save_session(next_session)
        emit("login", { session: next_session, method: "redirect" })
        CallbackResult.new(session: next_session, return_to: transaction["returnTo"])
      ensure
        @storage.remove("aid:transaction")
      end
    end
    def handle_callback_form_post(body) = handle_callback(request_uri: Redirect.callback_url_from_form_post(body, @config.redirect_uri))

    def export_session
      raise Errors::SessionError, "No session is available to export" unless @session
      SessionExport.assert_tenant!(@session, @config.issuer, @config.client_id)
      SessionExport.serialize(@session)
    end
    def import_session(raw = nil, tokens: nil, user: nil)
      if raw
        imported = SessionExport.parse(raw)
        SessionExport.assert_tenant!(imported, @config.issuer, @config.client_id)
        return import_verified(imported, require_hashes: true)
      end
      unless tokens.is_a?(Tokens) && tokens.id_token.is_a?(String) && !tokens.id_token.empty?
        raise Errors::ConfigurationError, "tokens with an id_token are required"
      end
      unless user.nil? || user.is_a?(User)
        raise Errors::ConfigurationError, "user must be a User"
      end
      imported = Session.new(user: user, tokens: tokens, issuer: @config.issuer, client_id: @config.client_id)
      import_verified(imported, require_hashes: false)
    rescue JSON::ParserError, KeyError => e
      raise Errors::SessionError, "Invalid session export: #{e.class}"
    end

    def refresh
      raise Errors::ConfigurationError, "No refresh token is available" unless @session&.tokens&.refresh_token
      form = { "grant_type" => "refresh_token", "refresh_token" => @session.tokens.refresh_token }
      token_response = post_form(discovery["token_endpoint"], form)
      tokens = Tokens.from_oauth(
        token_response,
        previous_refresh_token: @session.tokens.refresh_token,
        previous_id_token: @session.tokens.id_token
      )
      user = @session.user
      auth_time = @session.auth_time
      if token_response["id_token"].is_a?(String)
        claims = verify_id_token(tokens.id_token, access_token: tokens.access_token, nonce: @session.nonce, nonce_required: false, require_hashes: false)
        unless claims["sub"] == @session.user.sub
          raise Errors::TokenError, "Refreshed ID token subject does not match the current session"
        end
        if @session.sid && claims["sid"] != @session.sid
          raise Errors::TokenError, "Refreshed ID token session does not match the current session"
        end
        user = User.from_claims(claims)
        if claims["auth_time"].is_a?(Numeric) && claims["auth_time"].finite?
          auth_time = claims["auth_time"]
        end
      end
      next_session = Session.new(user: user, tokens: tokens, nonce: @session.nonce, auth_time: auth_time, issuer: @config.issuer, client_id: @config.client_id, sid: @session.sid)
      save_session(next_session)
      emit("refresh", { session: next_session })
      next_session
    end
    def get_valid_access_token(leeway_seconds: 0)
      return unless @session
      expires = @session.tokens.expires_at
      refresh if expires && expires <= (Time.now.to_f * 1000).to_i + (leeway_seconds + 120) * 1000
      @session.tokens.access_token
    end
    def recover_session
      return unless @session
      expires = @session.tokens.expires_at
      expires && expires <= (Time.now.to_f * 1000).to_i ? refresh : @session
    end

    def fetch_user_profile
      raise Errors::ConfigurationError, "No active session" unless @session
      endpoint = discovery["userinfo_endpoint"]
      raise Errors::DiscoveryError, "Discovery document has no userinfo_endpoint" unless endpoint
      response = perform(Http::Request.new(method: "GET", url: endpoint, headers: { "Accept" => "application/json", "Authorization" => "#{Dpop.authorization_scheme(@session.tokens.token_type)} #{@session.tokens.access_token}" }, body: nil, timeout: @config.request_timeout))
      raise Errors::AuthenticationError, "UserInfo request failed" unless (200...300).cover?(response.status)
      profile = User.from_claims(response.json)
      raise Errors::AuthenticationError, "UserInfo subject mismatch" unless profile.sub == @session.user.sub
      profile
    end
    def introspect_token(token, token_type_hint: nil)
      endpoint = discovery["introspection_endpoint"]
      raise Errors::DiscoveryError, "Discovery document has no introspection_endpoint" unless endpoint
      form = { "token" => token }
      form["token_type_hint"] = token_type_hint if token_type_hint
      claims = post_form(endpoint, form)
      result = Introspection.parse(claims, client_id: @config.client_id)
      IntrospectionResult.new(active: result.active, claims: claims)
    end
    def introspect_session
      raise Errors::ConfigurationError, "No active session" unless @session
      introspect_token(@session.tokens.access_token, token_type_hint: "access_token")
    end

    def sign_out(revoke: true)
      if revoke && @session
        begin
          token = @session.tokens.refresh_token || @session.tokens.access_token
          hint = @session.tokens.refresh_token ? "refresh_token" : "access_token"
          revoke_token(token, token_type_hint: hint)
        rescue StandardError
          # Revocation is best-effort; local sign-out must still complete.
        end
      end
      endpoint = begin
        discovery["end_session_endpoint"]
      rescue StandardError
        nil
      end
      url = if endpoint && @session&.tokens&.id_token
              append_query(endpoint, { "id_token_hint" => @session.tokens.id_token })
            else
              endpoint
            end
      @storage.remove("aid:session")
      @session = nil
      @state = SessionState.new(status: "unauthenticated", session: nil, error: nil)
      emit("logout", {})
      url
    end
    alias logout sign_out
    def revoke_token(token, token_type_hint: nil)
      endpoint = discovery["revocation_endpoint"]
      return unless endpoint
      form = { "token" => token }
      form["token_type_hint"] = token_type_hint if token_type_hint
      response = post_form_response(endpoint, form)
      raise Errors::TokenError, "Token revocation failed" unless (200...300).cover?(response.status)
    end
    def authorized_request(method:, url:, headers: {}, body: nil)
      raise Errors::ConfigurationError, "No active session" unless @session
      perform(Http::Request.new(method: method, url: url, headers: headers.merge("Authorization" => "#{Dpop.authorization_scheme(@session.tokens.token_type)} #{@session.tokens.access_token}"), body: body, timeout: @config.request_timeout))
    end

    def request_device_authorization(scope: nil)
      endpoint = discovery["device_authorization_endpoint"]
      raise Errors::DiscoveryError, "Discovery document has no device_authorization_endpoint" unless endpoint
      DeviceAuthorization.from_oauth(post_form(endpoint, { "client_id" => @config.client_id, "scope" => scope || @config.scope }))
    end
    def poll_device_token(authorization, cancellation: nil)
      interval = authorization.interval_seconds
      loop do
        raise Errors::NetworkError, "Operation cancelled" if cancellation&.cancelled?
        raise Errors::TokenError, "Device authorization expired" if Time.now.to_f * 1000 >= authorization.expires_at
        sleep(interval)
        form = { "grant_type" => "urn:ietf:params:oauth:grant-type:device_code", "device_code" => authorization.device_code, "client_id" => @config.client_id }
        begin
          return Tokens.from_oauth(post_form(discovery["token_endpoint"], form))
        rescue Errors::TokenError => e
          details = e.details || {}
          oauth_error = details[:oauth_error] || details["oauth_error"]
          raise unless %w[authorization_pending slow_down].include?(oauth_error)
          interval += 5 if oauth_error == "slow_down"
        end
      end
    end
    def cancel_device_authorization(cancellation)
      cancellation&.cancel
      !!cancellation
    end

    protected
    def post_form(endpoint, form)
      response = post_form_response(endpoint, form)
      payload = response.json
      raise Errors::TokenError, "Token endpoint returned a non-object response" unless payload.is_a?(Hash)
      unless (200...300).cover?(response.status)
        oauth_error = payload["error"].is_a?(String) ? payload["error"] : nil
        message = "Token endpoint error: #{oauth_error || "HTTP #{response.status}"}"
        details = oauth_error ? { oauth_error: oauth_error } : {}
        raise Errors::TokenError.new(message, details: details)
      end
      payload
    rescue JSON::ParserError => e
      raise Errors::TokenError, "Token endpoint returned invalid JSON: #{e.class}"
    end
    def post_form_response(endpoint, form)
      headers = { "Content-Type" => "application/x-www-form-urlencoded", "Accept" => "application/json" }
      apply_client_auth(form, headers, endpoint)
      perform(Http::Request.new(method: "POST", url: endpoint, headers: headers, body: Http.form(form), timeout: @config.request_timeout))
    end
    def apply_client_auth(form, headers, endpoint)
      if @config.client_assertion
        assertion = @config.client_assertion
        unless assertion.is_a?(Hash)
          raise Errors::ConfigurationError, "client_assertion must be a hash"
        end
        form["client_id"] = @config.client_id
        form["client_assertion_type"] = ClientAssertion::TYPE
        form["client_assertion"] = ClientAssertion.create(
          @config.client_id,
          private_key: assertion[:private_key] || assertion["private_key"],
          algorithm: assertion[:algorithm] || assertion["algorithm"],
          audience: endpoint,
          kid: assertion[:key_id] || assertion["key_id"],
          lifetime: assertion[:lifetime_seconds] || assertion["lifetime_seconds"] || 300
        )
      elsif @config.client_secret
        headers["Authorization"] = "Basic #{Base64.strict_encode64("#{@config.client_id}:#{@config.client_secret}")}"
      end
    end
    def perform(request)
      return @transport.call(request) unless @config.dpop
      @nonce_transport ||= Dpop::NonceTransport.new(@transport, -> { dpop_key_pair }, @dpop_nonces)
      @nonce_transport.call(request)
    end
    def dpop_key_pair
      @dpop_key_pair ||= begin
        name = "aid:dpop:#{@config.issuer}:#{@config.client_id}"
        pair = @config.dpop_key_persistence&.load(name) if @config.persist_dpop_key
        pair ||= Dpop.generate_key_pair
        @config.dpop_key_persistence&.save(name, pair) if @config.persist_dpop_key
        pair
      end
    end
    def verify_id_token(token, access_token: nil, authorization_code: nil, nonce: nil, nonce_required: true, max_age_seconds: nil, require_hashes: false)
      header, payload, = Jwt.decode(token)
      raise Errors::TokenError, "Forbidden JWS header" if %w[jwk jku x5u x5c crit].any? { |key| header.key?(key) }
      algorithm = header["alg"]
      algorithms = Jwt.resolve_algorithms(discovery["id_token_signing_alg_values_supported"], allowed: @config.allowed_signing_algorithms)
      raise Errors::TokenError, "ID token algorithm is not allowed" unless algorithms.include?(algorithm)
      jwks_uri = discovery["jwks_uri"]
      unless jwks_uri.is_a?(String) && !jwks_uri.empty?
        raise Errors::DiscoveryError, "Discovery document is missing jwks_uri"
      end
      jwk = @jwks.select(jwks_uri, kid: header["kid"], algorithm: algorithm)
      public_key = public_key_from_jwk(jwk)
      Jwt.verify(token, public_key: public_key, issuer: @config.issuer, audience: @config.client_id, algorithms: algorithms, skew: @config.clock_skew_seconds)
      Jwt.validate_id_token_claims(payload, issuer: @config.issuer, audience: @config.client_id, nonce: nonce, nonce_required: nonce_required, skew: @config.clock_skew_seconds, max_age_seconds: max_age_seconds)
      Jwt.verify_token_hashes(payload, header, access_token: access_token, authorization_code: authorization_code, require: require_hashes)
      payload
    end
    def public_key_from_jwk(jwk)
      case jwk["kty"]
      when "RSA" then Jwt.rsa_public_key(jwk)
      when "EC" then Jwt.ec_public_key(jwk)
      when "OKP" then Jwt.okp_public_key(jwk)
      else
        raise Errors::ConfigurationError, "Unsupported JWK key type"
      end
    end
    def save_session(value)
      @storage.set("aid:session", JSON.generate(value.to_h))
      @session = value
      @state = SessionState.new(status: "authenticated", session: value, error: nil)
    end
    def load_session
      raw = @storage.get("aid:session")
      return unless raw
      value = Session.from_h(JSON.parse(raw))
      return unless value.issuer == @config.issuer && value.client_id == @config.client_id
      value
    rescue StandardError
      @storage.remove("aid:session")
      nil
    end
    def import_verified(imported, require_hashes:)
      claims = verify_id_token(imported.tokens.id_token, access_token: imported.tokens.access_token, nonce: imported.nonce, nonce_required: false, require_hashes: require_hashes)
      if imported.user && imported.user.sub != claims["sub"]
        raise Errors::TokenError, "Imported user subject mismatch"
      end
      raise Errors::TokenError, "Imported nonce mismatch" if imported.nonce && imported.nonce != claims["nonce"]
      raise Errors::TokenError, "Imported sid mismatch" if imported.sid && imported.sid != claims["sid"]
      next_session = Session.new(user: User.from_claims(claims), tokens: imported.tokens, nonce: imported.nonce, auth_time: claims["auth_time"], issuer: @config.issuer, client_id: @config.client_id, sid: claims["sid"])
      save_session(next_session)
      emit("login", { session: next_session, method: "import" })
      next_session
    end
    def load_transaction
      raw = @storage.get("aid:transaction")
      raw && JSON.parse(raw)
    rescue StandardError
      nil
    end
    def validate_endpoint!(endpoint, name)
      return if endpoint.nil?
      unless endpoint.is_a?(String) && !endpoint.empty?
        raise Errors::DiscoveryError, "Invalid #{name}"
      end
      raise Errors::DiscoveryError, "Invalid #{name}" if endpoint.match?(Redirect::CONTROL_CHARACTERS) || Redirect.has_obfuscated_host_syntax(endpoint)
      uri = URI.parse(endpoint)
      issuer_uri = URI.parse(@config.issuer)
      local = Redirect.loopback_host?(issuer_uri.hostname)
      raise Errors::DiscoveryError, "Invalid #{name}" unless uri.absolute? && uri.hostname && !uri.userinfo && !uri.fragment
      raise Errors::DiscoveryError, "Unsafe #{name}" if Redirect.prohibited_internal_host?(uri.hostname) || (Redirect.loopback_host?(uri.hostname) && !local) || (uri.scheme != "https" && !(local && uri.scheme == "http" && Redirect.loopback_host?(uri.hostname)))
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::DiscoveryError, "Invalid #{name}"
    end
    def append_query(endpoint, parameters)
      uri = URI.parse(endpoint)
      query = URI.decode_www_form(uri.query.to_s) + parameters.to_a
      "#{uri.scheme}://#{Redirect.authority(uri)}#{uri.path}?#{URI.encode_www_form(query)}"
    rescue URI::InvalidURIError
      raise Errors::ConfigurationError, "Invalid endpoint"
    end
    def secure_equal?(a, b)
      return false unless a.is_a?(String) && b.is_a?(String) && a.bytesize == b.bytesize
      a.bytes.zip(b.bytes).reduce(0) { |result, (x, y)| result | (x ^ y) }.zero?
    end
  end
end
