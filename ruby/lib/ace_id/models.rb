# frozen_string_literal: true

module AceID
  module ModelSupport
    module_function

    def finite_number?(value)
      value.is_a?(Numeric) && !value.is_a?(TrueClass) && !value.is_a?(FalseClass) && value.finite?
    rescue NoMethodError
      false
    end

    def nonempty_string?(value)
      value.is_a?(String) && !value.empty?
    end
  end

  class Config
    attr_reader :issuer, :client_id, :redirect_uri, :client_secret, :client_assertion, :scope,
                :storage, :transport, :dpop, :dpop_key_persistence, :persist_dpop_key,
                :clock_skew_seconds, :request_timeout, :allowed_signing_algorithms,
                :additional_redirect_origins, :use_par

    def initialize(
      issuer:, client_id:, redirect_uri: nil, client_secret: nil, client_assertion: nil,
      scope: "openid profile email", storage: Storage::Memory.new, transport: nil, dpop: false,
      dpop_key_persistence: nil, persist_dpop_key: false, clock_skew_seconds: 60,
      request_timeout: 10, allowed_signing_algorithms: Jwt::ALGORITHMS,
      additional_redirect_origins: [], use_par: true
    )
      unless ModelSupport.nonempty_string?(client_id) && !client_id.strip.empty?
        raise Errors::ConfigurationError, "client_id is required and must be a non-empty string"
      end
      unless ModelSupport.finite_number?(clock_skew_seconds) && clock_skew_seconds >= 0
        raise Errors::ConfigurationError, "clock_skew_seconds must be a non-negative finite number"
      end
      if persist_dpop_key && !dpop_key_persistence
        raise Errors::ConfigurationError, "persist_dpop_key requires dpop_key_persistence"
      end

      @issuer = Redirect.normalize_issuer(issuer)
      @client_id = client_id
      @redirect_uri = redirect_uri
      @client_secret = client_secret
      @client_assertion = client_assertion
      @scope = scope
      @storage = storage
      @transport = transport || Http::NetHttpTransport.new
      @dpop = dpop
      @dpop_key_persistence = dpop_key_persistence
      @persist_dpop_key = persist_dpop_key
      @clock_skew_seconds = clock_skew_seconds
      @request_timeout = request_timeout
      @allowed_signing_algorithms = allowed_signing_algorithms
      @additional_redirect_origins = additional_redirect_origins
      @use_par = use_par
      validate_redirect_uri!(redirect_uri) if redirect_uri
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::ConfigurationError, "redirect_uri is invalid"
    end

    private
    def validate_redirect_uri!(value)
      unless ModelSupport.nonempty_string?(value) && !value.match?(Redirect::CONTROL_CHARACTERS) &&
             !Redirect.has_obfuscated_host_syntax(value)
        raise Errors::ConfigurationError, "redirect_uri is invalid"
      end
      uri = URI.parse(value)
      secure = uri.absolute? && uri.hostname &&
               (uri.scheme == "https" || (uri.scheme == "http" && Redirect.loopback_host?(uri.hostname)))
      unless secure && !uri.userinfo && !uri.fragment
        raise Errors::ConfigurationError, "redirect_uri must use HTTPS or loopback HTTP"
      end
    end
  end

  class AuthorizationOptions
    attr_reader :prompt, :login_hint, :max_age, :acr_values, :ui_locales, :claims,
                :response_mode, :additional_parameters, :return_to

    def initialize(
      prompt: nil, login_hint: nil, max_age: nil, acr_values: nil, ui_locales: nil,
      claims: nil, response_mode: nil, additional_parameters: {}, return_to: nil
    )
      if response_mode && !%w[query form_post].include?(response_mode)
        raise Errors::ConfigurationError, "response_mode must be query or form_post"
      end
      if !max_age.nil? && (!max_age.is_a?(Integer) || max_age.negative?)
        raise Errors::ConfigurationError, "max_age must be a non-negative integer"
      end
      unless additional_parameters.is_a?(Hash)
        raise Errors::ConfigurationError, "additional_parameters must be a hash"
      end
      @prompt = prompt
      @login_hint = login_hint
      @max_age = max_age
      @acr_values = acr_values
      @ui_locales = ui_locales
      @claims = claims
      @response_mode = response_mode
      @additional_parameters = additional_parameters
      @return_to = return_to
    end

    def to_h
      result = {}
      result["prompt"] = prompt if prompt
      result["login_hint"] = login_hint if login_hint
      result["max_age"] = max_age.to_s unless max_age.nil?
      result["acr_values"] = acr_values.join(" ") if acr_values
      result["ui_locales"] = ui_locales.join(" ") if ui_locales
      result["claims"] = JSON.generate(claims) if claims
      result["response_mode"] = response_mode if response_mode
      result.merge!(additional_parameters)
      result
    end
  end

  class Tokens
    attr_reader :access_token, :token_type, :id_token, :refresh_token, :expires_in,
                :expires_at, :obtained_at, :scope

    def initialize(
      access_token:, token_type: "Bearer", id_token: nil, refresh_token: nil,
      expires_in: nil, expires_at: nil, obtained_at: nil, scope: nil
    )
      unless ModelSupport.nonempty_string?(access_token)
        raise Errors::ConfigurationError, "access_token must be a non-empty string"
      end
      token_type = "Bearer" if token_type.nil?
      unless ModelSupport.nonempty_string?(token_type)
        raise Errors::ConfigurationError, "token_type must be a non-empty string"
      end
      { id_token: id_token, refresh_token: refresh_token, scope: scope }.each do |name, value|
        if !value.nil? && !value.is_a?(String)
          raise Errors::ConfigurationError, "#{name} must be a string"
        end
      end
      { expires_in: expires_in, expires_at: expires_at, obtained_at: obtained_at }.each do |name, value|
        next if value.nil?
        unless ModelSupport.finite_number?(value)
          raise Errors::ConfigurationError, "#{name} must be a finite number"
        end
      end
      if !expires_in.nil? && expires_in.negative?
        raise Errors::ConfigurationError, "expires_in must not be negative"
      end

      @access_token = access_token
      @token_type = token_type
      @id_token = id_token
      @refresh_token = refresh_token
      @expires_in = expires_in
      @obtained_at = obtained_at || (Time.now.to_f * 1000).to_i
      @expires_at = expires_at || (expires_in && @obtained_at + (expires_in * 1000).to_i)
      @scope = scope
    end

    def self.from_oauth(value, previous_refresh_token: nil, previous_id_token: nil)
      raise Errors::TokenError, "Token response must be an object" unless value.is_a?(Hash)
      unless ModelSupport.nonempty_string?(value["access_token"])
        raise Errors::TokenError, "Token response requires a non-empty access_token"
      end
      raw_expires = value["expires_in"]
      expires_in = ModelSupport.finite_number?(raw_expires) && raw_expires >= 0 ? raw_expires : nil
      refresh_token = if ModelSupport.nonempty_string?(value["refresh_token"])
                        value["refresh_token"]
                      else
                        previous_refresh_token
                      end
      token_type = ModelSupport.nonempty_string?(value["token_type"]) ? value["token_type"] : "Bearer"
      new(
        access_token: value["access_token"],
        token_type: token_type,
        id_token: value["id_token"].is_a?(String) ? value["id_token"] : previous_id_token,
        refresh_token: refresh_token,
        expires_in: expires_in,
        scope: value["scope"].is_a?(String) ? value["scope"] : nil
      )
    rescue Errors::Error
      raise
    rescue StandardError => e
      raise Errors::TokenError, "Invalid token response: #{e.class}"
    end

    def self.from_h(value)
      raise Errors::SessionError, "Serialized tokens must be an object" unless value.is_a?(Hash)
      new(
        access_token: value["accessToken"], token_type: value["tokenType"] || "Bearer",
        id_token: value["idToken"], refresh_token: value["refreshToken"],
        expires_in: value["expiresIn"], expires_at: value["expiresAt"],
        obtained_at: value["obtainedAt"], scope: value["scope"]
      )
    rescue Errors::SessionError
      raise
    rescue StandardError => e
      raise Errors::SessionError, "Invalid serialized tokens: #{e.class}"
    end

    def to_h
      {
        "accessToken" => access_token, "tokenType" => token_type, "idToken" => id_token,
        "refreshToken" => refresh_token, "expiresIn" => expires_in, "expiresAt" => expires_at,
        "obtainedAt" => obtained_at, "scope" => scope
      }.compact
    end
  end

  class User
    attr_reader :sub, :claims

    def initialize(sub:, claims: {})
      unless ModelSupport.nonempty_string?(sub) && claims.is_a?(Hash)
        raise Errors::TokenError, "sub and claims must be a non-empty string and an object"
      end
      @sub = sub
      @claims = claims
    end

    def self.from_claims(claims)
      raise Errors::TokenError, "User claims must be an object" unless claims.is_a?(Hash)
      new(sub: claims["sub"], claims: claims)
    end

    def [](name) = claims[name]
    def to_h = claims
  end

  class Session
    attr_reader :user, :tokens, :nonce, :auth_time, :issuer, :client_id, :sid

    def initialize(user:, tokens:, nonce: nil, auth_time: nil, issuer: nil, client_id: nil, sid: nil)
      unless tokens.is_a?(Tokens) && (user.nil? || user.is_a?(User))
        raise Errors::SessionError, "Session requires tokens and an optional User"
      end
      @user = user
      @tokens = tokens
      @nonce = nonce
      @auth_time = auth_time
      @issuer = issuer
      @client_id = client_id
      @sid = sid
    end

    def to_h
      {
        "user" => user.to_h, "tokens" => tokens.to_h, "nonce" => nonce,
        "authTime" => auth_time, "issuer" => issuer, "clientId" => client_id, "sid" => sid
      }.compact
    end

    def self.from_h(value)
      raise Errors::SessionError, "Serialized session must be an object" unless value.is_a?(Hash)
      %w[nonce issuer clientId sid].each do |field|
        if value.key?(field) && !value[field].nil? && !ModelSupport.nonempty_string?(value[field])
          raise Errors::SessionError, "Serialized session #{field} must be a non-empty string"
        end
      end
      if value.key?("authTime") && !value["authTime"].nil? && !ModelSupport.finite_number?(value["authTime"])
        raise Errors::SessionError, "Serialized session authTime must be numeric"
      end
      new(
        user: User.from_claims(value.fetch("user")), tokens: Tokens.from_h(value.fetch("tokens")),
        nonce: value["nonce"], auth_time: value["authTime"], issuer: value["issuer"],
        client_id: value["clientId"], sid: value["sid"]
      )
    rescue Errors::SessionError
      raise
    rescue StandardError => e
      raise Errors::SessionError, "Invalid serialized session: #{e.class}"
    end
  end

  AuthorizationRequest = Struct.new(
    :authorization_url, :state, :nonce, :code_verifier, :code_challenge, keyword_init: true
  )
  CallbackResult = Struct.new(:session, :return_to, keyword_init: true) do
    def user = session.user
    def tokens = session.tokens
  end
  SessionState = Struct.new(:status, :session, :error, keyword_init: true)
  IntrospectionResult = Struct.new(:active, :claims, keyword_init: true) do
    def sub = claims["sub"]
  end
  DeviceAuthorization = Struct.new(
    :device_code, :user_code, :formatted_user_code, :verification_uri,
    :verification_uri_complete, :expires_in, :expires_at, :interval_seconds, keyword_init: true
  ) do
    def self.from_oauth(value, now_ms: (Time.now.to_f * 1000).to_i)
      raise Errors::TokenError, "Device authorization response must be an object" unless value.is_a?(Hash)
      %w[device_code user_code verification_uri verification_uri_complete].each do |field|
        unless ModelSupport.nonempty_string?(value[field])
          raise Errors::TokenError, "Device authorization response is missing #{field}"
        end
      end
      expires = value["expires_in"]
      unless ModelSupport.finite_number?(expires) && expires.positive?
        raise Errors::TokenError, "Device authorization response has an invalid expires_in"
      end
      interval = value["interval"]
      interval_seconds = ModelSupport.finite_number?(interval) && interval.positive? ? interval.to_f : 5.0
      code = value["user_code"]
      cleaned = code.gsub(/[^A-Za-z0-9]/, "").upcase
      formatted = cleaned.scan(/.{1,4}/).join("-")
      new(
        device_code: value["device_code"], user_code: code, formatted_user_code: formatted,
        verification_uri: value["verification_uri"],
        verification_uri_complete: value["verification_uri_complete"],
        expires_in: expires.to_f, expires_at: now_ms + expires * 1000,
        interval_seconds: interval_seconds
      )
    rescue Errors::Error
      raise
    rescue StandardError => e
      raise Errors::TokenError, "Invalid device authorization response: #{e.class}"
    end
  end
end
