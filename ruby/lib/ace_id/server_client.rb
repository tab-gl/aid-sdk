# frozen_string_literal: true

module AceID
  class ServerClient < Client
    BACKCHANNEL_LOGOUT_EVENT = Logout::EVENT

    def initialize(config = nil, **kwargs)
      super
      unless @config.client_secret || @config.client_assertion
        raise Errors::ConfigurationError, "client_secret or client_assertion is required"
      end
      @logout_replay = Logout::ReplayCache.new
    end

    def authorization_url(redirect_uri:, state:, nonce: nil, code_challenge: nil, extra: {})
      validate_redirect_uri!(redirect_uri)
      unless ModelSupport.nonempty_string?(state)
        raise Errors::ConfigurationError, "state must be a non-empty string"
      end
      unless extra.is_a?(Hash)
        raise Errors::ConfigurationError, "extra must be a hash"
      end
      parameters = {
        "response_type" => "code", "client_id" => @config.client_id,
        "redirect_uri" => redirect_uri, "scope" => @config.scope, "state" => state
      }
      parameters["nonce"] = nonce if nonce
      if code_challenge
        parameters["code_challenge"] = code_challenge
        parameters["code_challenge_method"] = "S256"
      end
      reserved = %w[
        client_id client_secret code error redirect_uri response_type scope state nonce
        code_challenge code_challenge_method request request_uri
      ]
      extra.each do |key, value|
        if reserved.include?(key.to_s)
          raise Errors::ConfigurationError, "Unsafe authorization parameter: #{key}"
        end
        parameters[key] = value
      end
      append_query(discovery["authorization_endpoint"], parameters)
    end

    def exchange_code(code, redirect_uri, code_verifier: nil)
      raise Errors::ConfigurationError, "authorization code is required" unless ModelSupport.nonempty_string?(code)
      validate_redirect_uri!(redirect_uri)
      form = { "grant_type" => "authorization_code", "code" => code, "redirect_uri" => redirect_uri }
      form["code_verifier"] = code_verifier if code_verifier
      Tokens.from_oauth(post_form(discovery["token_endpoint"], form))
    end

    def refresh_token(refresh_token, scope: nil)
      unless ModelSupport.nonempty_string?(refresh_token)
        raise Errors::ConfigurationError, "refresh_token is required"
      end
      form = { "grant_type" => "refresh_token", "refresh_token" => refresh_token }
      form["scope"] = scope if scope
      Tokens.from_oauth(
        post_form(discovery["token_endpoint"], form), previous_refresh_token: refresh_token
      )
    end

    def user_info(access_token, token_type: nil)
      unless ModelSupport.nonempty_string?(access_token)
        raise Errors::ConfigurationError, "access_token is required"
      end
      endpoint = discovery["userinfo_endpoint"]
      raise Errors::DiscoveryError, "Discovery document has no userinfo_endpoint" unless endpoint
      response = perform(
        Http::Request.new(
          method: "GET", url: endpoint,
          headers: {
            "Accept" => "application/json",
            "Authorization" => "#{Dpop.authorization_scheme(token_type)} #{access_token}"
          },
          body: nil, timeout: @config.request_timeout
        )
      )
      unless (200...300).cover?(response.status)
        raise Errors::AuthenticationError, "UserInfo request failed"
      end
      User.from_claims(response.json)
    end

    def verify_logout_token(logout_token)
      header, payload, = Jwt.decode(logout_token)
      if header["typ"] && header["typ"] != "logout+jwt"
        raise Errors::TokenError, "Logout token has invalid typ"
      end
      algorithm = header["alg"]
      algorithms = Jwt.resolve_algorithms(
        discovery["id_token_signing_alg_values_supported"], allowed: @config.allowed_signing_algorithms
      )
      unless algorithms.include?(algorithm)
        raise Errors::TokenError, "Logout token algorithm is not allowed"
      end
      jwks_uri = discovery["jwks_uri"]
      unless jwks_uri.is_a?(String) && !jwks_uri.empty?
        raise Errors::DiscoveryError, "Discovery document is missing jwks_uri"
      end
      jwk = @jwks.select(jwks_uri, kid: header["kid"], algorithm: algorithm)
      Jwt.verify(
        logout_token, public_key: public_key_from_jwk(jwk), issuer: @config.issuer,
        audience: @config.client_id, algorithms: algorithms,
        skew: @config.clock_skew_seconds, require_exp: false
      )
      Logout.validate_claims(payload, header)
      @logout_replay.check_and_record(payload["jti"])
      payload
    end
    alias handle_backchannel_logout verify_logout_token

    private
    def validate_redirect_uri!(value)
      unless ModelSupport.nonempty_string?(value) && !value.match?(Redirect::CONTROL_CHARACTERS) &&
             !Redirect.has_obfuscated_host_syntax(value)
        raise Errors::ConfigurationError, "redirect_uri is invalid"
      end
      uri = URI.parse(value)
      unless Redirect.secure_url?(uri) && !uri.userinfo && !uri.fragment
        raise Errors::ConfigurationError, "redirect_uri must use HTTPS or loopback HTTP"
      end
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::ConfigurationError, "redirect_uri is invalid"
    end
  end
end
