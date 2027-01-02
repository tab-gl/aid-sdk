# frozen_string_literal: true

require "securerandom"

module AceID
  module ClientAssertion
    TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    module_function
    def create(client_id, private_key:, algorithm:, audience:, kid: nil, lifetime: 300, now: Time.now.to_i)
      raise Errors::ConfigurationError, "client assertion lifetime must be 1..600" unless (1..600).cover?(lifetime)
      claims = { "iss" => client_id, "sub" => client_id, "aud" => audience, "jti" => AceID::PKCE.random_string(16), "iat" => now, "exp" => now + lifetime }
      AceID::Jwt.create(claims, private_key, algorithm, kid: kid)
    end
    def validate(token, public_key:, client_id:, audience:, algorithms: AceID::Jwt::ALGORITHMS, now: Time.now.to_i, skew: 60)
      header, payload = AceID::Jwt.verify(token, public_key: public_key, issuer: client_id, audience: audience, algorithms: algorithms, now: now, skew: skew)
      raise Errors::TokenError, "Client assertion subject mismatch" unless payload["sub"] == client_id
      raise Errors::TokenError, "Client assertion requires jti" unless payload["jti"].is_a?(String) && !payload["jti"].empty?
      iat = payload["iat"]
      exp = payload["exp"]
      raise Errors::TokenError, "Client assertion requires numeric iat/exp" unless iat.is_a?(Numeric) && exp.is_a?(Numeric) && iat.finite? && exp.finite?
      raise Errors::TokenError, "Client assertion lifetime exceeds 600 seconds" unless (1..600).cover?(exp - iat)
      payload
    end
  end
end
