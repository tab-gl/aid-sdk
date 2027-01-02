# frozen_string_literal: true

require "base64"
require "securerandom"
require "openssl"

module AceID
  module PKCE
    module_function
    def base64url(value) = Base64.urlsafe_encode64(value, padding: false)
    def base64url_decode(value)
      raise ArgumentError, "base64url value must be a string" unless value.is_a?(String)
      padding = value.index("=")
      clean = padding ? value[0...padding] : value
      if padding
        required_padding = (-clean.length) % 4
        unless value.length % 4 == 0 && value[padding..].match?(/\A=+\z/) && required_padding > 0 && value[padding..].length == required_padding
          raise ArgumentError, "invalid base64url padding"
        end
      end
      unless clean.match?(/\A[A-Za-z0-9_-]*\z/) && clean.length % 4 != 1
        raise ArgumentError, "invalid base64url value"
      end
      decoded = Base64.urlsafe_decode64(clean + ("=" * ((-clean.length) % 4)))
      raise ArgumentError, "non-canonical base64url value" unless base64url(decoded) == clean
      decoded
    end
    def random_string(bytes = 32)
      raise Errors::ConfigurationError, "random byte length must be 16..96" unless (16..96).cover?(bytes)
      base64url(SecureRandom.random_bytes(bytes))
    end
    def code_verifier = random_string(32)
    def code_challenge(verifier)
      raise Errors::ConfigurationError, "code_verifier must be 43..128 characters" unless verifier.is_a?(String) && (43..128).cover?(verifier.length)
      base64url(OpenSSL::Digest::SHA256.digest(verifier))
    end
  end
end
