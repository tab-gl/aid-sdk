# frozen_string_literal: true

require "openssl"
require "securerandom"
require "json"

module AceID
  module Dpop
    KeyPair = Struct.new(:private_key, :public_jwk, :thumbprint, keyword_init: true)
    module_function
    def generate_key_pair
      key = OpenSSL::PKey::EC.generate("prime256v1")
      point = key.public_key.to_octet_string(:uncompressed)
      raise Errors::ConfigurationError, "DPoP requires P-256" unless point.bytesize == 65 && point.getbyte(0) == 4
      jwk = { "kty" => "EC", "crv" => "P-256", "x" => AceID::PKCE.base64url(point.byteslice(1, 32)), "y" => AceID::PKCE.base64url(point.byteslice(33, 32)) }
      KeyPair.new(private_key: key, public_jwk: jwk, thumbprint: thumbprint(jwk))
    rescue Errors::Error
      raise
    rescue StandardError => e
      raise Errors::ConfigurationError, "Could not generate DPoP key: #{e.class}"
    end
    def thumbprint(jwk)
      canonical = JSON.generate({ "crv" => "P-256", "kty" => "EC", "x" => jwk["x"], "y" => jwk["y"] })
      AceID::PKCE.base64url(OpenSSL::Digest::SHA256.digest(canonical))
    end
    def proof(key_pair, method:, url:, nonce: nil, now: Time.now.to_i)
      header = { "typ" => "dpop+jwt", "alg" => "ES256", "jwk" => key_pair.public_jwk }
      claims = { "jti" => AceID::PKCE.random_string(16), "htm" => method.to_s.upcase, "htu" => url, "iat" => now }
      claims["nonce"] = nonce if nonce && !nonce.empty?
      input = "#{AceID::PKCE.base64url(JSON.generate(header))}.#{AceID::PKCE.base64url(JSON.generate(claims))}"
      "#{input}.#{AceID::PKCE.base64url(AceID::Jwt.sign(input, key_pair.private_key, "ES256"))}"
    end
    def authorization_scheme(token_type) = token_type.to_s.downcase == "dpop" ? "DPoP" : "Bearer"

    class EncryptedKeyPersistence
      def initialize(backing, key)
        raise Errors::ConfigurationError, "DPoP persistence requires a 32-byte key" unless key.is_a?(String) && key.bytesize == 32
        @backing = backing
        @key = key.dup
      end
      def save(name, key_pair)
        payload = JSON.generate({ "privateKey" => AceID::PKCE.base64url(key_pair.private_key.to_pem), "publicJwk" => key_pair.public_jwk, "thumbprint" => key_pair.thumbprint })
        iv = SecureRandom.random_bytes(12)
        cipher = OpenSSL::Cipher.new("aes-256-gcm")
        cipher.encrypt
        cipher.key = @key
        cipher.iv = iv
        cipher.auth_data = aad(name)
        encrypted = cipher.update(payload) + cipher.final
        @backing.set("dpop:#{name}", ["v1", AceID::PKCE.base64url(iv), AceID::PKCE.base64url(encrypted + cipher.auth_tag)].join("."))
        key_pair
      rescue Errors::Error
        raise
      rescue StandardError
        raise Errors::StorageError, "Could not persist DPoP key"
      end
      def load(name)
        raw = @backing.get("dpop:#{name}")
        return unless raw
        version, nonce, ciphertext = raw.split(".", -1)
        raise Errors::StorageError, "Unsupported DPoP key" unless version == "v1"
        decoded = AceID::PKCE.base64url_decode(ciphertext)
        raise Errors::StorageError, "Invalid DPoP key" if decoded.bytesize < 16
        cipher = OpenSSL::Cipher.new("aes-256-gcm")
        cipher.decrypt
        cipher.key = @key
        cipher.iv = AceID::PKCE.base64url_decode(nonce)
        cipher.auth_data = aad(name)
        cipher.auth_tag = decoded.byteslice(-16, 16)
        payload = JSON.parse(cipher.update(decoded.byteslice(0, decoded.bytesize - 16)) + cipher.final)
        private_key = OpenSSL::PKey::EC.new(AceID::PKCE.base64url_decode(payload.fetch("privateKey")))
        point = private_key.public_key.to_octet_string(:uncompressed)
        raise Errors::StorageError, "DPoP key is not P-256" unless point.bytesize == 65 && point.getbyte(0) == 4
        jwk = { "kty" => "EC", "crv" => "P-256", "x" => AceID::PKCE.base64url(point.byteslice(1, 32)), "y" => AceID::PKCE.base64url(point.byteslice(33, 32)) }
        raise Errors::StorageError, "DPoP metadata mismatch" unless jwk == payload["publicJwk"] && Dpop.thumbprint(jwk) == payload["thumbprint"]
        KeyPair.new(private_key: private_key, public_jwk: jwk, thumbprint: Dpop.thumbprint(jwk))
      rescue Errors::Error
        raise
      rescue StandardError => e
        raise Errors::StorageError, "Persisted DPoP key could not be authenticated: #{e.class}: #{e.message}"
      end
      private
      def aad(name) = "ace-id-dpop:v1:#{name}"
    end

    class NonceCache
      def initialize = @values = {}
      def key(url)
        uri = URI.parse(url)
        "#{uri.scheme.downcase}://#{uri.host.downcase}#{uri.port && !((uri.scheme == "https" && uri.port == 443) || (uri.scheme == "http" && uri.port == 80)) ? ":#{uri.port}" : ""}"
      rescue URI::InvalidURIError
        url
      end
      def get(url) = @values[key(url)]
      def set(url, nonce)
        raise Errors::ConfigurationError, "Invalid DPoP nonce" if nonce.to_s.empty? || nonce.bytesize > 2048 || nonce.match?(/[\x00-\x1f\x7f]/)
        @values[key(url)] = nonce
      end
      def clear(url) = @values.delete(key(url))
    end

    class NonceTransport
      def initialize(delegate, key_provider, cache)
        @delegate = delegate
        @key_provider = key_provider
        @cache = cache
      end
      def call(request)
        pair = @key_provider.call
        nonce = @cache.get(request.url)
        headers = (request.headers || {}).merge("DPoP" => Dpop.proof(pair, method: request.method, url: request.url, nonce: nonce))
        response = @delegate.call(request.with_headers(headers)) if request.respond_to?(:with_headers)
        response ||= @delegate.call(Http::Request.new(method: request.method, url: request.url, headers: headers, body: request.body, timeout: request.timeout))
        challenge = response.header("DPoP-Nonce")
        @cache.set(request.url, challenge) if challenge && challenge.bytesize <= 2048
        error = begin response.json["error"] rescue nil end
        return response unless challenge && %w[invalid_dpop_proof use_dpop_nonce].include?(error) && response.status >= 400
        retry_headers = (request.headers || {}).merge("DPoP" => Dpop.proof(pair, method: request.method, url: request.url, nonce: challenge))
        retry_request = Http::Request.new(method: request.method, url: request.url, headers: retry_headers, body: request.body, timeout: request.timeout)
        retry_response = @delegate.call(retry_request)
        retry_error = begin retry_response.json["error"] rescue nil end
        @cache.clear(request.url) if retry_response.status >= 400 && %w[invalid_dpop_proof use_dpop_nonce].include?(retry_error)
        retry_response
      end
    end
  end
end
