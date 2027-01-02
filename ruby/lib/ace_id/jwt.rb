# frozen_string_literal: true

require "json"
require "base64"
require "openssl"
require "uri"

module AceID
  module Jwt
    ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA].freeze
    HASHES = { "256" => "SHA256", "384" => "SHA384", "512" => "SHA512" }.freeze
    module_function

    def numeric_date?(value)
      value.is_a?(Numeric) && !value.is_a?(TrueClass) && !value.is_a?(FalseClass) && value.finite?
    rescue NoMethodError
      false
    end

    def issuer_matches?(actual, expected)
      return false unless actual.is_a?(String) && expected.is_a?(String)
      if expected.match?(%r{\Ahttps?://})
        AceID::Redirect.normalize_issuer(actual) == AceID::Redirect.normalize_issuer(expected)
      else
        actual == expected
      end
    rescue Errors::Error, URI::InvalidURIError, ArgumentError
      false
    end

    def audience_values(payload)
      value = payload["aud"]
      return [value] if value.is_a?(String)
      return value if value.is_a?(Array) && value.all? { |item| item.is_a?(String) }
      nil
    end

    def b64(value) = AceID::PKCE.base64url(value)
    def decode_part(value)
      JSON.parse(AceID::PKCE.base64url_decode(value))
    rescue StandardError
      raise Errors::TokenError, "Invalid JWT encoding"
    end
    def decode(token)
      raise Errors::TokenError, "JWT must be a compact JWS" unless token.is_a?(String) && token.split(".", -1).length == 3 && token.bytesize <= 1_048_576
      header_b64, payload_b64, signature_b64 = token.split(".", -1)
      header = decode_part(header_b64)
      payload = decode_part(payload_b64)
      raise Errors::TokenError, "JWT header/payload must be objects" unless header.is_a?(Hash) && payload.is_a?(Hash)
      [header, payload, AceID::PKCE.base64url_decode(signature_b64), "#{header_b64}.#{payload_b64}"]
    rescue Errors::Error
      raise
    rescue StandardError
      raise Errors::TokenError, "Invalid JWT"
    end
    def resolve_algorithms(advertised, allowed: ALGORITHMS)
      allowlist = Array(allowed).select { |algorithm| algorithm.is_a?(String) && ALGORITHMS.include?(algorithm) }.uniq
      if allowlist.empty?
        raise Errors::TokenError, "No acceptable asymmetric ID token signing algorithm is configured"
      end
      return allowlist unless advertised.is_a?(Array) && !advertised.empty?
      intersection = advertised.select { |algorithm| algorithm.is_a?(String) && allowlist.include?(algorithm) }.uniq
      if intersection.empty?
        raise Errors::TokenError, "The identity provider does not advertise an accepted signing algorithm"
      end
      intersection
    end
    def digest_for(algorithm)
      OpenSSL::Digest.new(HASHES.fetch(algorithm[-3..]))
    rescue KeyError, NoMethodError
      raise Errors::ConfigurationError, "Unsupported JWT algorithm"
    end
    def sign(signing_input, private_key, algorithm)
      case algorithm
      when /\ARS(256|384|512)\z/
        private_key.sign(digest_for(algorithm), signing_input)
      when /\APS(256|384|512)\z/
        private_key.sign(digest_for(algorithm).name, signing_input, rsa_padding_mode: "pss")
      when /\AES(256|384|512)\z/
        der = private_key.sign(digest_for(algorithm), signing_input)
        sequence = OpenSSL::ASN1.decode(der).value
        size = { "ES256" => 32, "ES384" => 48, "ES512" => 66 }.fetch(algorithm)
        sequence.map { |integer| [integer.value.to_s(16).rjust(size * 2, "0")].pack("H*") }.join
      when "EdDSA"
        private_key.sign(nil, signing_input)
      else
        raise Errors::ConfigurationError, "Unsupported signing algorithm"
      end
    rescue Errors::Error
      raise
    rescue StandardError => e
      raise Errors::TokenError, "JWT signing failed: #{e.class}"
    end
    def create(claims, private_key, algorithm, kid: nil, header_extra: {})
      header = { "alg" => algorithm, "typ" => "JWT" }.merge(header_extra)
      header["kid"] = kid if kid
      input = "#{b64(JSON.generate(header))}.#{b64(JSON.generate(claims))}"
      "#{input}.#{b64(sign(input, private_key, algorithm))}"
    end
    def verify(
      token, public_key:, issuer: nil, audience: nil, algorithms: ALGORITHMS,
      now: Time.now.to_i, skew: 60, require_exp: true
    )
      header, payload, signature, input = decode(token)
      algorithm = header["alg"]
      if %w[jwk jku x5u x5c crit].any? { |key| header.key?(key) }
        raise Errors::TokenError, "Forbidden JWS header"
      end
      allowed = resolve_algorithms(nil, allowed: algorithms)
      unless algorithm.is_a?(String) && allowed.include?(algorithm)
        raise Errors::TokenError, "JWT algorithm is not allowed"
      end
      unless verify_signature(input, signature, public_key, algorithm, header)
        raise Errors::TokenError, "JWT signature is invalid"
      end

      current = now.to_i
      %w[iat exp nbf].each do |field|
        next unless payload.key?(field)
        unless numeric_date?(payload[field])
          raise Errors::TokenError, "Invalid numeric date #{field}"
        end
      end
      if require_exp && !numeric_date?(payload["exp"])
        raise Errors::TokenError, "JWT requires exp"
      end
      if payload["exp"] && current >= payload["exp"] + skew
        raise Errors::TokenError, "JWT is expired"
      end
      if payload["nbf"] && current < payload["nbf"] - skew
        raise Errors::TokenError, "JWT is not yet valid"
      end
      if payload["iat"] && current < payload["iat"] - skew
        raise Errors::TokenError, "JWT was issued in the future"
      end
      if issuer && !issuer_matches?(payload["iss"], issuer)
        raise Errors::TokenError, "JWT issuer mismatch"
      end
      if audience
        values = audience_values(payload)
        unless values && values.include?(audience)
          raise Errors::TokenError, "JWT audience mismatch"
        end
      end
      [header, payload]
    end
    def verify_signature(input, signature, key, algorithm, header)
      case algorithm
      when /\ARS(256|384|512)\z/
        key.verify(digest_for(algorithm), signature, input)
      when /\APS(256|384|512)\z/
        key.verify(digest_for(algorithm).name, signature, input, rsa_padding_mode: "pss")
      when /\AES(256|384|512)\z/
        size = { "ES256" => 32, "ES384" => 48, "ES512" => 66 }.fetch(algorithm)
        raise Errors::TokenError, "Invalid ECDSA signature length" unless signature.bytesize == size * 2
        r = OpenSSL::BN.new(signature.byteslice(0, size).unpack1("H*"), 16)
        s = OpenSSL::BN.new(signature.byteslice(size, size).unpack1("H*"), 16)
        der = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(r), OpenSSL::ASN1::Integer.new(s)]).to_der
        key.verify(digest_for(algorithm), der, input)
      when "EdDSA"
        key.verify(nil, signature, input)
      else
        false
      end
    rescue Errors::Error
      raise
    rescue StandardError
      false
    end
    def validate_id_token_claims(
      payload, issuer:, audience:, nonce: nil, nonce_required: true, skew: 60,
      max_age_seconds: nil, now: Time.now.to_i
    )
      raise Errors::TokenError, "ID token claims must be an object" unless payload.is_a?(Hash)
      if issuer && !issuer_matches?(payload["iss"], issuer)
        raise Errors::TokenError, "JWT issuer mismatch"
      end
      subject = payload["sub"]
      unless subject.is_a?(String) && !subject.empty?
        raise Errors::TokenError, "ID token is missing sub"
      end
      audiences = audience_values(payload)
      unless audiences && audiences.include?(audience)
        raise Errors::TokenError, "ID token audience mismatch"
      end

      authorized_party = payload["azp"]
      if payload.key?("azp") &&
         (!authorized_party.is_a?(String) || authorized_party.empty? || authorized_party != audience)
        raise Errors::TokenError, "ID token authorized party mismatch"
      end
      if audiences.length > 1 && authorized_party != audience
        raise Errors::TokenError, "ID token with multiple audiences requires azp"
      end

      current = now.to_i
      exp = payload["exp"]
      unless numeric_date?(exp)
        raise Errors::TokenError, "ID token requires exp"
      end
      raise Errors::TokenError, "ID token is expired" if current >= exp + skew
      if payload.key?("nbf")
        nbf = payload["nbf"]
        unless numeric_date?(nbf)
          raise Errors::TokenError, "Invalid nbf"
        end
        raise Errors::TokenError, "ID token is not yet valid" if current < nbf - skew
      end
      iat = payload["iat"]
      unless numeric_date?(iat)
        raise Errors::TokenError, "ID token requires iat"
      end
      raise Errors::TokenError, "ID token was issued in the future" if current < iat - skew

      unless max_age_seconds.nil?
        unless max_age_seconds.is_a?(Integer) && max_age_seconds >= 0
          raise Errors::TokenError, "max_age must be a non-negative integer"
        end
        auth_time = payload["auth_time"]
        unless numeric_date?(auth_time)
          raise Errors::TokenError, "ID token requires auth_time"
        end
        if auth_time > current + skew || current - auth_time > max_age_seconds + skew
          raise Errors::TokenError, "ID token auth_time exceeds max_age"
        end
      end

      if nonce_required && nonce.nil?
        raise Errors::TokenError, "ID token nonce mismatch"
      elsif nonce
        token_nonce = payload["nonce"]
        if token_nonce.nil?
          raise Errors::TokenError, "ID token nonce mismatch" if nonce_required
        elsif !token_nonce.is_a?(String) || !secure_compare(token_nonce, nonce)
          raise Errors::TokenError, "ID token nonce mismatch"
        end
      end
      payload
    end

    def hash_name(algorithm)
      return "SHA512" if algorithm == "EdDSA"
      HASHES.fetch(algorithm[-3..])
    rescue KeyError, NoMethodError
      raise Errors::TokenError, "Unsupported token hash algorithm"
    end

    def hash_length(algorithm)
      { "SHA256" => 22, "SHA384" => 32, "SHA512" => 43 }.fetch(hash_name(algorithm))
    end

    def token_hash(value, algorithm)
      raise Errors::TokenError, "Token hash value must be a string" unless value.is_a?(String)
      digest = OpenSSL::Digest.new(hash_name(algorithm)).digest(value)
      b64(digest.byteslice(0, digest.bytesize / 2))
    end
    def verify_token_hashes(payload, header, access_token: nil, authorization_code: nil, require: false)
      unless payload.is_a?(Hash) && header.is_a?(Hash) && header["alg"].is_a?(String)
        raise Errors::TokenError, "Verified ID token is missing its signing algorithm"
      end
      algorithm = header["alg"]
      { "at_hash" => access_token, "c_hash" => authorization_code }.each do |name, value|
        claim = payload[name]
        if claim.nil?
          raise Errors::TokenError, "Missing required #{name}" if require && !value.nil?
          next
        end
        expected_length = hash_length(algorithm)
        valid = claim.is_a?(String) && claim.match?(/\A[A-Za-z0-9_-]+\z/) && claim.length == expected_length
        if valid
          begin
            AceID::PKCE.base64url_decode(claim)
          rescue ArgumentError
            valid = false
          end
        end
        raise Errors::TokenError, "Invalid #{name}" unless valid
        if !value.nil? && !secure_compare(claim, token_hash(value, algorithm))
          raise Errors::TokenError, "#{name} does not match its token"
        end
      end
    end

    def secure_compare(a, b)
      return false unless a.is_a?(String) && b.is_a?(String) && a.bytesize == b.bytesize
      a.bytes.zip(b.bytes).reduce(0) { |result, (x, y)| result | (x ^ y) }.zero?
    end
    def bn_bytes(value)
      hex = value.to_s(16)
      hex = "0#{hex}" if hex.length.odd?
      [hex].pack("H*")
    end
    def rsa_public_jwk(key, kid: nil)
      { "kty" => "RSA", "n" => b64(bn_bytes(key.n)), "e" => b64(bn_bytes(key.e)) }.tap { |jwk| jwk["kid"] = kid if kid }
    end
    def rsa_public_key(jwk)
      n = OpenSSL::BN.new(AceID::PKCE.base64url_decode(jwk.fetch("n")).unpack1("H*"), 16)
      e = OpenSSL::BN.new(AceID::PKCE.base64url_decode(jwk.fetch("e")).unpack1("H*"), 16)
      der = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(n), OpenSSL::ASN1::Integer.new(e)]).to_der
      OpenSSL::PKey::RSA.new(der)
    rescue StandardError => e
      raise Errors::ConfigurationError, "Invalid RSA JWK: #{e.class}"
    end
    def okp_public_key(jwk)
      raise Errors::ConfigurationError, "Unsupported OKP curve" unless jwk["crv"] == "Ed25519"
      raw = AceID::PKCE.base64url_decode(jwk.fetch("x"))
      raise Errors::ConfigurationError, "Invalid Ed25519 public key" unless raw.bytesize == 32
      # SubjectPublicKeyInfo: id-Ed25519 (1.3.101.112), 32-byte public key.
      der = ["302a300506032b6570032100"].pack("H*") + raw
      OpenSSL::PKey.read(der)
    rescue KeyError, OpenSSL::OpenSSLError, ArgumentError => e
      raise Errors::ConfigurationError, "Invalid Ed25519 JWK: #{e.class}"
    end
    def ec_public_key(jwk)
      size, _curve_name, oid = { "P-256" => [32, "prime256v1", "1.2.840.10045.3.1.7"], "P-384" => [48, "secp384r1", "1.3.132.0.34"], "P-521" => [66, "secp521r1", "1.3.132.0.35"] }.fetch(jwk["crv"])
      x = AceID::PKCE.base64url_decode(jwk.fetch("x"))
      y = AceID::PKCE.base64url_decode(jwk.fetch("y"))
      raise Errors::ConfigurationError, "Invalid EC coordinate" unless x.bytesize == size && y.bytesize == size
      point = "\x04".b + x + y
      algorithm = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.2.840.10045.2.1"), OpenSSL::ASN1::ObjectId.new(oid)])
      der = OpenSSL::ASN1::Sequence.new([algorithm, OpenSSL::ASN1::BitString.new(point)]).to_der
      OpenSSL::PKey::EC.new(der)
    rescue KeyError, OpenSSL::OpenSSLError, ArgumentError => e
      raise Errors::ConfigurationError, "Invalid EC JWK: #{e.class}"
    end
  end

  class JwksCache
    def initialize(transport:, ttl: 300, max_entries: 64)
      @transport = transport
      @ttl = ttl
      @max_entries = max_entries
      @entries = {}
    end
    def get(uri, force: false)
      validate_uri!(uri)
      now = Time.now.to_i
      entry = @entries[uri]
      return entry[:document] if !force && entry && entry[:expires] > now
      response = @transport.call(Http::Request.new(method: "GET", url: uri, headers: { "Accept" => "application/json" }, body: nil, timeout: 10))
      raise Errors::DiscoveryError, "JWKS request failed" unless (200...300).cover?(response.status)
      document = response.json
      raise Errors::DiscoveryError, "Invalid JWKS" unless document["keys"].is_a?(Array) && document["keys"].length <= 100
      @entries.shift if @entries.length >= @max_entries
      @entries[uri] = { document: document, expires: now + @ttl }
      document
    end
    def select(uri, kid: nil, algorithm: nil, force: false)
      keys = get(uri, force: force)["keys"].select do |key|
        (kid.nil? || key["kid"] == kid) && (algorithm.nil? || key["alg"].nil? || key["alg"] == algorithm)
      end
      raise Errors::TokenError, "No matching JWKS key" if keys.empty?
      keys.first
    end

    private
    def validate_uri!(uri)
      unless uri.is_a?(String) && !uri.empty? && !Redirect.has_obfuscated_host_syntax(uri)
        raise Errors::DiscoveryError, "JWKS URI is invalid"
      end
      parsed = URI.parse(uri)
      unless Redirect.secure_url?(parsed) && !parsed.userinfo && !parsed.fragment && !Redirect.prohibited_internal_host?(parsed.hostname)
        raise Errors::DiscoveryError, "JWKS URI is not a permitted HTTPS endpoint"
      end
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::DiscoveryError, "JWKS URI is invalid"
    end
  end
end
