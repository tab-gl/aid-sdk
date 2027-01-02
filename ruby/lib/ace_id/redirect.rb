# frozen_string_literal: true

require "uri"

module AceID
  module Redirect
    CONTROL_CHARACTERS = /[\x00-\x1f\x7f]/
    UNICODE_DOTS = /[\u3002\uff0e\uff61]/
    NUMERIC_IPV4_PART = /\A(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)\z/
    CANONICAL_OCTET = /\A(?:0|[1-9]\d{0,2})\z/
    NAT64_PREFIX = 0x0064ff9b0000000000000000
    module_function

    def parse_ipv4(host)
      parts = host.split(".", -1)
      return unless parts.length == 4 && parts.all? { |part| part.match?(CANONICAL_OCTET) && part.to_i <= 255 }
      parts.reduce(0) { |value, part| (value << 8) | part.to_i }
    end

    def parse_ipv6(host)
      return unless host.include?(":")
      halves = host.split("::", -1)
      return if halves.length > 2
      parse = lambda do |text|
        return [] if text.empty?
        groups = text.split(":", -1)
        return if groups.any?(&:empty?)
        result = []
        groups.each_with_index do |group, index|
          if group.include?(".")
            return if index != groups.length - 1
            value = parse_ipv4(group)
            return unless value
            result << ((value >> 16) & 0xffff) << (value & 0xffff)
          else
            return unless group.match?(/\A[0-9a-fA-F]{1,4}\z/)
            result << group.to_i(16)
          end
        end
        result
      end
      left = parse.call(halves[0])
      right = halves.length == 2 ? parse.call(halves[1]) : []
      return if left.nil? || right.nil?
      return unless halves.length == 1 ? left.length == 8 : left.length + right.length < 8
      groups = halves.length == 1 ? left : left + Array.new(8 - left.length - right.length, 0) + right
      groups.reduce(0) { |value, group| (value << 16) | group }
    end

    def ip_value(host)
      value = host.to_s.downcase.delete("[]").sub(/\.$/, "")
      value.include?(":") ? parse_ipv6(value) : parse_ipv4(value)
    end

    def raw_authority_host(raw_url)
      match = raw_url.to_s.match(/\A[A-Za-z][A-Za-z0-9+.-]*:\/\/([^\/?#]+)/)
      return unless match
      authority = match[1].split("@").last
      if authority.start_with?("[")
        close = authority.index("]")
        close ? authority[0..close] : authority
      else
        authority.split(":", 2).first
      end
    end

    # Reject numeric host forms that URL parsers may interpret differently from
    # the SDK (octal, hexadecimal, shorthand, integer, and Unicode dots).
    def has_obfuscated_host_syntax(raw_url)
      raw_host = raw_authority_host(raw_url)
      return false unless raw_host
      return true if raw_host.match?(UNICODE_DOTS) || raw_host.include?("%")
      if raw_host.start_with?("[")
        inner = raw_host.delete_prefix("[").delete_suffix("]")
        return true if inner.include?("%") || inner.match?(UNICODE_DOTS)
        if inner.include?(".")
          embedded = inner.split(":").last
          return true unless parse_ipv4(embedded)
        end
        return false
      end
      value = raw_host.sub(/\.$/, "")
      return true if value.empty?
      parts = value.split(".", -1)
      return false unless parts.last.match?(NUMERIC_IPV4_PART)
      return true if parts.length != 4
      parts.any? { |part| !part.match?(CANONICAL_OCTET) || part.to_i > 255 }
    end

    def loopback_host?(host)
      value = host.to_s.downcase.delete("[]").sub(/\.$/, "")
      return false if value.empty? || value.include?(":") && !parse_ipv6(value)
      return false if !value.include?(":") && has_obfuscated_host_syntax("https://#{value}")
      return true if ["localhost", "127.0.0.1", "::1"].include?(value)
      ip = ip_value(value)
      return false unless ip
      value.include?(".") && !value.include?(":") ? (ip >> 24) == 127 : ip == 1
    end

    def ipv4_prohibited?(ip, allow_loopback: false)
      a = (ip >> 24) & 255
      b = (ip >> 16) & 255
      c = (ip >> 8) & 255
      return true if !allow_loopback && a == 127
      return true if a.zero? || a == 10 || a >= 224
      return true if a == 169 && b == 254
      return true if a == 100 && b.between?(64, 127)
      return true if a == 172 && b.between?(16, 31) || a == 192 && b == 168
      return true if a == 192 && b.zero? && (c.zero? || c == 2)
      return true if a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
      return true if a == 203 && b.zero? && c == 113
      false
    end

    def prohibited_internal_host?(host)
      return true if host.nil? || host.to_s.empty? || host.include?("%")
      value = host.to_s.downcase.delete("[]").sub(/\.$/, "")
      return true if value.empty? || value.match?(UNICODE_DOTS)
      return true if ["metadata.google.internal", "metadata.internal", "instance-data"].include?(value)
      return true if !value.include?(":") && has_obfuscated_host_syntax("https://#{value}")
      ip = ip_value(value)
      return true if ip.nil? && (value.include?(":") || value.match?(/\A[0-9a-fx.]+\z/i))
      return false unless ip
      return ipv4_prohibited?(ip, allow_loopback: true) unless value.include?(":")
      return false if ip == 1 # IPv6 loopback is a development exemption.
      return true if ip.zero?
      if (ip >> 32) == 0xffff || (ip >> 32) == NAT64_PREFIX
        return ipv4_prohibited?(ip & 0xffffffff, allow_loopback: false)
      end
      return true if (ip >> 121) == 0x7e # fc00::/7 (ULA)
      return true if (0x3fa..0x3fb).cover?(ip >> 118) # link-local/site-local
      return true if (ip >> 120) == 0xff # multicast
      false
    end

    def secure_url?(uri)
      uri.absolute? && uri.hostname && (uri.scheme == "https" || uri.scheme == "http" && loopback_host?(uri.hostname))
    end

    def normalize_issuer(issuer)
      raise Errors::ConfigurationError, "issuer is required" unless issuer.is_a?(String) && !issuer.strip.empty?
      raise Errors::ConfigurationError, "issuer contains control characters" if issuer.match?(CONTROL_CHARACTERS)
      raise Errors::ConfigurationError, "issuer host is obfuscated" if has_obfuscated_host_syntax(issuer)
      uri = URI.parse(issuer)
      raise Errors::ConfigurationError, "issuer must be absolute" unless secure_url?(uri)
      raise Errors::ConfigurationError, "issuer contains credentials/query/fragment" if uri.userinfo || uri.query || uri.fragment
      raise Errors::ConfigurationError, "issuer host is prohibited" if prohibited_internal_host?(uri.hostname)
      "#{uri.scheme.downcase}://#{authority(uri)}#{uri.path.to_s.sub(%r{/+\z}, "")}"
    rescue Errors::Error
      raise
    rescue URI::InvalidURIError, ArgumentError => e
      raise Errors::ConfigurationError, "issuer is invalid: #{e.message}"
    end

    def default_port?(uri)
      (uri.scheme == "https" && uri.port == 443) || (uri.scheme == "http" && uri.port == 80)
    end

    def authority(uri)
      host = (uri.hostname || uri.host.to_s.delete_prefix("[").delete_suffix("]")).downcase
      host = "[#{host}]" if host.include?(":")
      "#{host}#{uri.port && !default_port?(uri) ? ":#{uri.port}" : ""}"
    end

    def origin(uri) = "#{uri.scheme.downcase}://#{authority(uri)}"

    def normalize_return_to(return_to, redirect_uri, additional_origins = [])
      return if return_to.nil?
      raise Errors::ConfigurationError, "returnTo must be a non-empty string" unless return_to.is_a?(String) && !return_to.strip.empty?
      raise Errors::ConfigurationError, "returnTo contains control characters" if return_to.match?(CONTROL_CHARACTERS)
      base = URI.parse(redirect_uri)
      target = URI.join(redirect_uri, return_to)
      raise Errors::ConfigurationError, "returnTo must use HTTPS or loopback HTTP" unless secure_url?(target)
      raise Errors::ConfigurationError, "returnTo contains credentials" if target.userinfo
      allowed = [origin(base)] + Array(additional_origins).map { |item| origin(URI.parse(item)) }
      raise Errors::ConfigurationError, "returnTo origin is not allowed" unless allowed.include?(origin(target))
      target.to_s
    rescue Errors::Error
      raise
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::ConfigurationError, "returnTo is invalid"
    end

    def assert_callback_url(callback, redirect_uri, additional_origins = [])
      raise Errors::CallbackError, "callback is required" unless callback.is_a?(String) && !callback.strip.empty?
      raise Errors::CallbackError, "callback contains control characters" if callback.match?(CONTROL_CHARACTERS)
      uri = URI.parse(callback)
      registered = URI.parse(redirect_uri)
      raise Errors::CallbackError, "callback must use HTTPS or loopback HTTP" unless secure_url?(uri)
      raise Errors::CallbackError, "callback contains credentials" if uri.userinfo
      allowed = [origin(registered)] + Array(additional_origins).map { |item| origin(URI.parse(item)) }
      raise Errors::CallbackError, "callback origin mismatch" unless allowed.include?(origin(uri))
      raise Errors::CallbackError, "callback path mismatch" unless normalized_path(uri) == normalized_path(registered)
      query = URI.decode_www_form(uri.query.to_s)
      counts = query.group_by(&:first).transform_values(&:length)
      raise Errors::CallbackError, "duplicate callback parameter" if counts.values.any? { |count| count > 1 }
      raise Errors::CallbackError, "injected redirect_uri" if counts.keys.any? { |key| key.downcase == "redirect_uri" }
      uri
    rescue Errors::Error
      raise
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::CallbackError, "callback is invalid"
    end

    def normalized_path(uri)
      value = uri.path.to_s.sub(%r{/+\z}, "")
      value.empty? ? "/" : value
    end

    def parse_callback(callback) = URI.decode_www_form(URI.parse(callback).query.to_s).to_h

    def callback_url_from_form_post(body, redirect_uri)
      raise Errors::CallbackError, "form_post body must be a string" unless body.is_a?(String)
      raise Errors::CallbackError, "form_post body is too large" if body.bytesize > 16 * 1024
      raise Errors::CallbackError, "form_post body contains control characters" if body.match?(CONTROL_CHARACTERS)
      incoming = URI.decode_www_form(body)
      raise Errors::CallbackError, "too many form_post fields" if incoming.length > 100
      raise Errors::CallbackError, "duplicate form_post parameter" unless incoming.map(&:first).uniq.length == incoming.length
      raise Errors::CallbackError, "unsafe form_post parameter" if incoming.any? { |key, _| key.downcase == "redirect_uri" }
      registered = URI.parse(redirect_uri)
      existing = URI.decode_www_form(registered.query.to_s)
      raise Errors::CallbackError, "form_post parameter collision" if (existing.map(&:first) & incoming.map(&:first)).any?
      "#{registered.scheme}://#{authority(registered)}#{registered.path}?#{URI.encode_www_form(existing + incoming)}"
    rescue Errors::Error
      raise
    rescue URI::InvalidURIError, ArgumentError
      raise Errors::CallbackError, "invalid form_post callback"
    end
  end
end
