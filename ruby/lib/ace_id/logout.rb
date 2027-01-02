# frozen_string_literal: true

module AceID
  module Logout
    EVENT = "http://schemas.openid.net/event/backchannel-logout"

    module_function

    def validate_claims(payload, header = {})
      unless payload.is_a?(Hash) && header.is_a?(Hash)
        raise Errors::TokenError, "Logout token claims and header must be objects"
      end

      events = payload["events"]
      unless events.is_a?(Hash) && events[EVENT].is_a?(Hash)
        raise Errors::TokenError, "Logout token is missing back-channel logout events"
      end
      raise Errors::TokenError, "Logout token must not contain nonce" if payload.key?("nonce")

      has_subject = (payload["sub"].is_a?(String) && !payload["sub"].empty?) ||
                    (payload["sid"].is_a?(String) && !payload["sid"].empty?)
      raise Errors::TokenError, "Logout token requires sub or sid" unless has_subject
      unless payload["jti"].is_a?(String) && !payload["jti"].empty?
        raise Errors::TokenError, "Logout token requires jti"
      end
      unless numeric_date?(payload["iat"])
        raise Errors::TokenError, "Logout token requires numeric iat"
      end
      if payload.key?("exp") && !numeric_date?(payload["exp"])
        raise Errors::TokenError, "Logout token exp must be numeric"
      end
      unless [nil, "logout+jwt"].include?(header["typ"])
        raise Errors::TokenError, "Logout token has invalid typ header"
      end
      payload
    end

    def numeric_date?(value)
      value.is_a?(Numeric) && !value.is_a?(TrueClass) && !value.is_a?(FalseClass) && value.finite?
    rescue NoMethodError
      false
    end

    class ReplayCache
      def initialize(max_entries: 10_000)
        unless max_entries.is_a?(Integer) && max_entries.positive?
          raise ArgumentError, "max_entries must be positive"
        end
        @max_entries = max_entries
        @entries = {}
      end

      def check_and_record(token_id, now: Time.now.to_i)
        unless token_id.is_a?(String) && !token_id.empty?
          raise Errors::TokenError, "Logout token jti must be non-empty"
        end
        @entries = @entries.select { |_key, value| value > now - 86_400 }
        if @entries.key?(token_id)
          raise Errors::TokenError, "Back-channel logout token has already been processed"
        end
        if @entries.length >= @max_entries
          oldest = @entries.min_by { |_key, value| value }&.first
          @entries.delete(oldest) if oldest
        end
        @entries[token_id] = now
        true
      end
    end
  end
end
