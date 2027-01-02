# frozen_string_literal: true

module AceID
  module Introspection
    Result = Struct.new(
      :active, :sub, :scope, :iss, :token_type, :username, :client_id, :aud, :exp, :iat, :nbf,
      keyword_init: true
    )

    module_function

    def parse(payload, client_id:, now: Time.now.to_i)
      unless payload.is_a?(Hash) && (payload["active"] == true || payload["active"] == false)
        raise Errors::TokenError, "Introspection response requires a boolean active claim"
      end

      result = Result.new(active: payload["active"])
      %w[sub scope iss token_type username].each do |field|
        next unless payload.key?(field) && !payload[field].nil?
        unless payload[field].is_a?(String)
          raise Errors::TokenError, "Introspection #{field} must be a string"
        end
        result.public_send("#{field}=", payload[field])
      end

      if payload.key?("client_id")
        value = payload["client_id"]
        unless value.is_a?(String) && !value.empty? && value == client_id
          raise Errors::TokenError, "Introspection client_id must match this client"
        end
        result.client_id = value
      end

      if payload.key?("aud")
        value = payload["aud"]
        audiences = value.is_a?(String) ? [value] : value
        unless audiences.is_a?(Array) && !audiences.empty? &&
               audiences.all? { |item| item.is_a?(String) && !item.empty? } && audiences.include?(client_id)
          raise Errors::TokenError, "Introspection audience does not match this client"
        end
        result.aud = value
      end

      %w[exp iat nbf].each do |field|
        next unless payload.key?(field) && !payload[field].nil?
        value = payload[field]
        unless numeric_date?(value)
          raise Errors::TokenError, "Introspection #{field} must be a valid timestamp"
        end
        result.public_send("#{field}=", value)
      end

      if result.active && ((result.exp && result.exp <= now) || (result.nbf && result.nbf > now))
        result.active = false
      end
      result
    end

    def numeric_date?(value)
      value.is_a?(Numeric) && !value.is_a?(TrueClass) && !value.is_a?(FalseClass) && value.finite?
    rescue NoMethodError
      false
    end
  end
end
