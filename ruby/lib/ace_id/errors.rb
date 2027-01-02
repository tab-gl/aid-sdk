# frozen_string_literal: true

module AceID
  module Errors
    class Error < StandardError
      attr_reader :code, :details
      def initialize(message = nil, code: "ACE_ID_ERROR", details: {})
        super(message)
        @code = code
        @details = details
      end
    end
    class ConfigurationError < Error
      def initialize(message = nil, details: {}) = super(message, code: "CONFIGURATION_ERROR", details: details)
    end
    class AuthenticationError < Error
      def initialize(message = nil, details: {}) = super(message, code: "AUTHENTICATION_ERROR", details: details)
    end
    class CallbackError < Error
      def initialize(message = nil, details: {}) = super(message, code: "CALLBACK_ERROR", details: details)
    end
    class TokenError < Error
      def initialize(message = nil, details: {}) = super(message, code: "TOKEN_ERROR", details: details)
    end
    class DiscoveryError < Error
      def initialize(message = nil, details: {}) = super(message, code: "DISCOVERY_ERROR", details: details)
    end
    class NetworkError < Error
      def initialize(message = nil, details: {}) = super(message, code: "NETWORK_ERROR", details: details)
    end
    class StorageError < Error
      def initialize(message = nil, details: {}) = super(message, code: "STORAGE_ERROR", details: details)
    end
    class SessionError < Error
      def initialize(message = nil, details: {}) = super(message, code: "SESSION_ERROR", details: details)
    end
  end
end
