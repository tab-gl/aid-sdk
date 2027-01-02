# frozen_string_literal: true

require "json"
require "uri"
require "base64"
require "openssl"
require "securerandom"

require_relative "ace_id/version"
require_relative "ace_id/errors"
require_relative "ace_id/pkce"
require_relative "ace_id/http"
require_relative "ace_id/storage"
require_relative "ace_id/redirect"
require_relative "ace_id/jwt"
require_relative "ace_id/dpop"
require_relative "ace_id/client_assertion"
require_relative "ace_id/models"
require_relative "ace_id/session_export"
require_relative "ace_id/introspection"
require_relative "ace_id/logout"
require_relative "ace_id/par"
require_relative "ace_id/client"
require_relative "ace_id/server_client"

module AceID
  class EventBus
    def initialize = @listeners = Hash.new { |hash, key| hash[key] = [] }
    def on(event, &listener)
      @listeners[event] << listener
      -> { @listeners[event].delete(listener) }
    end
    def emit(event, payload = {})
      @listeners[event].each { |listener| listener.call(payload) }
    end
  end

  class Cancellation
    def initialize = @cancelled = false
    def cancel = @cancelled = true
    def cancelled? = @cancelled
  end
end
