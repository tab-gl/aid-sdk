# frozen_string_literal: true

require "json"

module AceID
  module SessionExport
    FORMAT = "ace-id-session"
    VERSION = 1
    MAX_BYTES = 1024 * 1024

    module_function

    def assert_tenant!(session, issuer, client_id)
      unless session.issuer == issuer && session.client_id == client_id
        raise Errors::SessionError, "Exported session belongs to a different issuer or client"
      end
      session
    end

    def serialize(session)
      unless session.is_a?(Session)
        raise Errors::SessionError, "export_session requires a Session"
      end
      JSON.generate({ "format" => FORMAT, "version" => VERSION, "session" => session.to_h })
    end

    def parse(raw)
      unless raw.is_a?(String) && !raw.empty? && raw.bytesize <= MAX_BYTES
        raise Errors::SessionError, "Exported session is empty or exceeds the accepted size limit"
      end

      value = JSON.parse(raw)
      raise Errors::SessionError, "Exported session must be a JSON object" unless value.is_a?(Hash)
      unless value["format"] == FORMAT && value["version"] == VERSION
        raise Errors::SessionError, "Exported session has an unsupported format or version"
      end

      data = value["session"]
      unless data.is_a?(Hash) && data["user"].is_a?(Hash) && data["tokens"].is_a?(Hash)
        raise Errors::SessionError, "Exported session is missing its session payload"
      end
      user = data["user"]
      tokens = data["tokens"]
      unless user["sub"].is_a?(String) && !user["sub"].empty?
        raise Errors::SessionError, "Exported session has an invalid user payload"
      end
      unless tokens["accessToken"].is_a?(String) && !tokens["accessToken"].empty? &&
             tokens["tokenType"].is_a?(String) && !tokens["tokenType"].empty?
        raise Errors::SessionError, "Exported session is missing required token fields"
      end
      %w[issuer clientId nonce sid].each do |field|
        if data.key?(field) && (!data[field].is_a?(String) || data[field].empty?)
          raise Errors::SessionError, "Exported session #{field} must be a non-empty string"
        end
      end

      Session.from_h(data)
    rescue Errors::SessionError
      raise
    rescue StandardError => e
      raise Errors::SessionError, "Exported session payload is invalid: #{e.class}"
    end
  end
end
