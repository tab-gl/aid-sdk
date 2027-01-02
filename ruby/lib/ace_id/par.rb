# frozen_string_literal: true

module AceID
  module Par
    MAX_RETRY_DELAY_MS = 2_000

    module_function

    def request(config, endpoint:, authorization_endpoint:, parameters:, headers: {}, perform: nil, sleeper: nil)
      form = parameters.merge("client_id" => config.client_id)
      request_headers = {
        "Content-Type" => "application/x-www-form-urlencoded",
        "Accept" => "application/json"
      }.merge(headers)
      request = Http::Request.new(
        method: "POST",
        url: endpoint,
        headers: request_headers,
        body: Http.form(form),
        timeout: config.request_timeout
      )
      send_request = perform || ->(value) { config.transport.call(value) }
      response = send_request.call(request)
      retry_after = Http.parse_retry_after_ms(response.header("Retry-After"))
      if [429, 503].include?(response.status) && !retry_after.nil?
        delay_ms = [retry_after, MAX_RETRY_DELAY_MS].min
        (sleeper || ->(seconds) { Kernel.sleep(seconds) }).call(delay_ms / 1000.0)
        response = send_request.call(request)
      end

      unless (200...300).cover?(response.status)
        raise Errors::TokenError, "Pushed authorization request failed: HTTP #{response.status}"
      end
      payload = response.json
      raise Errors::TokenError, "PAR response must be a JSON object" unless payload.is_a?(Hash)
      request_uri = payload["request_uri"]
      unless request_uri.is_a?(String) && !request_uri.empty?
        raise Errors::TokenError, "PAR response is missing request_uri"
      end

      uri = URI.parse(authorization_endpoint)
      query = URI.decode_www_form(uri.query.to_s).reject do |key, _value|
        ["client_id", "request_uri"].include?(key)
      end
      query << ["client_id", config.client_id] << ["request_uri", request_uri]
      "#{uri.scheme}://#{Redirect.authority(uri)}#{uri.path}?#{URI.encode_www_form(query)}"
    rescue Errors::Error
      raise
    rescue URI::InvalidURIError
      raise Errors::ConfigurationError, "Invalid authorization endpoint"
    rescue JSON::ParserError, TypeError => e
      raise Errors::TokenError, "Invalid PAR response: #{e.class}"
    end
  end
end
