# frozen_string_literal: true

require "uri"
require "time"

module AceID
  module Http
    Response = Struct.new(:status, :headers, :body, keyword_init: true) do
      def text = body.to_s
      def json = JSON.parse(text)
      def header(name)
        headers&.find { |key, _value| key.downcase == name.downcase }&.last
      end
    end

    Request = Struct.new(:method, :url, :headers, :body, :timeout, keyword_init: true)

    class NetHttpTransport
      def initialize(max_bytes: 1_048_576)
        @max_bytes = max_bytes
      end

      def call(request)
        require "net/http"
        uri = URI.parse(request.url)
        http = Net::HTTP.new(uri.hostname, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER if http.use_ssl?
        http.open_timeout = request.timeout || 10
        http.read_timeout = request.timeout || 10
        request_class = Net::HTTP.const_get(request.method.to_s.capitalize)
        req = request_class.new(uri.request_uri)
        (request.headers || {}).each { |key, value| req[key] = value }
        req.body = request.body if request.body && !request.body.empty?
        response = http.request(req)
        if response.body.to_s.bytesize > @max_bytes
          raise Errors::NetworkError, "Response exceeds byte limit"
        end
        Response.new(
          status: response.code.to_i,
          headers: response.to_hash.transform_values { |value| value.join(", ") },
          body: response.body.to_s.b
        )
      rescue Errors::Error
        raise
      rescue StandardError => e
        raise Errors::NetworkError, "HTTP request failed: #{e.class}"
      end
    end

    module_function

    def form(parameters)
      URI.encode_www_form(parameters)
    end

    def is_retryable_status(status)
      return false unless status.is_a?(Integer)
      [408, 425, 429].include?(status) ||
        (status.between?(500, 599) && ![501, 505].include?(status))
    end

    def parse_retry_after_ms(raw, now_ms: (Time.now.to_f * 1000).to_i)
      return if raw.nil?
      trimmed = raw.to_s.strip
      return if trimmed.empty?
      if trimmed.match?(/\A\d+(?:\.\d+)?\z/)
        seconds = Float(trimmed)
        return (seconds * 1000).round if seconds.finite? && seconds >= 0
        return
      end
      return unless trimmed.match?(/[A-Za-z]/)
      delta = (Time.httpdate(trimmed).to_f * 1000) - now_ms
      delta.positive? ? delta.round : 0
    rescue ArgumentError, RangeError, TypeError
      nil
    end
  end
end
