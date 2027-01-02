# frozen_string_literal: true

require "json"
require "openssl"
require "securerandom"
require "fileutils"

module AceID
  module Storage
    class Memory
      def initialize = @values = {}
      def get(key) = @values[key]
      def set(key, value) = @values[key] = value
      def remove(key) = @values.delete(key)
    end

    class FileStorage
      def initialize(path) = @path = File.expand_path(path)
      def get(key) = read[key]
      def set(key, value)
        values = read
        values[key] = value
        write(values)
      end
      def remove(key)
        values = read
        return unless values.delete(key)
        write(values)
      end
      private
      def read
        return {} unless File.exist?(@path)
        JSON.parse(File.read(@path))
      rescue StandardError => e
        raise Errors::StorageError, "Could not read storage: #{e.class}"
      end
      def write(values)
        FileUtils.mkdir_p(File.dirname(@path))
        temporary = "#{@path}.tmp"
        File.write(temporary, JSON.generate(values))
        File.chmod(0o600, temporary)
        File.rename(temporary, @path)
      rescue StandardError => e
        raise Errors::StorageError, "Could not write storage: #{e.class}"
      end
    end

    class EncryptedFileStorage
      def initialize(backing, key)
        raise Errors::ConfigurationError, "Encrypted storage requires a 32-byte key" unless key.is_a?(String) && key.bytesize == 32
        @backing = backing
        @key = key.dup
      end
      def self.generate_key = SecureRandom.random_bytes(32)
      def get(key)
        raw = @backing.get("encrypted:#{key}")
        return unless raw
        version, nonce, ciphertext = raw.split(".", -1)
        raise Errors::StorageError, "Unsupported encrypted value" unless version == "v1"
        decoded = AceID::PKCE.base64url_decode(ciphertext)
        raise Errors::StorageError, "Invalid encrypted value" if decoded.bytesize < 16
        cipher = OpenSSL::Cipher.new("aes-256-gcm")
        cipher.decrypt
        cipher.key = @key
        cipher.iv = AceID::PKCE.base64url_decode(nonce)
        cipher.auth_data = "ace-id-storage:v1:#{key}"
        cipher.auth_tag = decoded.byteslice(-16, 16)
        plaintext = cipher.update(decoded.byteslice(0, decoded.bytesize - 16)) + cipher.final
        plaintext.force_encoding(Encoding::UTF_8)
      rescue Errors::Error
        raise
      rescue StandardError
        raise Errors::StorageError, "Encrypted storage value could not be authenticated"
      end
      def set(key, value)
        iv = SecureRandom.random_bytes(12)
        cipher = OpenSSL::Cipher.new("aes-256-gcm")
        cipher.encrypt
        cipher.key = @key
        cipher.iv = iv
        cipher.auth_data = "ace-id-storage:v1:#{key}"
        encrypted = cipher.update(value) + cipher.final
        @backing.set("encrypted:#{key}", ["v1", AceID::PKCE.base64url(iv), AceID::PKCE.base64url(encrypted + cipher.auth_tag)].join("."))
      rescue Errors::Error
        raise
      rescue StandardError
        raise Errors::StorageError, "Could not encrypt storage value"
      end
      def remove(key) = @backing.remove("encrypted:#{key}")
    end

    class Keychain
      def initialize(adapter)
        raise Errors::ConfigurationError, "keychain adapter is required" unless adapter
        @adapter = adapter
      end
      def get(key) = @adapter.get(key)
      def set(key, value) = @adapter.set(key, value)
      def remove(key) = @adapter.remove(key)
    end
  end
end
