# frozen_string_literal: true

require_relative "lib/ace_id/version"

Gem::Specification.new do |spec|
  spec.name = "ace-id"
  spec.version = AceID::VERSION
  spec.authors = ["Ace ID contributors"]
  spec.summary = "OpenID Connect client for Ruby and Rails"
  spec.description = "PKCE, OIDC discovery, JWT/JWKS, DPoP, secure storage and server clients for Ruby."
  spec.homepage = "https://github.com/tab-gl/aid-sdk"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2"
  spec.files = Dir["lib/**/*.rb", "README.md", "LICENSE"]
  spec.require_paths = ["lib"]
  spec.metadata["source_code_uri"] = "https://github.com/tab-gl/aid-sdk"
  spec.metadata["homepage_uri"] = spec.homepage
end
