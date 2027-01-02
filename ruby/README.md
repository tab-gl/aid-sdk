# Ace ID for Ruby

`ace-id` is a Ruby 3.2+ OpenID Connect SDK for Ruby and Rails applications.
It uses Ruby stdlib OpenSSL, JSON, URI and an injectable HTTP transport; the
optional native transport uses `net/http` with TLS peer verification.

Current coordinated SDK version: 0.2.9.

```ruby
require "ace_id"

client = AceID::Client.new(
  issuer: "https://identity.example.com",
  client_id: "public-client",
  redirect_uri: "https://app.example.com/callback",
)
url = client.sign_in
session = client.handle_callback(request_uri: callback_url)
```

The gem includes PKCE S256, discovery and SSRF checks, JWT/JWKS verification,
authorization-code and refresh flows, PAR, device authorization, DPoP with
nonce retry and opt-in encrypted key persistence, private_key_jwt,
introspection, back-channel logout, authorized requests, and versioned
session export/import. `AceID::ServerClient` supports HTTP Basic and
`private_key_jwt` confidential authentication.

## Test

```sh
cd ruby
ruby -Ilib test/protocol_test.rb
```

The tests use an injectable mock provider and do not require network access.
The source can also be loaded by the Ruby 3.3 WASM runtime used in constrained
environments; `net/http` is loaded lazily only for real network calls.

This is a new SDK implementation. Continue expanding the shared conformance
runner and parity report before declaring full feature parity or publishing a
stable release.
