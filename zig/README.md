# Ace ID SDK for Zig

Authorization Code flow with PKCE (S256), Pushed Authorization Requests,
optional DPoP proof-of-possession (RFC 9449), the device authorization
grant (RFC 8628), session persistence, single-flight refresh, sign-out
revocation, and a confidential server client — with the same validation
rules, error taxonomy, and SSRF hardening as the other Ace ID SDKs.

Version 0.2.9 requires Zig 0.15.1 or newer.

## Install

Add this package to your `build.zig.zon`:

```zig
.dependencies = .{
    .ace_id = .{
        .url = "https://github.com/tab-gl/aid-sdk/archive/refs/tags/zig/v0.2.9.tar.gz",
        .hash = "...",
    },
},
```

and import the module in `build.zig`:

```zig
const ace_id = b.dependency("ace_id", .{
    .target = target,
    .optimize = optimize,
}).module("ace_id");
exe.root_module.addImport("ace_id", ace_id);
```

## Browser-style client

```zig
const std = @import("std");
const ace = @import("ace_id");

pub fn main() !void {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var detail = ace.AidError.init(allocator);
    defer detail.deinit();

    var client = try ace.Client.init(allocator, .{
        .issuer = "https://identity.example.test",
        .client_id = "my-client",
        .redirect_uri = "https://app.example.com/auth/callback",
        .dpop = true, // opt-in DPoP proofs
    }, &detail);
    defer client.deinit();

    // 1. Build the authorization URL (PKCE verifier + transaction persisted).
    const url = try client.createAuthorizationRequest(&detail, .{});
    defer allocator.free(url);

    // 2. After the provider redirects back with ?code=…&state=…:
    const session = try client.handleCallback(&detail, callback_url);
    defer session.deinit(allocator);

    // 3. Refresh when needed; getValidAccessToken refreshes automatically.
    const access_token = try client.getValidAccessToken(&detail);
    defer allocator.free(access_token);
}
```

Sessions and authorization transactions are stored under
`<storage_key_prefix>:session` / `:transaction` (default prefix `aid`) in
the configured `Storage` (in-memory by default; `FileStorage` writes
`0600` files named by the SHA-256 of the key). When `storage_secret` is
16+ bytes, transactions are sealed with AES-256-GCM.

## Device authorization flow

```zig
const auth = try client.requestDeviceAuthorization(&detail);
defer auth.deinit(allocator);
// Show auth.user_code / auth.formatted_user_code to the person.
const session = try client.pollDeviceToken(&detail, &auth, .{});
defer session.deinit(allocator);
```

Polling emits `pending` / `slow_down` updates through
`device.PollOptions.on_update` and can be cancelled with
`client.cancelDeviceAuthorization()` from another thread.

## Server (confidential) client

```zig
var server = try ace.ServerClient.init(allocator, .{
    .issuer = "https://identity.example.test",
    .client_id = "my-server-client",
    .client_secret = secret_from_env,
}, &detail);
defer server.deinit();

const tokens = try server.exchangeCode(&detail, code, redirect_uri, verifier);
defer tokens.deinit(allocator);

const user = try server.verifyIDToken(&detail, tokens.id_token, nonce, true, 60, -1);
defer user.deinit(allocator);
```

## HTTP transport injection

All network access goes through `http.Transport`; the default
`StdTransport` wraps `std.http.Client` (redirects refused, response size
capped, retries with jitter). Inject a custom transport — or a fixed
`util.Env` clock/sleep/random source — for deterministic tests:

```zig
const transport = my_stub.transport();
var client = try ace.Client.init(allocator, .{
    .issuer = issuer, .client_id = id, .redirect_uri = cb,
    .transport = &transport,
    .env = &test_env,
}, &detail);
```

## Errors

Every fallible call returns the `Failure` error union and fills an
`AidError` out-parameter with one of the nine canonical categories
(`configuration`, `discovery`, `callback`, `token`, `authentication`,
`session`, `profile`, `network`, `storage`), a redacted message, an
optional OAuth error code, and a `retryable` flag. Messages are scrubbed
of tokens, secrets, and credentials before they reach the error.

## Development

```sh
zig build test         # unit + flow tests
zig build conformance  # shared vectors in ../conformance/oidc-vectors.json
```
