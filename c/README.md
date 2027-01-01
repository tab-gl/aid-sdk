# Ace ID C SDK

C11 client for Ace ID (OpenID Connect authorization code flow with PKCE),
with feature parity across the Ace ID SDK family: pushed authorization
requests (PAR), the device authorization grant, opt-in DPoP (RFC 9449)
sender-constrained tokens, proactive token refresh, session import, and
sign-out revocation.

## Build

```sh
make                # static library build/libaceid.a
make AID_WITH_CURL=1  # also build the libcurl transport (needs libcurl)
make test           # crypto + SDK test suites
make conformance    # shared conformance vectors (../conformance)
```

The core library needs only a C11 compiler and POSIX threads; all
cryptography (SHA-2, HMAC, ECDSA P-256/P-384/P-521, RSA PKCS#1/PSS,
Ed25519, AES-256-GCM) is implemented in-tree under `src/`.

## HTTP transport

HTTP is performed through the injectable `AidHttpTransport` interface
declared in `include/ace_id.h`. When built with `AID_WITH_CURL=1`, the
default transport uses libcurl with the same SSRF policy as the other
SDKs: hostnames are resolved once, every resolved address is validated
(private/link-local/metadata addresses are rejected), and the connection
is pinned to the validated address (`CURLOPT_CONNECT_TO`) so DNS cannot
rebind between validation and connect. Redirects are never followed.

When no transport is available, supplying one is required:

```c
AidHttpTransport transport = { .perform = my_perform, .ctx = NULL };
AidConfig cfg = {0};
cfg.issuer = "https://id.example.com";
cfg.client_id = "my-client";
cfg.redirect_uri = "https://app.example.com/callback";
cfg.transport = &transport;
AidError err; aid_error_init(&err);
AidClient *client = aid_client_new(&cfg, &err);
```

## Deterministic testing

`AidEnv` injects the clock, sleep, and randomness sources. Tests pin them
to scripted values to make flows fully deterministic (see
`tests/sdk_test.c`).

## Layout

- `include/ace_id.h` — public API
- `src/` — implementation (crypto primitives included)
- `tests/crypto_test.c` — primitive vectors (NIST/RFC)
- `tests/sdk_test.c` — scripted-transport flow tests + conformance runner
