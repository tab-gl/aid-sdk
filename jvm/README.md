# Ace ID JVM SDK

Java 17+ OpenID Connect client for server applications. The package is
`cc.acebase.aceid`; the Maven coordinates are `cc.ace-base:ace-id-jvm`.

Current coordinated SDK version: 0.2.9.

```java
AceIdClient client = AceIdClient.newBuilder()
    .issuer("https://identity.example.com")
    .clientId("public-client")
    .redirectUri("https://app.example.com/callback")
    .build();

String authorizationUrl = client.signIn();
AceIdSession session = client.handleCallback(callbackUrl);
```

The implementation uses only JDK APIs at runtime: `java.net.http`,
`java.security`, and injectable storage/HTTP boundaries. It includes PKCE
S256, discovery and endpoint validation, JWT/JWKS verification, authorization
code and refresh flows, PAR, device authorization, DPoP proofs and nonce
retry, opt-in encrypted DPoP key persistence, private_key_jwt, introspection,
back-channel logout, authorized requests, and versioned session export/import.

## Build and test

With JDK 17 and Gradle 8.x:

```sh
cd jvm
gradle check
gradle publishToMavenLocal
```

`check` runs `ProtocolTest`, a dependency-free mock-provider harness covering
callback verification, token hashes, session export/import, form-post,
silent sign-in errors, DPoP nonce retry/persistence, and client assertions.
The test sources use a `main` method so no test framework download is needed.

## Security notes

`PinnedHttpTransport` resolves and validates all addresses before connecting
to the selected address while preserving TLS SNI and the HTTP Host header.
Use it when DNS-rebinding resistance is required. `FileStorage` writes a
owner-only file; use `EncryptedFileStorage` or a platform keychain adapter when
tokens must be sealed at rest. DPoP private keys are ephemeral unless
`dpopKeyPersistence` is explicitly configured.

This directory is a new SDK implementation, not a claim that every existing
SDK feature or shared conformance vector has already been ported. Keep the
parity report and release checklist aligned as coverage is expanded.
