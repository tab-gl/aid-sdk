# Ace ID KMP SDK

Kotlin Multiplatform source layout for the Ace ID OpenID Connect client. The
current verified target is JVM 17; shared protocol code lives in
`shared/src/commonMain`, and the JVM platform adapter lives in
`jvm/src/jvmMain`.

Current coordinated SDK version: 0.2.9.

The shared layer includes authorization-code and PAR flows, PKCE, callback and
form-post validation, JWT/JWKS verification, token hashes, confidential client
assertions, DPoP proofs and nonce retry, introspection, device flow, logout,
back-channel logout replay protection, versioned session export/import,
injectable HTTP/storage/event boundaries, cancellation, and AES-GCM encrypted
storage. The JVM adapter uses JDK 17 networking and cryptography and includes
authenticated DPoP-key persistence.

## Verified locally

The dependency-free executable harness can be compiled with a Kotlin 2.5
compiler and JDK 17. It covers callback/session round trips, tamper rejection,
form-post and silent errors, RFC 7636 PKCE, DPoP nonce retry and persistence,
RSA client assertions, EC JWT verification, and encrypted storage.

```sh
# With Gradle and the Kotlin plugin available:
cd kmp
gradle check
```

The Gradle build currently declares the JVM target. Apple and JavaScript
`actual` adapters, their platform secure-storage/browser integrations, and
native test execution are not yet implemented or verified. Do not interpret the
JVM harness as proof of Apple/JS runtime support or complete roadmap parity.
