/// Runs the shared cross-language vectors, one test per vector.
library;

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

typedef Vector = Map<String, Object?>;

List<Vector> cases(Object? section) => (section! as List).cast<Vector>();

List<String> strings(Object? value) => (value! as List).cast<String>();

/// Check a vector that is either valid, with an expected result, or rejected.
void expectOutcome(Vector vector, Object? Function() run) {
  if (vector['valid']! as bool) {
    expect(run(), vector['expected']);
  } else {
    expect(run, throwsA(isA<AidError>()));
  }
}

void main() {
  final vectors = readJson('conformance/oidc-vectors.json');

  void section(String name, void Function(Vector vector) check,
      {Object? data, String key = 'id'}) {
    group(name, () {
      for (final vector in cases(data ?? vectors[name])) {
        test('${vector[key]}', () => check(vector));
      }
    });
  }

  section('pkce_s256', (vector) {
    expect(createCodeChallenge(vector['verifier']! as String),
        vector['expectedChallenge']);
  });

  section('issuer_normalization', (vector) {
    expectOutcome(vector, () => normalizeIssuer(vector['input']! as String));
  });

  section('signing_algorithms', (vector) {
    final allowed = vector['allowed'];
    expectOutcome(
      vector,
      () => resolveSigningAlgorithms(
          vector['advertised'], allowed == null ? null : strings(allowed)),
    );
  });

  section('return_to_validation', (vector) {
    expectOutcome(
      vector,
      () => normalizeReturnTo(
        vector['returnTo'] as String?,
        vector['redirectUri']! as String,
        strings(vector['additionalOrigins']),
      ),
    );
  });

  section('callback_url_validation', (vector) {
    void run() => assertCallbackUrl(
          vector['callbackUrl']! as String,
          vector['redirectUri']! as String,
          additionalOrigins: strings(vector['additionalOrigins']),
        );
    expect(run,
        vector['valid']! as bool ? returnsNormally : throwsA(isA<AidError>()));
  });

  final claims = vectors['id_token_claims']! as Vector;
  section('id_token_claims', data: claims['cases'], (vector) {
    const now = 1750000000;
    const offsets = {
      'expOffset': 'exp',
      'iatOffset': 'iat',
      'nbfOffset': 'nbf',
      'authTimeOffset': 'auth_time',
    };
    final payload = {
      for (final MapEntry(:key, :value)
          in (vector['claims']! as Vector).entries)
        offsets[key] ?? key:
            offsets.containsKey(key) ? now + (value! as num) : value,
    };
    void run() => validateVerifiedIdTokenClaims(
          payload,
          issuer: claims['issuer']! as String,
          audience: claims['audience']! as String,
          nonce: vector['nonce'] as String?,
          nonceRequired: vector['nonceRequired'] as bool? ?? true,
          clockToleranceSeconds: claims['clockToleranceSeconds']! as int,
          maxAgeSeconds: vector['maxAgeSeconds'] as int?,
          now: now,
        );
    expect(run,
        vector['valid']! as bool ? returnsNormally : throwsA(isA<AidError>()));
  });

  section('retryable_http_status', key: 'status', (vector) {
    expect(isRetryableStatus(vector['status']! as int), vector['retryable']);
  });

  final redaction = vectors['redaction']! as Vector;
  final sampleJwt = redaction['sampleJwt']! as String;

  section('error_categories', key: 'code', (vector) {
    final code = AidErrorCode.values
        .firstWhere((candidate) => candidate.value == vector['code']);
    final error = AidError(code, 'failed for $sampleJwt');
    expect(error.category.value, vector['category']);
    expect(aidErrorCategory(error), vector['category']);
    expect('$error', isNot(contains(sampleJwt)));
  });

  test('redaction', () {
    final keys = strings(redaction['sensitiveKeys']);
    final redacted = redact({
      'safe': 'visible',
      'embedded': 'token=$sampleJwt',
      for (final key in keys) key: 'super-secret-value',
    })! as Vector;
    expect(redacted['safe'], 'visible');
    expect(redacted['embedded'], isNot(contains(sampleJwt)));
    for (final key in keys) {
      expect(redacted[key], '[redacted]', reason: key);
    }
    expect(redact(sampleJwt), '[redacted-token]');
    expect(redact('Authorization: Bearer supersecretvalue123'),
        isNot(contains('supersecretvalue123')));
    final url = redactUrl(redaction['sensitiveUrl']! as String);
    for (final forbidden in strings(redaction['forbiddenSubstrings'])) {
      expect(url, isNot(contains(forbidden)));
    }
  });

  section('session_refresh_policy', (vector) {
    const now = 1750000000000;
    final expiresIn = vector['expiresInMsFromNow'] as int?;
    final tokens = AidTokens(
      accessToken: 'tok',
      expiresAt: expiresIn == null ? null : now + expiresIn,
      obtainedAt: now - (vector['obtainedMsAgo']! as int),
    );
    expect(
      shouldRefreshToken(
        tokens,
        leewaySeconds: vector['leewaySeconds']! as int,
        unknownExpiryRefreshIntervalMs: vector['unknownIntervalMs']! as int,
        nowMs: now,
      ),
      vector['expectedShouldRefresh'],
    );
  });

  final retryAfter = vectors['retry_after_parsing']! as Vector;
  section('retry_after_parsing', data: retryAfter['cases'], (vector) {
    expect(
      parseRetryAfterMs(vector['header'] as String?,
          nowMs: retryAfter['referenceNowMs']! as int),
      vector['expectedMs'],
    );
  });

  section('dns_rebinding_validation', (vector) {
    void run() => validateResolvedHostAddresses(
        vector['hostname']! as String, strings(vector['addresses']));
    expect(run,
        vector['valid']! as bool ? returnsNormally : throwsA(isA<AidError>()));
  });
}
