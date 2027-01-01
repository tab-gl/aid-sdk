/// Runs the shared cross-language vectors, one test per vector.
library;

import 'dart:convert';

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

  final deviceFlow = vectors['device_flow']! as Vector;
  const deviceNowMs = 1750000000000;

  section('device request parse', data: deviceFlow['request_parse'],
      (vector) {
    final payload =
        (vector['payload']! as Map).cast<String, Object?>();
    final valid = vector['expectedValid'] as bool? ?? true;
    if (!valid) {
      expect(() => parseDeviceAuthorization(payload, nowMs: deviceNowMs),
          throwsA(isA<AidTokenError>()));
      return;
    }
    final expected = vector['expected']! as Vector;
    final auth = parseDeviceAuthorization(payload, nowMs: deviceNowMs);
    expect(auth.userCode, expected['userCode']);
    expect(auth.formattedUserCode, expected['formattedUserCode']);
    if (expected.containsKey('verificationUri')) {
      expect(auth.verificationUri, expected['verificationUri']);
    }
    if (expected.containsKey('verificationUriComplete')) {
      expect(auth.verificationUriComplete, expected['verificationUriComplete']);
    }
    expect(auth.expiresInSeconds, expected['expiresIn']);
    expect(auth.intervalSeconds, expected['intervalSeconds']);
    expect(auth.expiresAt,
        deviceNowMs + (expected['expiresIn']! as int) * 1000);
    expect(auth.deviceCode, payload['device_code']);
  });

  section('device user code formatting',
      data: deviceFlow['user_code_formatting'], (vector) {
    expect(formatUserCode(vector['input']! as String), vector['expected']);
  });

  section('device poll sequence', data: deviceFlow['poll_sequence'],
      (vector) {
    var interval = 5.0;
    for (final step in cases(vector['steps'])) {
      final body = (step['body']! as Map).cast<String, Object?>();
      switch (step['expectedState']) {
        case 'Pending':
          expect(deviceErrorFromPayload(body), 'authorization_pending');
        case 'SlowDown':
          interval += 5;
          expect(deviceErrorFromPayload(body), 'slow_down');
          expect(step['delaySeconds'], interval);
          expect(AidDevicePollStatus.slowDown.value, 'SlowDown');
        case 'ApprovedOnPhone':
          expect(step['httpStatus'], 200);
          final tokens = normalizeTokenResponse(body, nowMs: deviceNowMs);
          expect(tokens.accessToken, 'device-access-token');
        default:
          fail('unknown expectedState ${step['expectedState']}');
      }
    }
  });

  section('device terminal errors', data: deviceFlow['terminal_errors'],
      (vector) {
    expect(vector['httpStatus'], 400);
    final error = AidTokenError('device flow failed',
        oauthError: vector['error']! as String);
    expect(error.oauthError, vector['error']);
    expect(error.code, AidErrorCode.token);
    expect(error.category, AidErrorCategory.token);
    expect(error.retryable, vector['retryable']);
    expect(deviceErrorFromPayload({'error': vector['error']}),
        vector['error']);
  });

  section('device id token audience', data: deviceFlow['id_token_audience'],
      (vector) {
    const now = 1750000000;
    final payload = <String, Object?>{
      'iss': claims['issuer'],
      'sub': 'user-1',
      'aud': vector['aud'],
      'exp': now + 600,
      'iat': now - 10,
    };
    void run() => validateVerifiedIdTokenClaims(
          payload,
          issuer: claims['issuer']! as String,
          audience: vector['clientId']! as String,
          nonce: null,
          nonceRequired: false,
          clockToleranceSeconds: claims['clockToleranceSeconds']! as int,
          now: now,
        );
    expect(
        run,
        vector['expectedValid']! as bool
            ? returnsNormally
            : throwsA(isA<AidError>()));
  });

  test('device dpop proof shape', () {
    final shape = deviceFlow['dpop_proof_shape']! as Vector;
    final keyPair = createDpopKeyPair();
    final proof = keyPair.createDpopProof(
        shape['htm']! as String, shape['htu']! as String,
        nowMs: deviceNowMs);
    final parts = proof.split('.');
    expect(parts.length, 3);
    Map<String, Object?> decode(String segment) =>
        (jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(segment))))
                as Map)
            .cast<String, Object?>();
    final header = decode(parts[0]);
    expect(header['typ'], shape['typ']);
    expect(header['alg'], shape['alg']);
    for (final field in strings(shape['headerFields'])) {
      expect(header.containsKey(field), isTrue, reason: field);
    }
    for (final field in strings(shape['forbiddenHeaderFields'])) {
      expect(header.containsKey(field), isFalse, reason: field);
    }
    final jwk = (header['jwk']! as Map).cast<String, Object?>();
    for (final field in strings(shape['jwkFields'])) {
      expect(jwk.containsKey(field), isTrue, reason: field);
    }
    expect(jwk['crv'], shape['jwkCrv']);
    expect(jwk.containsKey('d'), isFalse);
    expect(jwkThumbprint(jwk), keyPair.thumbprint);
    final payload = decode(parts[1]);
    for (final field in strings(shape['payloadFields'])) {
      expect(payload.containsKey(field), isTrue, reason: field);
    }
    expect(payload['htm'], shape['htm']);
    expect(payload['htu'], shape['htu']);
    expect(payload['iat'], deviceNowMs ~/ 1000);
    expect((payload['jti']! as String).isNotEmpty, isTrue);
  });
}
