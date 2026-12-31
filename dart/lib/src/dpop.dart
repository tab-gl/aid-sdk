/// RFC 9449 DPoP proofs: sender-constrained access tokens.
///
/// Opt-in only (`dpop: true` in the configuration). The proof is an ES256 JWS
/// signed with an in-memory EC P-256 key pair: public JWK in the header, no
/// `kid`, no private material. A key is generated per client instance and never
/// persisted, so a bound token only works with proofs from the process that
/// obtained it — the same trade-off the other Ace ID SDKs make.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/api.dart' show PrivateKeyParameter;
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/api.dart'
    show ECPrivateKey, ECSignature;
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/macs/hmac.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';

import 'errors.dart';
import 'internal/encoding.dart';
import 'pkce.dart';

/// The proof's `typ` header value (RFC 9449 section 4.2).
const dpopTyp = 'dpop+jwt';

/// An ephemeral EC P-256 key pair that mints DPoP proofs.
final class AidDpopKeyPair {
  AidDpopKeyPair._(this._privateKey, this._publicJwk);

  final ECPrivateKey _privateKey;
  final Map<String, Object?> _publicJwk;

  /// The public JWK placed in every proof header. Never contains private
  /// material.
  Map<String, Object?> get publicJwk => _publicJwk;

  /// The RFC 7636 JWK thumbprint of the public key.
  String get thumbprint => jwkThumbprint(_publicJwk);

  /// Mint a proof for [method] (uppercased here) on [url], optionally binding
  /// it to [accessToken] through the `ath` claim. [nowMs] is epoch
  /// milliseconds, the current time by default.
  String createDpopProof(
    String method,
    String url, {
    String? accessToken,
    int? nowMs,
  }) {
    final header = <String, Object?>{
      'typ': dpopTyp,
      'alg': 'ES256',
      'jwk': _publicJwk,
    };
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final payload = <String, Object?>{
      'htm': method.toUpperCase(),
      'htu': url,
      'iat': now ~/ 1000,
      'jti': randomString(16),
      if (accessToken != null && accessToken.isNotEmpty)
        'ath': base64UrlEncode(
            SHA256Digest().process(Uint8List.fromList(ascii.encode(accessToken)))),
    };
    final signingInput =
        '${base64UrlEncode(utf8.encode(jsonEncode(header)))}.'
        '${base64UrlEncode(utf8.encode(jsonEncode(payload)))}';
    final signature = _sign(signingInput);
    return '$signingInput.${base64UrlEncode(signature)}';
  }

  // RFC 6979 deterministic signing: the HMAC-DRBG k calculator needs no
  // entropy source, whereas the default random-k path constructs an unseeded
  // SecureRandom, which throws without a registered entropy source.
  ECDSASigner get _signer =>
      ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
        ..init(true, PrivateKeyParameter<ECPrivateKey>(_privateKey));

  Uint8List _sign(String signingInput) {
    final signature = _signer.generateSignature(
        Uint8List.fromList(ascii.encode(signingInput)));
    final ecSignature = signature as ECSignature;
    return Uint8List.fromList([
      ..._fixed(ecSignature.r, 32),
      ..._fixed(ecSignature.s, 32),
    ]);
  }
}

/// Create a fresh in-memory key pair. Throws [AidTokenError] on failure.
AidDpopKeyPair createDpopKeyPair() {
  try {
    final domain = ECCurve_secp256r1();
    BigInt scalar;
    do {
      scalar = _unsigned(randomBytes(32));
    } while (scalar <= BigInt.zero || scalar >= domain.n);
    final point = domain.G * scalar;
    final x = point?.x?.toBigInteger();
    final y = point?.y?.toBigInteger();
    if (x == null || y == null) {
      throw StateError('EC point has no affine coordinates');
    }
    final privateKey = ECPrivateKey(scalar, domain);
    return AidDpopKeyPair._(privateKey, {
      'kty': 'EC',
      'crv': 'P-256',
      'x': base64UrlEncode(_fixed(x, 32)),
      'y': base64UrlEncode(_fixed(y, 32)),
    });
  } catch (error) {
    throw AidTokenError('Failed to create a DPoP key pair', cause: error);
  }
}

/// The RFC 7636 thumbprint of an EC JWK: SHA-256 over the required members in
/// lexicographic order, base64url encoded.
String jwkThumbprint(Map<String, Object?> jwk) {
  final canonical = <String, Object?>{
    'crv': jwk['crv'],
    'kty': jwk['kty'],
    'x': jwk['x'],
    'y': jwk['y'],
  };
  final digest = SHA256Digest()
      .process(Uint8List.fromList(utf8.encode(jsonEncode(canonical))));
  return base64UrlEncode(digest);
}

Uint8List _fixed(BigInt value, int length) => Uint8List.fromList([
      for (var i = length - 1; i >= 0; i--)
        ((value >> (8 * i)) & BigInt.from(0xff)).toInt(),
    ]);

BigInt _unsigned(List<int> bytes) => bytes.fold<BigInt>(
      BigInt.zero,
      (acc, byte) => (acc << 8) + BigInt.from(byte),
    );
