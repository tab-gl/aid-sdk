import 'dart:typed_data';

import 'package:cryptography/cryptography.dart'
    show KeyPairType, Signature, SimplePublicKey;
import 'package:cryptography/dart.dart' show DartEd25519;
import 'package:pointycastle/api.dart'
    show
        Digest,
        ParametersWithSaltConfiguration,
        PublicKeyParameter,
        SecureRandom;
import 'package:pointycastle/asymmetric/api.dart'
    show PSSSignature, RSAPublicKey, RSASignature;
import 'package:pointycastle/asymmetric/pkcs1.dart' show PKCS1Encoding;
import 'package:pointycastle/asymmetric/rsa.dart' show RSAEngine;
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/digests/sha384.dart';
import 'package:pointycastle/digests/sha512.dart';
import 'package:pointycastle/ecc/api.dart'
    show ECDomainParameters, ECPublicKey, ECSignature;
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:pointycastle/random/fortuna_random.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:pointycastle/signers/pss_signer.dart';
import 'package:pointycastle/signers/rsa_signer.dart';

import 'encoding.dart';

/// Bounds on RSA keys. RFC 7518 requires at least 2048 bits; the upper bounds
/// stop a hostile key set from making one verification take minutes.
const _minModulusBits = 2048;
const _maxModulusBits = 16384;
const _maxExponentBits = 33;

/// Verify one JWS signature against one JWK.
///
/// Throws when the key is malformed. pointycastle also throws on some invalid
/// signatures, so callers must treat every error as a failed verification.
Future<bool> verifySignature(Map<String, Object?> jwk, String algorithm,
    Uint8List signingInput, Uint8List signature) async {
  switch (algorithm.substring(0, 2)) {
    case 'RS':
      return _verifyRsa(jwk, algorithm, signingInput, signature);
    case 'PS':
      return _verifyPss(jwk, algorithm, signingInput, signature);
    case 'ES':
      return _verifyEcdsa(jwk, algorithm, signingInput, signature);
    default:
      return _verifyEd25519(jwk, signingInput, signature);
  }
}

Digest _digest(String algorithm) => switch (algorithm.substring(2)) {
      '256' => SHA256Digest(),
      '384' => SHA384Digest(),
      '512' => SHA512Digest(),
      _ => throw FormatException('Unsupported algorithm: $algorithm'),
    };

/// The hash identifiers that pointycastle's PKCS #1 signer expects.
const _digestIdentifiers = {
  'RS256': '0609608648016503040201',
  'RS384': '0609608648016503040202',
  'RS512': '0609608648016503040203',
};

/// Bytes before the hash in the encoding of every SHA-2 digest.
const _digestPrefixLength = 19;

bool _verifyRsa(Map<String, Object?> jwk, String algorithm,
    Uint8List signingInput, Uint8List signature) {
  final key = _rsaKey(jwk);
  if (signature.length != _byteLength(key.modulus!)) {
    return false;
  }
  final parameters = PublicKeyParameter<RSAPublicKey>(key);
  final digest = _digest(algorithm);
  // pointycastle also accepts an encoding without the NULL parameter, and then
  // leaves the last two bytes of the hash unchecked. JWS signers write the NULL
  // (RFC 8017 section 9.2), so any other length is rejected first.
  final encoded =
      (PKCS1Encoding(RSAEngine())..init(false, parameters)).process(signature);
  if (encoded.length != _digestPrefixLength + digest.digestSize) {
    return false;
  }
  final signer = RSASigner(digest, _digestIdentifiers[algorithm]!)
    ..init(false, parameters);
  return signer.verifySignature(signingInput, RSASignature(signature));
}

bool _verifyPss(Map<String, Object?> jwk, String algorithm,
    Uint8List signingInput, Uint8List signature) {
  final key = _rsaKey(jwk);
  if (signature.length != _byteLength(key.modulus!)) {
    return false;
  }
  final digest = _digest(algorithm);
  // RFC 7518 section 3.5: MGF1 uses the same hash, and the salt is as long as
  // the hash.
  final signer = PSSSigner(RSAEngine(), digest, _digest(algorithm))
    ..init(
      false,
      ParametersWithSaltConfiguration(
          PublicKeyParameter<RSAPublicKey>(key), _unused, digest.digestSize),
    );
  return signer.verifySignature(signingInput, PSSSignature(signature));
}

/// A constructor argument that only signing reads.
final SecureRandom _unused = FortunaRandom();

RSAPublicKey _rsaKey(Map<String, Object?> jwk) {
  final modulus = _unsigned(_member(jwk, 'n'));
  final exponent = _unsigned(_member(jwk, 'e'));
  if (modulus.bitLength < _minModulusBits ||
      modulus.bitLength > _maxModulusBits ||
      modulus.isEven ||
      exponent.isEven ||
      exponent < BigInt.from(3) ||
      exponent.bitLength > _maxExponentBits) {
    throw const FormatException('RSA key is outside the accepted bounds');
  }
  return RSAPublicKey(modulus, exponent);
}

bool _verifyEcdsa(Map<String, Object?> jwk, String algorithm,
    Uint8List signingInput, Uint8List signature) {
  final (String curve, int size, ECDomainParameters domain) =
      switch (algorithm) {
    'ES256' => ('P-256', 32, ECCurve_secp256r1()),
    'ES384' => ('P-384', 48, ECCurve_secp384r1()),
    'ES512' => ('P-521', 66, ECCurve_secp521r1()),
    _ => throw FormatException('Unsupported algorithm: $algorithm'),
  };
  if (jwk['crv'] != curve) {
    throw const FormatException('Key curve does not match the JWS algorithm');
  }
  if (signature.length != 2 * size) {
    return false;
  }
  final x = _member(jwk, 'x');
  final y = _member(jwk, 'y');
  if (x.length != size || y.length != size) {
    throw const FormatException('EC coordinate has the wrong length');
  }
  final point = domain.curve.decodePoint([4, ...x, ...y])!;
  // pointycastle does not check that a decoded point is on the curve, and
  // arithmetic with another point proves nothing about the key.
  final onCurve = point.y! * point.y! ==
      (point.x! * point.x! + domain.curve.a!) * point.x! + domain.curve.b!;
  if (!onCurve) {
    throw const FormatException('EC key is not a point on its curve');
  }
  final signer = ECDSASigner(_digest(algorithm))
    ..init(false, PublicKeyParameter<ECPublicKey>(ECPublicKey(point, domain)));
  return signer.verifySignature(
    signingInput,
    ECSignature(_unsigned(signature.sublist(0, size)),
        _unsigned(signature.sublist(size))),
  );
}

Future<bool> _verifyEd25519(Map<String, Object?> jwk, Uint8List signingInput,
    Uint8List signature) async {
  final x = _member(jwk, 'x');
  if (jwk['crv'] != 'Ed25519' || x.length != 32) {
    throw const FormatException('Expected an Ed25519 key');
  }
  if (signature.length != 64) {
    return false;
  }
  return DartEd25519().verify(
    signingInput,
    signature: Signature(signature,
        publicKey: SimplePublicKey(x, type: KeyPairType.ed25519)),
  );
}

Uint8List _member(Map<String, Object?> jwk, String name) {
  final value = jwk[name];
  if (value is! String || value.isEmpty) {
    throw FormatException('JWK member "$name" is missing');
  }
  return base64UrlDecode(value);
}

int _byteLength(BigInt value) => (value.bitLength + 7) ~/ 8;

BigInt _unsigned(Uint8List bytes) => bytes.isEmpty
    ? BigInt.zero
    : BigInt.parse(
        bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join(),
        radix: 16);
