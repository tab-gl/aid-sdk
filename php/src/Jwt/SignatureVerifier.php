<?php

declare(strict_types=1);

namespace AceId\Jwt;

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\EC\PublicKey as EcPublicKey;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PublicKey as RsaPublicKey;

/**
 * Verifies one JWS signature against one JWK.
 *
 * ext-openssl cannot verify RSASSA-PSS through openssl_verify() and does not
 * accept JWKs, so phpseclib does both and no ASN.1 or padding code lives here.
 * It uses ext-openssl and ext-sodium itself where it can.
 *
 * @internal
 */
final class SignatureVerifier
{
    private const CURVES = ['ES256' => 'P-256', 'ES384' => 'P-384', 'ES512' => 'P-521'];
    private const COORDINATE_BYTES = ['ES256' => 32, 'ES384' => 48, 'ES512' => 66];

    private function __construct()
    {
    }

    /**
     * @param array<string, mixed> $jwk
     * @throws \Throwable when the key is malformed
     */
    public static function verify(array $jwk, string $algorithm, string $signingInput, string $signature): bool
    {
        $hash = 'sha' . substr($algorithm, 2);
        switch (substr($algorithm, 0, 2)) {
            case 'RS':
                return self::rsaKey($jwk)
                    ->withHash($hash)
                    ->withPadding(RSA::SIGNATURE_PKCS1)
                    ->verify($signingInput, $signature);
            case 'PS':
                $key = self::rsaKey($jwk)
                    ->withHash($hash)
                    ->withMGFHash($hash)
                    ->withSaltLength(intdiv((int) substr($algorithm, 2), 8))
                    ->withPadding(RSA::SIGNATURE_PSS);
                return self::withExactSaltLength(static fn (): bool => $key->verify($signingInput, $signature));
            case 'ES':
                if (strlen($signature) !== 2 * self::COORDINATE_BYTES[$algorithm]) {
                    return false;
                }
                return self::ecKey($jwk, self::CURVES[$algorithm])
                    ->withHash($hash)
                    ->withSignatureFormat('IEEE')
                    ->verify($signingInput, $signature);
            default:
                return strlen($signature) === 64
                    && self::ecKey($jwk, 'Ed25519')->verify($signingInput, $signature);
        }
    }

    /**
     * Run a PSS verification that accepts only the configured salt length.
     *
     * RFC 7518 section 3.5 requires a salt as long as the hash. phpseclib
     * accepts any length by default and exposes that as a process-wide switch,
     * so the application's own setting is put back afterwards.
     *
     * @param \Closure(): bool $verify
     */
    private static function withExactSaltLength(\Closure $verify): bool
    {
        $discovery = (new \ReflectionProperty(RSA::class, 'autoSaltLength'))->getValue();
        RSA::disableSaltLengthDiscovery();
        try {
            return $verify();
        } finally {
            if ($discovery === true) {
                RSA::enableSaltLengthDiscovery();
            }
        }
    }

    /** @param array<string, mixed> $jwk */
    private static function rsaKey(array $jwk): RsaPublicKey
    {
        $key = RSA::loadPublicKeyFormat('JWK', self::publicJwk($jwk, ['kty', 'n', 'e']));
        return $key instanceof RsaPublicKey ? $key : throw new \UnexpectedValueException('Expected an RSA key');
    }

    /** @param array<string, mixed> $jwk */
    private static function ecKey(array $jwk, string $curve): EcPublicKey
    {
        if (($jwk['crv'] ?? null) !== $curve) {
            throw new \UnexpectedValueException('Key curve does not match the JWS algorithm');
        }
        $members = $curve === 'Ed25519' ? ['kty', 'crv', 'x'] : ['kty', 'crv', 'x', 'y'];
        $key = EC::loadPublicKeyFormat('JWK', self::publicJwk($jwk, $members));
        return $key instanceof EcPublicKey ? $key : throw new \UnexpectedValueException('Expected an EC key');
    }

    /**
     * Pass on only the public members the algorithm needs.
     *
     * @param array<string, mixed> $jwk
     * @param list<string> $members
     */
    private static function publicJwk(array $jwk, array $members): string
    {
        $out = [];
        foreach ($members as $member) {
            $value = $jwk[$member] ?? null;
            if (!is_string($value) || $value === '') {
                throw new \UnexpectedValueException("JWK member \"{$member}\" is missing");
            }
            $out[$member] = $value;
        }
        return json_encode($out, JSON_THROW_ON_ERROR);
    }
}
