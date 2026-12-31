<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidTokenError;
use AceId\Internal\Base64Url;
use AceId\Internal\Json;

/**
 * An ephemeral EC P-256 key pair that mints RFC 9449 DPoP proofs.
 *
 * Opt-in only (`dpop: true` in the configuration). The proof is an ES256 JWS:
 * public JWK in the header, no `kid`, no private material. A key is generated
 * per client instance and never persisted, so a bound token only works with
 * proofs from the process that obtained it — the same trade-off the other
 * Ace ID SDKs make.
 */
final class DpopKeyPair
{
    /** The proof's `typ` header value (RFC 9449 section 4.2). */
    public const TYP = 'dpop+jwt';

    /** @var array{kty: string, crv: string, x: string, y: string} */
    public readonly array $publicJwk;

    /** @param array{kty: string, crv: string, x: string, y: string} $publicJwk */
    private function __construct(
        private readonly \OpenSSLAsymmetricKey $privateKey,
        array $publicJwk,
    ) {
        $this->publicJwk = $publicJwk;
    }

    /**
     * Create a fresh in-memory key pair.
     *
     * @throws AidTokenError
     */
    public static function create(): self
    {
        $key = openssl_pkey_new([
            'curve_name' => 'prime256v1',
            'private_key_type' => OPENSSL_KEYTYPE_EC,
        ]);
        if ($key === false) {
            throw new AidTokenError('Failed to create a DPoP key pair');
        }
        $details = openssl_pkey_get_details($key);
        $x = is_array($details) ? ($details['ec']['x'] ?? null) : null;
        $y = is_array($details) ? ($details['ec']['y'] ?? null) : null;
        if (!is_string($x) || !is_string($y)) {
            openssl_pkey_free($key);
            throw new AidTokenError('Failed to create a DPoP key pair');
        }
        return new self($key, [
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => Base64Url::encode(str_pad($x, 32, "\0", STR_PAD_LEFT)),
            'y' => Base64Url::encode(str_pad($y, 32, "\0", STR_PAD_LEFT)),
        ]);
    }

    /** The RFC 7636 JWK thumbprint of the public key. */
    public function thumbprint(): string
    {
        return self::jwkThumbprint($this->publicJwk);
    }

    /**
     * The RFC 7636 thumbprint of an EC JWK: SHA-256 over the required members
     * in lexicographic order, base64url encoded.
     *
     * @param array<string, mixed> $jwk
     */
    public static function jwkThumbprint(array $jwk): string
    {
        $canonical = [
            'crv' => $jwk['crv'] ?? null,
            'kty' => $jwk['kty'] ?? null,
            'x' => $jwk['x'] ?? null,
            'y' => $jwk['y'] ?? null,
        ];
        return Base64Url::encode(hash('sha256', Json::encodeObject($canonical), true));
    }

    /**
     * Mint a proof for $method (uppercased here) on $url, optionally binding
     * it to $accessToken through the `ath` claim.
     *
     * @param int|float|null $nowMs epoch milliseconds; the current time by default
     * @throws AidTokenError
     */
    public function createProof(
        string $method,
        string $url,
        #[\\SensitiveParameter] ?string $accessToken = null,
        int|float|null $nowMs = null,
    ): string {
        $payload = [
            'htm' => strtoupper($method),
            'htu' => $url,
            'iat' => (int) (($nowMs ?? microtime(true) * 1000) / 1000),
            'jti' => Pkce::randomString(16),
        ];
        if ($accessToken !== null && $accessToken !== '') {
            $payload['ath'] = Base64Url::encode(hash('sha256', $accessToken, true));
        }
        $input = Base64Url::encode(Json::encodeObject([
                'typ' => self::TYP,
                'alg' => 'ES256',
                'jwk' => $this->publicJwk,
            ]))
            . '.' . Base64Url::encode(Json::encodeObject($payload));
        $signature = '';
        if (!openssl_sign($input, $signature, $this->privateKey, OPENSSL_ALGO_SHA256)) {
            throw new AidTokenError('Failed to create a DPoP proof');
        }
        return $input . '.' . Base64Url::encode(self::derToRaw($signature));
    }

    /** Convert a DER ECDSA signature (SEQUENCE of two INTEGERs) to raw r || s. */
    private static function derToRaw(string $der): string
    {
        $pos = 0;
        $length = strlen($der);
        $readLength = static function () use (&$pos, $der, $length): int {
            if ($pos >= $length) {
                throw new AidTokenError('Failed to create a DPoP proof');
            }
            $first = ord($der[$pos++]);
            if ($first < 0x80) {
                return $first;
            }
            $count = $first & 0x7f;
            $value = 0;
            for ($i = 0; $i < $count; $i++) {
                if ($pos >= $length) {
                    throw new AidTokenError('Failed to create a DPoP proof');
                }
                $value = ($value << 8) | ord($der[$pos++]);
            }
            return $value;
        };
        if ($length === 0 || ord($der[$pos++]) !== 0x30) {
            throw new AidTokenError('Failed to create a DPoP proof');
        }
        $readLength();
        $raw = '';
        for ($integer = 0; $integer < 2; $integer++) {
            if ($pos >= $length || ord($der[$pos++]) !== 0x02) {
                throw new AidTokenError('Failed to create a DPoP proof');
            }
            $size = $readLength();
            $bytes = substr($der, $pos, $size);
            $pos += $size;
            // INTEGERs are signed: drop the sign byte, then left-pad to 32.
            $bytes = ltrim($bytes, "\0");
            $raw .= str_pad($bytes === '' ? "\0" : $bytes, 32, "\0", STR_PAD_LEFT);
        }
        return $raw;
    }
}
