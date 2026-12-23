<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Http\HttpResponse;
use AceId\Http\TransportInterface;
use AceId\Internal\Base64Url;
use AceId\Pkce;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\EC\PrivateKey;

/** An in-process OpenID provider, so tests need no network. */
final class FakeProvider implements TransportInterface
{
    public const ISSUER = 'https://id.example.com';
    public const CLIENT_ID = 'client-123';
    public const CLIENT_SECRET = 'test-client-secret';
    public const API = 'https://api.example.com/protected';

    /** @var list<array{method: string, url: string, headers: array<string, string>, form: array<string, string>}> */
    public array $requests = [];
    /** @var array<string, array{challenge: string, nonce: string}> */
    public array $codes = [];
    /** @var array<string, mixed> overrides for the next ID token */
    public array $claims = [];
    /** @var array<string, mixed> overrides for the discovery document */
    public array $discovery = [];
    /** @var array<string, HttpResponse|\Throwable|\Closure(): HttpResponse> responses by URL path */
    public array $overrides = [];
    public string $userInfoSubject = 'user-1';
    private int $issued = 0;
    private static ?PrivateKey $key = null;

    public function __construct(public int $nowMs = 1_750_000_000_000)
    {
    }

    public function send(
        string $method,
        string $url,
        array $headers,
        ?string $body,
        float $timeoutSeconds,
        int $maxBytes,
    ): HttpResponse {
        parse_str($body ?? '', $form);
        /** @var array<string, string> $form */
        $this->requests[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'form' => $form];
        $path = (string) parse_url($url, PHP_URL_PATH);
        $override = $this->overrides[$path] ?? null;
        if ($override instanceof \Throwable) {
            throw $override;
        }
        if ($override !== null) {
            return $override instanceof \Closure ? $override() : $override;
        }
        return match ($path) {
            '/.well-known/openid-configuration' => self::json($this->discovery + [
                'issuer' => self::ISSUER,
                'authorization_endpoint' => self::ISSUER . '/authorize?tenant=t1',
                'token_endpoint' => self::ISSUER . '/token',
                'userinfo_endpoint' => self::ISSUER . '/userinfo',
                'jwks_uri' => self::ISSUER . '/jwks',
                'revocation_endpoint' => self::ISSUER . '/revoke',
                'end_session_endpoint' => self::ISSUER . '/logout',
                'code_challenge_methods_supported' => ['S256'],
                'id_token_signing_alg_values_supported' => ['ES256', 'HS256'],
            ]),
            '/jwks' => self::json(['keys' => [self::publicJwk()]]),
            '/token' => $this->token($form),
            '/userinfo' => self::json(['sub' => $this->userInfoSubject, 'name' => 'Profile Updated']),
            '/protected' => new HttpResponse(($headers['Authorization'] ?? '') === 'Bearer access-1' ? 401 : 200),
            default => new HttpResponse(200, [], '{}'),
        };
    }

    /** @return list<array{method: string, url: string, headers: array<string, string>, form: array<string, string>}> */
    public function requestsTo(string $path): array
    {
        return array_values(array_filter(
            $this->requests,
            static fn (array $request): bool => parse_url($request['url'], PHP_URL_PATH) === $path,
        ));
    }

    /** @param array<string, mixed> $body */
    public static function json(array $body, int $status = 200): HttpResponse
    {
        return new HttpResponse($status, ['content-type' => 'application/json'], json_encode($body, JSON_THROW_ON_ERROR));
    }

    /** @param array<string, mixed> $claims */
    public function idToken(array $claims = []): string
    {
        $now = intdiv($this->nowMs, 1000);
        $payload = $claims + [
            'iss' => self::ISSUER,
            'sub' => 'user-1',
            'aud' => self::CLIENT_ID,
            'iat' => $now,
            'exp' => $now + 3600,
            'auth_time' => $now,
            'email' => 'ada@example.com',
            'email_verified' => true,
            'tenant' => 't1',
        ];
        $input = Base64Url::encode(json_encode(['alg' => 'ES256', 'kid' => 'ec'], JSON_THROW_ON_ERROR))
            . '.' . Base64Url::encode(json_encode($payload, JSON_THROW_ON_ERROR));
        $signature = self::key()->withHash('sha256')->withSignatureFormat('IEEE')->sign($input);
        return $input . '.' . Base64Url::encode((string) $signature);
    }

    /** @param array<string, string> $form */
    private function token(array $form): HttpResponse
    {
        $nonce = null;
        if ($form['grant_type'] === 'authorization_code') {
            $grant = $this->codes[$form['code']] ?? null;
            unset($this->codes[$form['code']]);
            if ($grant === null || Pkce::createCodeChallenge($form['code_verifier']) !== $grant['challenge']) {
                return self::json(['error' => 'invalid_grant'], 400);
            }
            $nonce = $grant['nonce'];
        }
        $this->issued++;
        return self::json([
            'access_token' => "access-{$this->issued}",
            'refresh_token' => "refresh-{$this->issued}",
            'id_token' => $this->idToken($this->claims + array_filter(['nonce' => $nonce])),
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'scope' => 'openid profile email',
        ]);
    }

    private static function key(): PrivateKey
    {
        return self::$key ??= EC::createKey('nistp256');
    }

    /** @return array<string, string> */
    private static function publicJwk(): array
    {
        $exported = json_decode(self::key()->getPublicKey()->toString('JWK'), true, flags: JSON_THROW_ON_ERROR);
        return ($exported['keys'][0] ?? $exported) + ['kid' => 'ec', 'use' => 'sig'];
    }
}
