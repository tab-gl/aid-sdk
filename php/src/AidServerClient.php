<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidAuthenticationError;
use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidDiscoveryError;
use AceId\Errors\AidError;
use AceId\Errors\AidTokenError;
use AceId\Http\CurlTransport;
use AceId\Http\Http;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;
use AceId\Internal\Url;
use AceId\Jwt\IdToken;
use AceId\Jwt\JwksCache;
use AceId\Types\AidServerConfig;
use AceId\Types\AidTokens;
use AceId\Types\AidUser;

/**
 * Confidential OIDC client using HTTP Basic client authentication.
 *
 * It is stateless: keep `state`, `nonce` and the code verifier in the user's
 * session between {@see authorizationUrl()} and {@see exchangeCode()}.
 */
final class AidServerClient
{
    private const DISCOVERY_TTL_SECONDS = 3600;

    private readonly string $issuer;
    private readonly TransportInterface $transport;
    private readonly DiscoveryCache $discovery;
    private readonly JwksCache $jwksCache;
    private ?DpopKeyPair $dpopKey = null;
    private ?\Throwable $dpopError = null;

    /** @throws AidError when the configuration is invalid */
    public function __construct(
        private readonly AidServerConfig $config,
        ?TransportInterface $transport = null,
        ?JwksCache $jwksCache = null,
    ) {
        if (trim($config->clientId) === '') {
            throw new AidConfigurationError('clientId is required');
        }
        if ($config->clientSecret === '') {
            throw new AidConfigurationError('clientSecret is required');
        }
        if ($config->requestTimeoutSeconds <= 0) {
            throw new AidConfigurationError('requestTimeoutSeconds must be positive');
        }
        if ($config->maxRetries < 0 || $config->maxRetries > 5) {
            throw new AidConfigurationError('maxRetries must be between 0 and 5');
        }
        $this->issuer = Redirect::normalizeIssuer($config->issuer);
        $this->transport = $transport ?? new CurlTransport();
        $this->discovery = new DiscoveryCache(
            self::DISCOVERY_TTL_SECONDS,
            timeoutSeconds: $config->requestTimeoutSeconds,
            retry: new RetryPolicy($config->maxRetries),
            transport: $this->transport,
        );
        $this->jwksCache = $jwksCache ?? new JwksCache(
            timeoutSeconds: $config->requestTimeoutSeconds,
            transport: $this->transport,
        );
    }

    /**
     * @return array<string, mixed>
     * @throws AidDiscoveryError
     */
    public function discovery(): array
    {
        return $this->discovery->get($this->issuer);
    }

    public function invalidateDiscovery(): void
    {
        $this->discovery->clear();
    }

    /**
     * Build the URL that starts a sign-in.
     *
     * @param array<string, string> $extra must not name a protocol parameter
     * @throws AidError
     */
    public function authorizationUrl(
        string $redirectUri,
        string $state,
        ?string $nonce = null,
        ?string $codeChallenge = null,
        array $extra = [],
    ): string {
        foreach (array_keys($extra) as $name) {
            if (in_array(strtolower((string) $name), Oidc::RESERVED_PARAMETERS, true)) {
                throw new AidConfigurationError("Authorization parameter \"{$name}\" is reserved");
            }
        }
        $params = [
            'response_type' => 'code',
            'client_id' => $this->config->clientId,
            'redirect_uri' => $redirectUri,
            'scope' => $this->config->scope,
            'state' => $state,
        ];
        if ($nonce !== null) {
            $params['nonce'] = $nonce;
        }
        if ($codeChallenge !== null) {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }
        $url = Url::parse(self::endpoint($this->discovery(), 'authorization_endpoint'))
            ?? throw new AidDiscoveryError('Discovery "authorization_endpoint" is not a valid URL');
        return $url->withQuery($params + $extra);
    }

    /**
     * Exchange an authorization code. Validate the callback's `state` first.
     *
     * @throws AidError
     */
    public function exchangeCode(
        #[\SensitiveParameter] string $code,
        string $redirectUri,
        #[\SensitiveParameter] ?string $codeVerifier = null,
    ): AidTokens {
        if ($code === '') {
            throw new AidConfigurationError('authorization code is required');
        }
        $redirect = Url::parse($redirectUri);
        if ($redirect === null || !$redirect->isSecure() || $redirect->userInfo !== null) {
            throw new AidConfigurationError('redirectUri must use HTTPS (or HTTP loopback) without credentials');
        }
        $form = ['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => $redirectUri];
        if ($codeVerifier !== null) {
            $form['code_verifier'] = $codeVerifier;
        }
        return $this->requestTokens($this->discovery(), $form, 'Token endpoint request failed');
    }

    /**
     * Verify an ID token and return its user.
     *
     * @throws AidError
     */
    public function verifyIdToken(
        #[\SensitiveParameter] string $idToken,
        ?string $nonce = null,
        bool $nonceRequired = true,
        int $clockToleranceSeconds = 60,
        ?int $maxAgeSeconds = null,
    ): AidUser {
        if ($idToken === '') {
            throw new AidTokenError('An id_token is required for verification');
        }
        $discovery = $this->discovery();
        return Oidc::userFromClaims(IdToken::verifyIdToken(
            $idToken,
            self::endpoint($discovery, 'jwks_uri'),
            $this->issuer,
            $this->config->clientId,
            $this->jwksCache,
            $nonce,
            $nonceRequired,
            $clockToleranceSeconds,
            $maxAgeSeconds,
            IdToken::resolveSigningAlgorithms(
                $discovery['id_token_signing_alg_values_supported'] ?? null,
                $this->config->allowedSigningAlgorithms,
            ),
        ));
    }

    /**
     * Exchange a refresh token. Store the returned refresh token: the old one
     * may no longer work.
     *
     * @throws AidError
     */
    public function refresh(#[\SensitiveParameter] string $refreshToken, ?string $scope = null): AidTokens
    {
        if ($refreshToken === '') {
            throw new AidConfigurationError('refreshToken is required');
        }
        $discovery = $this->discovery();
        Oidc::assertRefreshSupported($discovery);
        $form = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken];
        if ($scope !== null) {
            $form['scope'] = $scope;
        }
        return $this->requestTokens($discovery, $form, 'Token refresh request failed', $refreshToken);
    }

    /**
     * Fetch the UserInfo profile. Compare its `sub` with the verified ID token.
     *
     * A DPoP-bound token is presented with the `DPoP` scheme when $tokenType
     * says so; the scheme defaults to `Bearer`.
     *
     * @throws AidError
     */
    public function userInfo(#[\SensitiveParameter] string $accessToken, ?string $tokenType = null): AidUser
    {
        if ($accessToken === '') {
            throw new AidAuthenticationError('accessToken is required');
        }
        $endpoint = self::endpoint($this->discovery(), 'userinfo_endpoint');
        $scheme = $tokenType !== null && strtolower($tokenType) === 'dpop' ? 'DPoP' : 'Bearer';
        $headers = $this->dpopHeaders('GET', $endpoint, $accessToken);
        $headers['Authorization'] = "{$scheme} {$accessToken}";
        $headers['Accept'] = 'application/json';
        try {
            $response = Http::request(
                $this->transport,
                'GET',
                $endpoint,
                $headers,
                timeoutSeconds: $this->config->requestTimeoutSeconds,
                retry: new RetryPolicy(maxRetries: 1),
            );
        } catch (\Throwable $error) {
            throw new AidAuthenticationError('UserInfo request failed', $error);
        }
        if (!$response->isSuccess()) {
            throw new AidAuthenticationError("UserInfo request failed: HTTP {$response->status}");
        }
        try {
            return Oidc::userFromClaims($response->jsonObject());
        } catch (\JsonException | \UnexpectedValueException $error) {
            throw new AidAuthenticationError('UserInfo response was not a valid JSON object with "sub"', $error);
        }
    }

    /**
     * @param array<string, mixed> $discovery
     * @param array<string, string> $form
     * @throws AidError
     */
    private function requestTokens(
        array $discovery,
        #[\SensitiveParameter] array $form,
        string $failureMessage,
        #[\SensitiveParameter] ?string $previousRefreshToken = null,
    ): AidTokens {
        $credentials = base64_encode("{$this->config->clientId}:{$this->config->clientSecret}");
        return Oidc::requestTokens(
            $this->transport,
            self::endpoint($discovery, 'token_endpoint'),
            $form,
            $this->config->requestTimeoutSeconds,
            $failureMessage,
            $previousRefreshToken,
            ['Authorization' => "Basic {$credentials}"]
                + $this->dpopHeaders('POST', self::endpoint($discovery, 'token_endpoint')),
        );
    }

    /**
     * @param array<string, mixed> $discovery
     * @throws AidDiscoveryError
     */
    private static function endpoint(array $discovery, string $name): string
    {
        $value = $discovery[$name] ?? null;
        return is_string($value) ? $value : throw new AidDiscoveryError("Discovery document is missing \"{$name}\"");
    }

    /**
     * DPoP proof headers for one request, or none when DPoP is disabled.
     *
     * Keys are created lazily and kept only in memory; a creation failure is
     * remembered and rethrown as a token error on every use.
     *
     * @return array<string, string>
     * @throws AidTokenError
     */
    private function dpopHeaders(string $method, string $url, #[\SensitiveParameter] ?string $accessToken = null): array
    {
        if (!$this->config->dpop) {
            return [];
        }
        if ($this->dpopError !== null) {
            throw new AidTokenError('Failed to create a DPoP proof', $this->dpopError);
        }
        try {
            $key = $this->dpopKey ??= DpopKeyPair::create();
            return ['DPoP' => $key->createProof($method, $url, $accessToken)];
        } catch (AidTokenError $error) {
            throw $error;
        } catch (\Throwable $error) {
            $this->dpopError = $error;
            throw new AidTokenError('Failed to create a DPoP proof', $error);
        }
    }
}
