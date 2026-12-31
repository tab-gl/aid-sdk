<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidAuthenticationError;
use AceId\Errors\AidCallbackError;
use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidDiscoveryError;
use AceId\Errors\AidError;
use AceId\Errors\AidErrorCode;
use AceId\Errors\AidProfileError;
use AceId\Errors\AidStorageError;
use AceId\Errors\AidTokenError;
use AceId\Http\CurlTransport;
use AceId\Http\Http;
use AceId\Http\HttpResponse;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;
use AceId\Internal\Json;
use AceId\Internal\Url;
use AceId\Jwt\IdToken;
use AceId\Jwt\JwksCache;
use AceId\Logging\AidLogger;
use AceId\Storage\AidStorageInterface;
use AceId\Storage\LockingStorageInterface;
use AceId\Storage\MemoryStorage;
use AceId\Types\AidAuthorizationOptions;
use AceId\Types\AidAuthorizationRequest;
use AceId\Types\AidCallbackResult;
use AceId\Types\AidCheckStatus;
use AceId\Types\AidConfig;
use AceId\Types\AidConfigCheck;
use AceId\Types\AidConfigReport;
use AceId\Types\AidDeviceAuthorization;
use AceId\Types\AidDevicePollStatus;
use AceId\Types\AidDevicePollUpdate;
use AceId\Types\AidSession;
use AceId\Types\AidSessionInfo;
use AceId\Types\AidSessionState;
use AceId\Types\AidSessionStatus;
use AceId\Types\AidTokens;
use AceId\Types\AidUser;

/** Public OIDC client: Authorization Code + PKCE (S256). */
final class AidClient
{
    private readonly string $issuer;
    private readonly AidStorageInterface $storage;
    private readonly TransportInterface $transport;
    private readonly DiscoveryCache $discovery;
    private readonly JwksCache $jwksCache;
    private readonly AidLogger $logger;
    private readonly string $sessionKey;
    private readonly string $transactionKey;
    /** @var \Closure(): (int|float) */
    private readonly \Closure $nowMs;

    private AidSessionState $state;
    /** Incremented by every sign-out, so work that started earlier cannot restore the session. */
    private int $sessionEpoch = 0;
    /** @var array{string, array<string, mixed>}|null ID token and its verified claims */
    private ?array $verifiedClaims = null;
    /** @var array<int, \Closure(AidSessionState): void> */
    private array $stateListeners = [];
    /** @var array<string, array<int, \Closure(array<string, mixed>): void>> */
    private array $eventListeners = [];
    private int $nextListenerId = 0;
    private ?DpopKeyPair $dpopKey = null;
    private ?\Throwable $dpopError = null;
    /** At most one device poll runs at a time; the epoch lets
     * {@see cancelDeviceAuthorization()} interrupt it cooperatively. */
    private bool $devicePolling = false;
    private int $deviceEpoch = 0;
    private bool $lastSignOutRevoked = false;
    private bool $destroyed = false;
    private bool $proactiveInProgress = false;
    private int|float|null $lastProactiveAttemptMs = null;

    /**
     * @param (\Closure(): (int|float))|null $nowMs epoch milliseconds; the system clock by default
     * @throws AidError when the configuration is invalid
     */
    public function __construct(
        private readonly AidConfig $config,
        ?TransportInterface $transport = null,
        ?JwksCache $jwksCache = null,
        ?\Closure $nowMs = null,
    ) {
        $this->issuer = Redirect::normalizeIssuer($config->issuer);
        $report = Oidc::validateConfig($config);
        if (!$report->ok) {
            $failures = array_map(
                static fn (AidConfigCheck $check): string => "{$check->name}: {$check->message}",
                array_filter($report->checks, static fn (AidConfigCheck $c): bool => $c->status === AidCheckStatus::Fail),
            );
            throw new AidConfigurationError('Invalid Ace ID configuration - ' . implode(' ', $failures));
        }
        $this->storage = $config->storage ?? new MemoryStorage();
        $this->transport = $transport ?? new CurlTransport();
        $this->nowMs = $nowMs ?? static fn (): float => microtime(true) * 1000;
        $this->logger = AidLogger::create($config->debug, $config->logger);
        $this->sessionKey = "{$config->storageKeyPrefix}:session";
        $this->transactionKey = "{$config->storageKeyPrefix}:transaction";
        $this->discovery = new DiscoveryCache(
            $config->discoveryCacheTtlSeconds,
            timeoutSeconds: $config->requestTimeoutSeconds,
            retry: new RetryPolicy($config->maxRetries),
            transport: $this->transport,
        );
        $this->jwksCache = $jwksCache ?? new JwksCache(
            timeoutSeconds: $config->requestTimeoutSeconds,
            transport: $this->transport,
        );
        $this->state = new AidSessionState(AidSessionStatus::Unauthenticated);
        $this->updateState($this->getSession());
    }

    public function clearDiscoveryCache(): void
    {
        $this->discovery->clear();
    }

    /**
     * Build an authorization URL and store the pending transaction.
     *
     * @throws AidError
     */
    public function createAuthorizationRequest(?AidAuthorizationOptions $options = null): AidAuthorizationRequest
    {
        $options ??= new AidAuthorizationOptions();
        $extra = self::normalizeOptions($options);
        $returnTo = Redirect::normalizeReturnTo(
            $options->returnTo,
            $this->config->redirectUri,
            $this->config->additionalRedirectOrigins,
        );
        $discovery = $this->discovery->get($this->issuer);
        $endpoint = self::endpoint($discovery, 'authorization_endpoint');
        $state = Pkce::randomString();
        $nonce = Pkce::randomString();
        $verifier = Pkce::createCodeVerifier();
        $challenge = Pkce::createCodeChallenge($verifier);

        $transaction = [
            'state' => $state,
            'nonce' => $nonce,
            'codeVerifier' => $verifier,
            'redirectUri' => $this->config->redirectUri,
            'createdAt' => (int) ($this->nowMs)(),
        ];
        if ($options->maxAge !== null) {
            $transaction['maxAgeSeconds'] = $options->maxAge;
        }
        if ($returnTo !== null) {
            $transaction['returnTo'] = $returnTo;
        }
        $this->store($this->transactionKey, $transaction, 'Failed to persist authorization transaction');

        $params = [
            'response_type' => 'code',
            'client_id' => $this->config->clientId,
            'redirect_uri' => $this->config->redirectUri,
            'scope' => $this->config->scope,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ] + $extra;
        // RFC 9126: when the provider advertises PAR, the parameters travel in
        // a POST and the browser URL carries only the returned request reference.
        $pushed = $discovery['pushed_authorization_request_endpoint'] ?? null;
        $url = is_string($pushed) && $pushed !== ''
            ? $endpoint->withQuery([
                'client_id' => $this->config->clientId,
                'request_uri' => $this->pushAuthorizationRequest($pushed, $params),
            ])
            : $endpoint->withQuery($params);

        $this->logger->info('signin.start', 'Starting authorization code flow with PKCE', ['issuer' => $this->issuer]);
        return new AidAuthorizationRequest(
            $url,
            $state,
            $nonce,
            $verifier,
            $challenge,
        );
    }

    /**
     * Push the authorization parameters (RFC 9126) and return the request URI.
     *
     * A PAR POST is never retried: the pushed request is single-purpose state,
     * and a lost response cannot be told apart from a consumed one.
     *
     * @param array<string, string> $params
     * @throws AidTokenError
     */
    private function pushAuthorizationRequest(string $parEndpoint, array $params): string
    {
        try {
            $response = Oidc::postForm(
                $this->transport,
                $parEndpoint,
                $params,
                $this->config->requestTimeoutSeconds,
            );
        } catch (\Throwable $error) {
            throw new AidTokenError('Pushed authorization request failed', $error, retryable: true);
        }
        try {
            $payload = $response->jsonObject();
        } catch (\JsonException $error) {
            throw new AidTokenError("Pushed authorization endpoint returned invalid JSON (HTTP {$response->status})", $error);
        }
        if (!$response->isSuccess()) {
            $code = is_string($payload['error'] ?? null) ? $payload['error'] : null;
            $description = is_string($payload['error_description'] ?? null) ? " - {$payload['error_description']}" : '';
            throw new AidTokenError(
                'Pushed authorization endpoint error: ' . ($code ?? "HTTP {$response->status}") . $description,
                oauthError: $code,
            );
        }
        $requestUri = $payload['request_uri'] ?? null;
        if (!is_string($requestUri) || $requestUri === '') {
            throw new AidTokenError('Pushed authorization response is missing "request_uri"');
        }
        return $requestUri;
    }

    /** Whether a sign-in was started and its callback has not been handled. */
    public function hasPendingAuthorization(): bool
    {
        $transaction = $this->loadTransaction();
        return $transaction !== null && !$this->isTransactionExpired($transaction);
    }

    /**
     * Complete a sign-in: validate the callback, exchange the code, verify the
     * ID token and store the session.
     *
     * @throws AidError
     */
    public function handleCallback(#[\SensitiveParameter] string $callbackUrl): AidCallbackResult
    {
        Redirect::assertCallbackUrl($callbackUrl, $this->config->redirectUri, $this->config->additionalRedirectOrigins);
        $params = Redirect::parseCallback($callbackUrl);
        if ($params->iss !== null && !$this->isConfiguredIssuer($params->iss)) {
            throw new AidCallbackError('Callback issuer does not match the configured issuer');
        }
        $error = $params->error ?? '';
        $code = $params->code ?? '';
        $state = $params->state ?? '';
        if ($error !== '' && $code !== '') {
            throw new AidCallbackError('Callback contains both an "error" and a "code" parameter');
        }
        if ($error === '' && ($code === '' || $state === '')) {
            throw new AidCallbackError('Callback is missing "code" or "state" parameter');
        }
        $transaction = $this->loadTransaction() ?? throw new AidCallbackError(
            'No authorization transaction found - the flow may have expired or been tampered with',
        );
        // A mismatch leaves the transaction in place, so a forged callback cannot cancel a real sign-in.
        if (!hash_equals($transaction['state'], $state)) {
            throw new AidCallbackError('OAuth state mismatch or invalid authorization transaction');
        }
        // From here the callback is authentic and single-use, whatever its outcome.
        $this->storage->remove($this->transactionKey);
        $epoch = $this->sessionEpoch;
        try {
            if ($error !== '') {
                $description = ($params->errorDescription ?? '') === '' ? '' : " - {$params->errorDescription}";
                throw new AidCallbackError("Authorization error: {$error}{$description}");
            }
            if ($this->isTransactionExpired($transaction)) {
                throw new AidCallbackError('Authorization transaction has expired or is invalid');
            }
            if ($transaction['redirectUri'] !== $this->config->redirectUri) {
                throw new AidCallbackError('Authorization transaction redirect URI does not match this client');
            }
            $session = $this->exchangeCode($code, $transaction);
            if ($this->sessionEpoch !== $epoch) {
                throw new AidCallbackError('Sign-out occurred while the callback was being processed');
            }
            $this->saveSession($session, force: true);
        } catch (\Throwable $failure) {
            $this->emit('error', ['operation' => 'callback', 'error' => $failure]);
            $this->logger->warn('callback.failed', 'Authorization callback failed', ['error' => $failure]);
            throw $failure;
        }
        $this->emit('login', ['session' => $session, 'method' => 'redirect']);
        $this->logger->info(
            'callback.completed',
            'Authorization code exchanged and ID token verified',
            ['subject' => $session->user->sub],
        );
        return new AidCallbackResult($session, $transaction['returnTo'] ?? null);
    }

    /**
     * The stored session, or null.
     *
     * A corrupt entry is removed. An entry of another issuer or client is
     * ignored but kept, because it may belong to a client sharing the storage.
     *
     * @phpstan-impure
     */
    public function getSession(): ?AidSession
    {
        try {
            $raw = $this->storage->get($this->sessionKey);
        } catch (\Throwable $error) {
            $this->logger->warn('session.storage_unavailable', 'Failed to read session from storage', ['error' => $error]);
            return null;
        }
        if ($raw === null || $raw === '') {
            return null;
        }
        try {
            $session = AidSession::fromArray(Json::decodeObject($raw));
        } catch (\JsonException | \UnexpectedValueException) {
            $this->storage->remove($this->sessionKey);
            $this->logger->warn('session.corrupt', 'Stored session was invalid and was discarded');
            return null;
        }
        if (
            ($session->issuer !== null && $session->issuer !== $this->issuer)
            || ($session->clientId !== null && $session->clientId !== $this->config->clientId)
        ) {
            $this->logger->warn('session.tenant_mismatch', 'Stored session belongs to another issuer or client and was ignored');
            return null;
        }
        return $session;
    }

    public function currentSession(): ?AidSession
    {
        return $this->getSession();
    }

    /** Whether a session is stored and its access token is known to be unexpired. */
    public function isAuthenticated(): bool
    {
        $session = $this->getSession();
        return $session !== null
            && Session::hasKnownExpiry($session->tokens)
            && ($this->nowMs)() < $session->tokens->expiresAt;
    }

    public function getUser(): ?AidUser
    {
        return $this->getSession()?->user;
    }

    /** The stored access token, even if expired. Prefer {@see getValidAccessToken()}. */
    public function getAccessToken(): ?string
    {
        return $this->getSession()?->tokens->accessToken;
    }

    public function getAuthState(): AidSessionState
    {
        $this->maybeRefreshProactively();
        if ($this->state->status === AidSessionStatus::Refreshing) {
            return $this->state;
        }
        $session = $this->getSession();
        if (
            $this->state->status === AidSessionStatus::RefreshFailed
            && $session !== null
            && $this->state->session?->tokens->accessToken === $session->tokens->accessToken
        ) {
            return $this->state;
        }
        return $this->updateState($session);
    }

    /**
     * Call $listener with the current state, then on every change.
     *
     * @param \Closure(AidSessionState): void $listener
     * @return \Closure(): void removes the listener
     */
    public function onAuthStateChange(\Closure $listener): \Closure
    {
        $id = $this->nextListenerId++;
        $this->stateListeners[$id] = $listener;
        self::notify([$listener], $this->getAuthState());
        return function () use ($id): void {
            unset($this->stateListeners[$id]);
        };
    }

    /**
     * Subscribe to "login", "logout", "refresh" or "error".
     *
     * @param \Closure(array<string, mixed>): void $listener
     * @return \Closure(): void removes the listener
     */
    public function on(string $event, \Closure $listener): \Closure
    {
        $id = $this->nextListenerId++;
        $this->eventListeners[$event][$id] = $listener;
        return function () use ($event, $id): void {
            unset($this->eventListeners[$event][$id]);
        };
    }

    /**
     * Subscribe to the next occurrence of an event.
     *
     * @param \Closure(array<string, mixed>): void $listener
     * @return \Closure(): void removes the listener
     */
    public function once(string $event, \Closure $listener): \Closure
    {
        $remove = static function (): void {
        };
        $remove = $this->on($event, static function (array $payload) use (&$remove, $listener): void {
            $remove();
            $listener($payload);
        });
        return $remove;
    }

    /** Session metadata without credentials. */
    public function introspectSession(): AidSessionInfo
    {
        $state = $this->getAuthState();
        return Session::introspectSession(
            $this->getSession(),
            $state,
            $this->issuer,
            $this->config->clientId,
            $this->config->expiryWarningSeconds ?? $this->config->leewaySeconds,
            ($this->nowMs)(),
        );
    }

    /**
     * ID token claims this instance has verified, or null. Never unverified claims.
     *
     * @return array<string, mixed>|null
     */
    public function getIdTokenClaims(): ?array
    {
        $idToken = $this->getSession()?->tokens->idToken;
        return $idToken !== null && $this->verifiedClaims !== null && $this->verifiedClaims[0] === $idToken
            ? $this->verifiedClaims[1]
            : null;
    }

    /**
     * ID token claims, verified against the provider's keys if needed.
     *
     * @return array<string, mixed>|null null when no ID token is stored
     * @throws AidError
     */
    public function getVerifiedIdTokenClaims(): ?array
    {
        $session = $this->getSession();
        if ($session === null || $session->tokens->idToken === null) {
            return null;
        }
        return $this->getIdTokenClaims() ?? $this->verifySessionIdToken(
            $this->discovery->get($this->issuer),
            $session->tokens->idToken,
            $session->nonce,
            $session->user->sub,
        );
    }

    /**
     * Refresh the tokens.
     *
     * When the storage supports locking, concurrent processes share one
     * refresh. A sign-out during the refresh wins.
     *
     * @throws AidError
     */
    public function refresh(): AidSession
    {
        $before = $this->getSession() ?? throw new AidAuthenticationError('No authenticated session exists');
        if (!$this->storage instanceof LockingStorageInterface) {
            return $this->performRefresh($before);
        }
        return $this->storage->withLock($this->sessionKey, function () use ($before): AidSession {
            $current = $this->getSession()
                ?? throw new AidAuthenticationError('Session ended while the token refresh was in progress');
            if (self::isRotationOf($current, $before)) {
                $this->updateState($current);
                return $current;
            }
            return $this->performRefresh($current);
        });
    }

    /** @throws AidError */
    public function refreshSession(): AidSession
    {
        return $this->refresh();
    }

    /**
     * An access token that is valid for at least the leeway, refreshed if needed.
     *
     * @return string|null null when there is no session, or it expired and cannot be refreshed
     * @throws AidError
     */
    public function getValidAccessToken(?int $leewaySeconds = null): ?string
    {
        $session = $this->getSession();
        if ($session === null || !$this->needsRefresh($session, $leewaySeconds)) {
            return $session?->tokens->accessToken;
        }
        if ($session->tokens->refreshToken === null) {
            $this->clearSession('local');
            return null;
        }
        return $this->refresh()->tokens->accessToken;
    }

    /**
     * Restore the session at startup, refreshing it if needed.
     *
     * A failed refresh returns null but keeps the session, so an offline start
     * does not sign the user out.
     */
    public function recoverSession(?int $leewaySeconds = null): ?AidSession
    {
        $session = $this->getSession();
        if ($session === null || !$this->needsRefresh($session, $leewaySeconds)) {
            $this->updateState($session);
            return $session;
        }
        if ($session->tokens->refreshToken === null) {
            $this->updateState($session);
            return null;
        }
        try {
            return $this->refresh();
        } catch (AidError $error) {
            $this->emit('error', ['operation' => 'recovery', 'error' => $error]);
            return null;
        }
    }

    /**
     * Fetch the profile from the UserInfo endpoint and store it.
     *
     * @throws AidError
     */
    public function fetchUserProfile(bool $useCachedSession = false): AidUser
    {
        $session = $this->getSession() ?? throw new AidAuthenticationError('No authenticated session exists');
        if ($useCachedSession) {
            return $session->user;
        }
        $endpoint = $this->discovery->get($this->issuer)['userinfo_endpoint'] ?? null;
        if (!is_string($endpoint)) {
            throw new AidProfileError('The identity provider does not advertise a userinfo_endpoint');
        }
        $accessToken = $this->getValidAccessToken()
            ?? throw new AidAuthenticationError('No usable access token for the profile request');
        $epoch = $this->sessionEpoch;
        $scheme = strtolower($session->tokens->tokenType) === 'dpop' ? 'DPoP' : 'Bearer';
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
                retry: new RetryPolicy($this->config->maxRetries),
            );
        } catch (\Throwable $error) {
            throw new AidProfileError('UserInfo request failed', $error, true);
        }
        if ($response->status === 401 || $response->status === 403) {
            throw new AidAuthenticationError("UserInfo rejected the access token (HTTP {$response->status})");
        }
        if (!$response->isSuccess()) {
            throw new AidProfileError(
                "UserInfo request failed: HTTP {$response->status}",
                retryable: Http::isRetryableStatus($response->status),
            );
        }
        try {
            $user = Oidc::userFromClaims($response->jsonObject());
        } catch (\JsonException | \UnexpectedValueException $error) {
            throw new AidProfileError('UserInfo response was not a valid JSON object with "sub"', $error);
        }
        if ($user->sub !== $session->user->sub) {
            throw new AidAuthenticationError('UserInfo subject does not match the current session');
        }
        $latest = $this->getSession();
        if ($latest === null || $this->sessionEpoch !== $epoch) {
            throw new AidAuthenticationError('Session ended while the profile request was in progress');
        }
        if ($latest->user->sub !== $user->sub) {
            throw new AidProfileError('Profile subject changed while the request was in flight');
        }
        $this->saveSession(new AidSession($user, $latest->tokens, $latest->nonce, $latest->authTime));
        return $user;
    }

    /**
     * Clear the local session, revoke the refresh token if possible, and return
     * where to send the browser: the provider's logout page, or $redirectTo.
     *
     * The local session is cleared even when the provider cannot be reached.
     *
     * @throws AidError
     */
    public function signOut(?string $redirectTo = null, bool $revoke = true): ?string
    {
        $this->lastSignOutRevoked = false;
        $session = $this->getSession();
        $this->clearSession('local');
        $this->storage->remove($this->transactionKey);
        $this->cancelDevicePoll();
        $redirect = $redirectTo === null ? null : Redirect::validatePostLogoutRedirect(
            $redirectTo,
            $this->config->redirectUri,
            $this->config->additionalRedirectOrigins,
        );
        try {
            $discovery = $this->discovery->get($this->issuer);
        } catch (AidError) {
            return $redirect;
        }
        $revocation = $discovery['revocation_endpoint'] ?? null;
        if ($revoke && is_string($revocation) && $session?->tokens->refreshToken !== null) {
            $this->lastSignOutRevoked = $this->revoke($revocation, $session->tokens->refreshToken);
        }
        $logout = $discovery['end_session_endpoint'] ?? null;
        $logoutUrl = is_string($logout) ? Url::parse($logout) : null;
        $this->logger->info('logout.completed', 'Local session cleared', ['providerLogout' => $logoutUrl !== null]);
        return $logoutUrl === null ? $redirect : $logoutUrl->withQuery(array_filter([
            'id_token_hint' => $session?->tokens->idToken,
            'post_logout_redirect_uri' => $redirect,
        ], static fn (?string $value): bool => $value !== null));
    }

    /** @throws AidError */
    public function logout(?string $redirectTo = null, bool $revoke = true): ?string
    {
        return $this->signOut($redirectTo, $revoke);
    }

    /** Whether the last sign-out actually revoked the refresh token. */
    public function lastSignOutRevoked(): bool
    {
        return $this->lastSignOutRevoked;
    }

    /**
     * Start a device sign-in (RFC 8628).
     *
     * Show the person `$auth->formattedUserCode` at `$auth->verificationUri`
     * (or open `$auth->verificationUriComplete`, which already carries the
     * code), then wait with {@see pollDeviceToken()}.
     *
     * @throws AidError
     */
    public function requestDeviceAuthorization(): AidDeviceAuthorization
    {
        $this->ensureOpen();
        $discovery = $this->discovery->get($this->issuer);
        $endpoint = self::endpoint($discovery, 'device_authorization_endpoint')->toString();
        try {
            $response = Oidc::postForm($this->transport, $endpoint, [
                'client_id' => $this->config->clientId,
                'scope' => $this->config->scope,
            ], $this->config->requestTimeoutSeconds);
        } catch (\Throwable $error) {
            throw new AidTokenError('Device authorization request failed', $error, retryable: true);
        }
        try {
            $payload = $response->jsonObject();
        } catch (\JsonException $error) {
            throw new AidTokenError(
                "Device authorization endpoint returned invalid JSON (HTTP {$response->status})",
                $error,
            );
        }
        if (!$response->isSuccess()) {
            $code = is_string($payload['error'] ?? null) ? $payload['error'] : null;
            $description = is_string($payload['error_description'] ?? null) ? " - {$payload['error_description']}" : '';
            throw new AidTokenError(
                'Device authorization endpoint error: ' . ($code ?? "HTTP {$response->status}") . $description,
                oauthError: $code,
                retryable: Http::isRetryableStatus($response->status),
            );
        }
        return Device::parseDeviceAuthorization($payload, ($this->nowMs)());
    }

    /**
     * Poll tokens for a device authorization until approval, denial, expiry or
     * {@see cancelDeviceAuthorization()}.
     *
     * `authorization_pending` keeps waiting, `slow_down` adds five seconds to
     * the interval (RFC 8628 section 3.5), and `access_denied` /
     * `expired_token` are terminal typed token errors carrying the OAuth code.
     * $onPoll reports every transition. Cancellation is cooperative in this
     * synchronous client: call {@see cancelDeviceAuthorization()} from $onPoll
     * (or from a signal handler), and the poll stops within a tenth of a
     * second. $intervalSeconds overrides the provider's interval, mainly for
     * tests.
     *
     * @param \Closure(AidDevicePollUpdate): void|null $onPoll
     * @throws AidError
     */
    public function pollDeviceToken(
        AidDeviceAuthorization $authorization,
        ?\Closure $onPoll = null,
        int|float|null $intervalSeconds = null,
    ): AidSession {
        $this->ensureOpen();
        if ($this->devicePolling) {
            throw new AidAuthenticationError('Device authorization polling is already in progress');
        }
        $interval = (float) ($intervalSeconds ?? $authorization->intervalSeconds);
        if (!is_finite($interval) || $interval <= 0) {
            throw new AidConfigurationError('intervalSeconds must be positive');
        }
        $this->devicePolling = true;
        $epoch = ++$this->deviceEpoch;
        $sessionEpoch = $this->sessionEpoch;
        try {
            $discovery = $this->discovery->get($this->issuer);
            $tokenUrl = self::endpoint($discovery, 'token_endpoint')->toString();
            while (true) {
                $this->throwIfDeviceCancelled($epoch);
                if (($this->nowMs)() >= $authorization->expiresAt) {
                    throw new AidTokenError('Device authorization expired', oauthError: 'expired_token');
                }
                try {
                    $response = Oidc::postForm($this->transport, $tokenUrl, [
                        'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
                        'device_code' => $authorization->deviceCode,
                        'client_id' => $this->config->clientId,
                    ], $this->config->requestTimeoutSeconds, $this->dpopHeaders('POST', $tokenUrl));
                } catch (\Throwable $error) {
                    throw new AidTokenError('Device token polling request failed', $error, retryable: true);
                }
                $this->throwIfDeviceCancelled($epoch);
                try {
                    $payload = $response->jsonObject();
                } catch (\JsonException $error) {
                    if (!$response->isSuccess()) {
                        throw new AidTokenError(
                            "Token endpoint error: HTTP {$response->status}",
                            $error,
                            retryable: Http::isRetryableStatus($response->status),
                        );
                    }
                    throw new AidTokenError("Token endpoint returned invalid JSON (HTTP {$response->status})", $error);
                }
                if (!$response->isSuccess()) {
                    $code = Device::deviceErrorFromPayload($payload);
                    if ($code === 'authorization_pending' || $code === 'slow_down') {
                        if ($code === 'slow_down') {
                            $interval += 5.0;
                        }
                        self::notifyDevicePoll($onPoll, new AidDevicePollUpdate(
                            $code === 'slow_down' ? AidDevicePollStatus::SlowDown : AidDevicePollStatus::Pending,
                            $interval,
                            $authorization->expiresAt,
                        ));
                        $this->throwIfDeviceCancelled($epoch);
                        if (($this->nowMs)() >= $authorization->expiresAt) {
                            throw new AidTokenError('Device authorization expired', oauthError: 'expired_token');
                        }
                        if ($this->deviceWait($interval, $epoch)) {
                            throw self::deviceCancelledError();
                        }
                        continue;
                    }
                    $errorField = is_string($payload['error'] ?? null) ? $payload['error'] : null;
                    $description = is_string($payload['error_description'] ?? null) ? " - {$payload['error_description']}" : '';
                    throw new AidTokenError(
                        'Token endpoint error: ' . ($errorField ?? "HTTP {$response->status}") . $description,
                        oauthError: $errorField,
                        retryable: Http::isRetryableStatus($response->status),
                    );
                }
                $tokens = Oidc::normalizeTokenResponse($payload, nowMs: ($this->nowMs)());
                $idToken = $tokens->idToken ?? throw new AidTokenError('Token response is missing "id_token"');
                $claims = $this->verifyClaims($discovery, $idToken, null, false, null);
                $this->throwIfDeviceCancelled($epoch);
                if ($this->sessionEpoch !== $sessionEpoch) {
                    throw self::deviceCancelledError();
                }
                $session = new AidSession(
                    Oidc::userFromClaims($claims),
                    $tokens,
                    authTime: self::authTime($claims),
                    issuer: $this->issuer,
                    clientId: $this->config->clientId,
                );
                $this->sessionEpoch++;
                $this->verifiedClaims = [$idToken, $claims];
                $this->saveSession($session, force: true);
                if ($this->deviceEpoch !== $epoch || $this->sessionEpoch !== $sessionEpoch + 1) {
                    throw self::deviceCancelledError();
                }
                self::notifyDevicePoll($onPoll, new AidDevicePollUpdate(
                    AidDevicePollStatus::ApprovedOnPhone,
                    $interval,
                    $authorization->expiresAt,
                ));
                $this->emit('login', ['session' => $session, 'method' => 'device']);
                $this->logger->info(
                    'device.completed',
                    'Device authorization approved and ID token verified',
                    ['subject' => $session->user->sub],
                );
                return $session;
            }
        } finally {
            if ($this->deviceEpoch === $epoch) {
                $this->devicePolling = false;
            }
        }
    }

    /** Stop an in-flight device poll. Returns whether one was running. */
    public function cancelDeviceAuthorization(): bool
    {
        return $this->cancelDevicePoll();
    }

    private function cancelDevicePoll(): bool
    {
        if (!$this->devicePolling) {
            return false;
        }
        $this->deviceEpoch++;
        $this->devicePolling = false;
        return true;
    }

    private static function deviceCancelledError(): AidError
    {
        return new AidError(AidErrorCode::Network, 'Device authorization polling was cancelled', retryable: false);
    }

    private function throwIfDeviceCancelled(int $epoch): void
    {
        if ($epoch !== $this->deviceEpoch) {
            throw self::deviceCancelledError();
        }
    }

    /** Wait $intervalSeconds in slices so a cooperative cancel lands promptly. Returns true when cancelled. */
    private function deviceWait(float $intervalSeconds, int $epoch): bool
    {
        $deadline = microtime(true) + $intervalSeconds;
        while (true) {
            if ($epoch !== $this->deviceEpoch) {
                return true;
            }
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0) {
                return $epoch !== $this->deviceEpoch;
            }
            usleep((int) (min(0.1, $remaining) * 1_000_000));
        }
    }

    /** @param \Closure(AidDevicePollUpdate): void|null $onPoll */
    private static function notifyDevicePoll(?\Closure $onPoll, AidDevicePollUpdate $update): void
    {
        if ($onPoll === null) {
            return;
        }
        try {
            $onPoll($update);
        } catch (\Throwable) {
            // An application callback must not break the authentication flow.
        }
    }

    private function ensureOpen(): void
    {
        if ($this->destroyed) {
            throw new AidAuthenticationError('AidClient has been destroyed');
        }
    }

    /**
     * Adopt tokens obtained elsewhere (a native browser, a backend).
     *
     * The ID token is verified against this client's issuer, audience and
     * keys before anything is stored, so a token minted for another client
     * is rejected. When $expectedUser is given, its sub must match the token.
     *
     * @throws AidError
     */
    public function importSession(#[\SensitiveParameter] AidTokens $tokens, ?AidUser $expectedUser = null): AidSession
    {
        $this->ensureOpen();
        if ($tokens->accessToken === '') {
            throw new AidTokenError('Imported tokens do not contain an access_token');
        }
        $idToken = $tokens->idToken;
        if ($idToken === null || $idToken === '') {
            throw new AidTokenError('Imported tokens do not contain an id_token');
        }
        $epoch = $this->sessionEpoch;
        $discovery = $this->discovery->get($this->issuer);
        $claims = $this->verifyClaims($discovery, $idToken, null, false, null);
        if ($expectedUser !== null && ($claims['sub'] ?? null) !== $expectedUser->sub) {
            throw new AidTokenError('Imported ID token subject does not match the expected user');
        }
        $stored = $tokens;
        if ($tokens->expiresAt === null && $tokens->expiresIn !== null) {
            $stored = new AidTokens(
                $tokens->accessToken,
                $tokens->tokenType,
                $tokens->idToken,
                $tokens->refreshToken,
                $tokens->expiresIn,
                ($this->nowMs)() + $tokens->expiresIn * 1000,
                $tokens->obtainedAt ?? ($this->nowMs)(),
                $tokens->scope,
            );
        }
        if ($this->sessionEpoch !== $epoch) {
            throw new AidAuthenticationError('Session ended or was replaced while the request was in progress');
        }
        $session = new AidSession(
            Oidc::userFromClaims($claims),
            $stored,
            authTime: self::authTime($claims),
            issuer: $this->issuer,
            clientId: $this->config->clientId,
        );
        $this->sessionEpoch++;
        $this->verifiedClaims = [$idToken, $claims];
        $this->saveSession($session, force: true);
        if ($this->sessionEpoch !== $epoch + 1) {
            throw new AidAuthenticationError('Session ended or was replaced while the request was in progress');
        }
        $this->emit('login', ['session' => $session, 'method' => 'import']);
        return $session;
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
            return ['DPoP' => $key->createProof($method, $url, $accessToken, ($this->nowMs)())];
        } catch (AidTokenError $error) {
            throw $error;
        } catch (\Throwable $error) {
            $this->dpopError = $error;
            throw new AidTokenError('Failed to create a DPoP proof', $error);
        }
    }

    /**
     * Refresh an expiring session while a state listener is attached.
     *
     * PHP is synchronous and usually short-lived, so there is no background
     * timer to arm: the check runs whenever the state is read, which is also
     * when an observer would look. A failed attempt is not retried for
     * thirty seconds, and the single-flight {@see refresh()} does the work.
     */
    private function maybeRefreshProactively(): void
    {
        if ($this->proactiveInProgress || $this->destroyed || $this->stateListeners === []) {
            return;
        }
        $session = $this->getSession();
        if ($session === null) {
            return;
        }
        $expiresAt = $session->tokens->expiresAt;
        if ($expiresAt === null || !is_finite($expiresAt) || $expiresAt <= 0) {
            return;
        }
        if (($session->tokens->refreshToken ?? '') === '') {
            return;
        }
        $now = ($this->nowMs)();
        if ($now >= $expiresAt) {
            // Already expired: the explicit refresh paths own this case, and
            // preempting them here would swallow the 'expired' state that
            // subscribers are supposed to observe first.
            return;
        }
        if ($now < $expiresAt - $this->config->refreshAheadSeconds * 1000) {
            return;
        }
        if ($this->lastProactiveAttemptMs !== null && $now - $this->lastProactiveAttemptMs < 30_000) {
            return;
        }
        $this->lastProactiveAttemptMs = $now;
        $this->proactiveInProgress = true;
        try {
            $this->refresh();
        } catch (AidError) {
            // The failure is already reported through the state and events.
        } finally {
            $this->proactiveInProgress = false;
        }
    }

    /**
     * Send a request, attaching the access token only to an allowed origin.
     *
     * On HTTP 401 the token is refreshed and the request sent once more.
     *
     * @param list<string>|null $allowedOrigins the redirect URI's origin by default
     * @param array<string, string> $headers
     * @throws \Throwable
     */
    public function authorizedRequest(
        string $method,
        string $url,
        ?array $allowedOrigins = null,
        array $headers = [],
        ?string $body = null,
        bool $retryOnUnauthorized = true,
        ?float $timeoutSeconds = null,
        int $maxBytes = Http::DEFAULT_MAX_RESPONSE_BYTES,
    ): HttpResponse {
        $send = function (?string $token, string $tokenType) use ($headers, $body, $method, $url, $timeoutSeconds, $maxBytes): HttpResponse {
            if ($token === null) {
                $requestHeaders = $headers;
            } else {
                $scheme = strtolower($tokenType) === 'dpop' ? 'DPoP' : 'Bearer';
                $requestHeaders = $this->dpopHeaders(strtoupper($method), $url, $token);
                $requestHeaders['Authorization'] = "{$scheme} {$token}";
                $requestHeaders += $headers;
            }
            return Http::request(
                $this->transport,
                $method,
                $url,
                $requestHeaders,
                $body,
                $timeoutSeconds ?? $this->config->requestTimeoutSeconds,
                $maxBytes,
            );
        };
        $origins = array_map(
            static fn (string $origin): ?string => Url::parse($origin)?->origin(),
            $allowedOrigins ?? [$this->config->redirectUri],
        );
        $target = Url::parse($url);
        $permitted = $target !== null && $target->isSecure() && in_array($target->origin(), $origins, true);
        $token = $permitted ? $this->getValidAccessToken() : null;
        $tokenType = $token === null ? 'Bearer' : ($this->getSession()?->tokens->tokenType ?? 'Bearer');
        $response = $send($token, $tokenType);
        if ($token === null || $response->status !== 401 || !$retryOnUnauthorized) {
            return $response;
        }
        try {
            $refreshedSession = $this->refresh();
        } catch (AidError) {
            return $response;
        }
        $refreshed = $refreshedSession->tokens->accessToken;
        return $refreshed === $token ? $response : $send($refreshed, $refreshedSession->tokens->tokenType);
    }

    /** Check the configuration against the live provider. */
    public function validateConfiguration(): AidConfigReport
    {
        $checks = Oidc::validateConfig($this->config)->checks;
        $add = static function (string $name, bool $ok, string $pass, string $fail) use (&$checks): void {
            $checks[] = new AidConfigCheck($name, $ok ? AidCheckStatus::Pass : AidCheckStatus::Fail, $ok ? $pass : $fail);
        };
        try {
            $document = $this->discovery->get($this->issuer, forceRefresh: true);
        } catch (AidError $error) {
            $add('discovery', false, '', 'Discovery failed: ' . $error->getMessage());
            return new AidConfigReport($checks);
        }
        $add('discovery', true, "Discovery succeeded for {$this->issuer}.", '');
        $methods = $document['code_challenge_methods_supported'] ?? null;
        $add(
            'pkce-s256',
            $methods === null || (is_array($methods) && in_array('S256', $methods, true)),
            'S256 PKCE supported.',
            'Provider does not advertise S256 PKCE.',
        );
        $add('jwks', isset($document['jwks_uri']), 'JWKS endpoint present.', 'jwks_uri is missing.');
        try {
            $this->signingAlgorithms($document);
            $add('signing-algorithm', true, 'Accepted asymmetric algorithm advertised.', '');
        } catch (AidError $error) {
            $add('signing-algorithm', false, '', $error->getMessage());
        }
        return new AidConfigReport($checks);
    }

    /** Remove every listener and cached claim, and stop any device poll. The stored session is kept. */
    public function destroy(): void
    {
        $this->destroyed = true;
        $this->cancelDevicePoll();
        $this->stateListeners = [];
        $this->eventListeners = [];
        $this->verifiedClaims = null;
    }

    /** @param array{state: string, nonce: string, codeVerifier: string, redirectUri: string, maxAgeSeconds?: int} $transaction */
    private function exchangeCode(#[\SensitiveParameter] string $code, #[\SensitiveParameter] array $transaction): AidSession
    {
        $discovery = $this->discovery->get($this->issuer);
        $tokenUrl = self::endpoint($discovery, 'token_endpoint')->toString();
        $tokens = Oidc::requestTokens(
            $this->transport,
            $tokenUrl,
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $transaction['redirectUri'],
                'client_id' => $this->config->clientId,
                'code_verifier' => $transaction['codeVerifier'],
            ],
            $this->config->requestTimeoutSeconds,
            'Token endpoint request failed',
            headers: $this->dpopHeaders('POST', $tokenUrl),
            nowMs: ($this->nowMs)(),
        );
        $idToken = $tokens->idToken ?? throw new AidTokenError('Token response is missing "id_token"');
        $claims = $this->verifyClaims($discovery, $idToken, $transaction['nonce'], true, $transaction['maxAgeSeconds'] ?? null);
        $this->verifiedClaims = [$idToken, $claims];
        return new AidSession(
            Oidc::userFromClaims($claims),
            $tokens,
            $transaction['nonce'],
            self::authTime($claims),
            $this->issuer,
            $this->config->clientId,
        );
    }

    private function performRefresh(AidSession $session): AidSession
    {
        $refreshToken = $session->tokens->refreshToken;
        if ($refreshToken === null) {
            $this->clearSession('local');
            throw new AidAuthenticationError('The current session does not contain a refresh token');
        }
        $epoch = $this->sessionEpoch;
        try {
            $discovery = $this->discovery->get($this->issuer);
            Oidc::assertRefreshSupported($discovery);
            $endpoint = self::endpoint($discovery, 'token_endpoint')->toString();
            $this->setState(new AidSessionState(AidSessionStatus::Refreshing, $session));
            $form = [
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken,
                'client_id' => $this->config->clientId,
            ];
            if ($session->tokens->scope !== null) {
                $form['scope'] = $session->tokens->scope;
            }
            $tokens = Oidc::requestTokens(
                $this->transport,
                $endpoint,
                $form,
                $this->config->requestTimeoutSeconds,
                'Token refresh request failed',
                $refreshToken,
                headers: $this->dpopHeaders('POST', $endpoint),
                nowMs: ($this->nowMs)(),
            );
            $user = $session->user;
            $authTime = $session->authTime;
            if ($tokens->idToken !== null) {
                $claims = $this->verifySessionIdToken($discovery, $tokens->idToken, $session->nonce, $user->sub);
                $user = Oidc::userFromClaims($claims);
                $authTime = self::authTime($claims) ?? $authTime;
            } else {
                $tokens = $tokens->withIdToken($session->tokens->idToken);
            }
        } catch (AidError $error) {
            return $this->recoverFromFailedRefresh($session, $epoch, $error);
        }
        // Another process may have signed out; saving now would undo that.
        if ($this->sessionEpoch !== $epoch || $this->getSession() === null) {
            $this->setState(new AidSessionState(AidSessionStatus::Unauthenticated));
            throw new AidAuthenticationError('Session ended while the token refresh was in progress');
        }
        $refreshed = new AidSession($user, $tokens, $session->nonce, $authTime);
        $this->saveSession($refreshed);
        $this->emit('refresh', ['session' => $refreshed, 'rotated' => $tokens->refreshToken !== $refreshToken]);
        return $refreshed;
    }

    /** @throws AidError */
    private function recoverFromFailedRefresh(AidSession $session, int $epoch, AidError $error): AidSession
    {
        $current = $this->sessionEpoch === $epoch ? $this->getSession() : null;
        $rejected = $error instanceof AidTokenError && $error->oauthError === 'invalid_grant';
        if ($rejected && $current !== null && self::isRotationOf($current, $session)) {
            // Another process rotated the token first. Its session is the valid one.
            $this->updateState($current);
            return $current;
        }
        $this->emit('error', ['operation' => 'refresh', 'error' => $error]);
        if ($rejected) {
            $this->clearSession('invalid-grant');
        } elseif ($current === null) {
            $this->setState(new AidSessionState(AidSessionStatus::Unauthenticated));
        } else {
            $this->setState(new AidSessionState(AidSessionStatus::RefreshFailed, $current, error: $error));
        }
        throw $error;
    }

    /** Whether $current is the same user's session with newer tokens than $previous. */
    private static function isRotationOf(AidSession $current, AidSession $previous): bool
    {
        return $current->user->sub === $previous->user->sub
            && ($current->tokens->refreshToken !== $previous->tokens->refreshToken
                || $current->tokens->accessToken !== $previous->tokens->accessToken);
    }

    /**
     * Verify an ID token that must belong to the current user.
     *
     * The nonce is optional here: OpenID Connect Core 12.2 lets a refreshed ID
     * token omit it.
     *
     * @param array<string, mixed> $discovery
     * @return array<string, mixed>
     * @throws AidError
     */
    private function verifySessionIdToken(
        array $discovery,
        #[\SensitiveParameter] string $idToken,
        ?string $nonce,
        string $sub,
    ): array {
        $claims = $this->verifyClaims($discovery, $idToken, $nonce, false, null);
        if ($claims['sub'] !== $sub) {
            throw new AidTokenError('ID token subject does not match the current session');
        }
        $this->verifiedClaims = [$idToken, $claims];
        return $claims;
    }

    /**
     * @param array<string, mixed> $discovery
     * @return array<string, mixed>
     * @throws AidError
     */
    private function verifyClaims(
        array $discovery,
        #[\SensitiveParameter] string $idToken,
        ?string $nonce,
        bool $nonceRequired,
        ?int $maxAgeSeconds,
    ): array {
        return IdToken::verifyIdToken(
            $idToken,
            self::endpoint($discovery, 'jwks_uri')->toString(),
            $this->issuer,
            $this->config->clientId,
            $this->jwksCache,
            $nonce,
            $nonceRequired,
            $this->config->clockSkewSeconds,
            $maxAgeSeconds,
            $this->signingAlgorithms($discovery),
            ($this->nowMs)() / 1000,
        );
    }

    /**
     * @param array<string, mixed> $discovery
     * @return list<string>
     * @throws AidTokenError
     */
    private function signingAlgorithms(array $discovery): array
    {
        return IdToken::resolveSigningAlgorithms(
            $discovery['id_token_signing_alg_values_supported'] ?? null,
            $this->config->allowedSigningAlgorithms,
        );
    }

    /**
     * @param array<string, mixed> $discovery
     * @throws AidDiscoveryError
     */
    private static function endpoint(array $discovery, string $name): Url
    {
        $value = $discovery[$name] ?? null;
        return (is_string($value) ? Url::parse($value) : null)
            ?? throw new AidDiscoveryError("Discovery document is missing \"{$name}\"");
    }

    /** @param array<string, mixed> $claims */
    private static function authTime(array $claims): ?int
    {
        $value = $claims['auth_time'] ?? null;
        return is_int($value) || (is_float($value) && is_finite($value)) ? (int) $value : null;
    }

    private function needsRefresh(AidSession $session, ?int $leewaySeconds): bool
    {
        $leeway = $leewaySeconds ?? $this->config->leewaySeconds;
        if ($leeway < 0) {
            throw new AidConfigurationError('leewaySeconds must be non-negative');
        }
        return Session::shouldRefreshToken(
            $session->tokens,
            $leeway,
            $this->config->unknownExpiryRefreshIntervalMs,
            ($this->nowMs)(),
        );
    }

    /**
     * Revoke one refresh token. Returns whether the provider accepted it;
     * failures are logged, never thrown, because the local session is already
     * cleared by the time this runs.
     */
    private function revoke(string $endpoint, #[\SensitiveParameter] string $refreshToken): bool
    {
        try {
            $response = Oidc::postForm($this->transport, $endpoint, [
                'token' => $refreshToken,
                'client_id' => $this->config->clientId,
                'token_type_hint' => 'refresh_token',
            ], $this->config->requestTimeoutSeconds, $this->dpopHeaders('POST', $endpoint));
            if (!$response->isSuccess()) {
                $this->logger->warn('logout.revoke_failed', 'Token revocation failed; local session cleared');
                return false;
            }
            return true;
        } catch (\Throwable) {
            $this->logger->warn('logout.revoke_failed', 'Token revocation failed; local session cleared');
            return false;
        }
    }

    private function saveSession(AidSession $session, bool $force = false): void
    {
        $stamped = new AidSession(
            $session->user,
            $session->tokens,
            $session->nonce,
            $session->authTime,
            $this->issuer,
            $this->config->clientId,
        );
        $existing = $force ? null : $this->getSession();
        if (
            $existing !== null
            && $existing->user->sub === $stamped->user->sub
            && $existing->tokens->obtainedAt !== null
            && $stamped->tokens->obtainedAt !== null
            && $stamped->tokens->obtainedAt < $existing->tokens->obtainedAt
        ) {
            // Slow work must not replace tokens that were issued after it started.
            $this->updateState($existing);
            return;
        }
        $this->store($this->sessionKey, $stamped->toArray(), 'Failed to persist session');
        $this->updateState($stamped);
    }

    /**
     * @param array<string, mixed> $value
     * @throws AidStorageError
     */
    private function store(string $key, #[\SensitiveParameter] array $value, string $failureMessage): void
    {
        try {
            $this->storage->set($key, Json::encodeObject($value));
        } catch (\Throwable $error) {
            throw new AidStorageError($failureMessage, $error);
        }
    }

    private function clearSession(string $reason): void
    {
        $this->sessionEpoch++;
        $this->verifiedClaims = null;
        $this->storage->remove($this->sessionKey);
        $this->setState(new AidSessionState(AidSessionStatus::Unauthenticated));
        $this->emit('logout', ['reason' => $reason]);
    }

    private function updateState(?AidSession $session): AidSessionState
    {
        return $this->setState(Session::deriveSessionState($session, $this->config->leewaySeconds, ($this->nowMs)()));
    }

    private function setState(AidSessionState $next): AidSessionState
    {
        $previous = $this->state;
        if (
            $previous->status === $next->status
            && $previous->session?->tokens->accessToken === $next->session?->tokens->accessToken
            && $previous->session?->user->sub === $next->session?->user->sub
        ) {
            return $previous;
        }
        $this->state = $next;
        self::notify($this->stateListeners, $next);
        return $next;
    }

    /** @param array<string, mixed> $payload */
    private function emit(string $event, array $payload): void
    {
        self::notify($this->eventListeners[$event] ?? [], $payload);
    }

    /**
     * @template T
     * @param array<int, \Closure(T): void> $listeners
     * @param T $payload
     */
    private static function notify(array $listeners, mixed $payload): void
    {
        foreach ($listeners as $listener) {
            try {
                $listener($payload);
            } catch (\Throwable) {
                // An application listener must not break the authentication flow.
            }
        }
    }

    /**
     * @return array{state: string, nonce: string, codeVerifier: string, redirectUri: string, createdAt: int,
     *     maxAgeSeconds?: int, returnTo?: string}|null
     */
    private function loadTransaction(): ?array
    {
        $raw = $this->storage->get($this->transactionKey);
        if ($raw === null || $raw === '') {
            return null;
        }
        try {
            $data = Json::decodeObject($raw);
            $text = static function (string $name) use ($data): string {
                $value = $data[$name] ?? null;
                return is_string($value) && $value !== ''
                    ? $value
                    : throw new \UnexpectedValueException("Transaction is missing \"{$name}\"");
            };
            $createdAt = $data['createdAt'] ?? null;
            if (!is_int($createdAt) && !is_float($createdAt)) {
                throw new \UnexpectedValueException('Transaction is missing "createdAt"');
            }
            $transaction = [
                'state' => $text('state'),
                'nonce' => $text('nonce'),
                'codeVerifier' => $text('codeVerifier'),
                'redirectUri' => $text('redirectUri'),
                'createdAt' => (int) $createdAt,
            ];
            if (is_int($data['maxAgeSeconds'] ?? null)) {
                $transaction['maxAgeSeconds'] = $data['maxAgeSeconds'];
            }
            if (is_string($data['returnTo'] ?? null)) {
                // Storage may be writable by others, so the destination is validated again.
                $transaction['returnTo'] = (string) Redirect::normalizeReturnTo(
                    $data['returnTo'],
                    $transaction['redirectUri'],
                    $this->config->additionalRedirectOrigins,
                );
            }
            return $transaction;
        } catch (\JsonException | \UnexpectedValueException | AidConfigurationError) {
            $this->storage->remove($this->transactionKey);
            return null;
        }
    }

    /** @param array{createdAt: int} $transaction */
    private function isTransactionExpired(array $transaction): bool
    {
        $age = ($this->nowMs)() - $transaction['createdAt'];
        return $age < 0 || $age > $this->config->transactionTtlMs;
    }

    private function isConfiguredIssuer(string $issuer): bool
    {
        try {
            return Redirect::normalizeIssuer($issuer) === $this->issuer;
        } catch (AidError) {
            return false;
        }
    }

    /**
     * @return array<string, string>
     * @throws AidConfigurationError
     */
    private static function normalizeOptions(AidAuthorizationOptions $options): array
    {
        $out = [];
        $lists = [
            'prompt' => is_string($options->prompt)
                ? preg_split('/\s+/', trim($options->prompt)) ?: []
                : $options->prompt,
            'acr_values' => $options->acrValues,
            'ui_locales' => $options->uiLocales,
        ];
        foreach ($lists as $name => $values) {
            if ($values === null) {
                continue;
            }
            foreach ($values as $value) {
                if (preg_match('/^[^\x00-\x20\x7f]+$/D', $value) !== 1) {
                    throw new AidConfigurationError("{$name} must contain non-empty space-free values");
                }
            }
            if ($values === []) {
                throw new AidConfigurationError("{$name} must contain non-empty space-free values");
            }
            $out[$name] = implode(' ', $values);
        }
        if ($options->loginHint !== null) {
            if (trim($options->loginHint) === '' || preg_match('/[\x00-\x1f\x7f]/', $options->loginHint) === 1) {
                throw new AidConfigurationError('loginHint must be non-empty with no control characters');
            }
            $out['login_hint'] = $options->loginHint;
        }
        if ($options->maxAge !== null) {
            if ($options->maxAge < 0) {
                throw new AidConfigurationError('maxAge must be a non-negative integer');
            }
            $out['max_age'] = (string) $options->maxAge;
        }
        foreach ($options->additionalParameters as $name => $value) {
            if (
                preg_match('/^[A-Za-z][A-Za-z0-9_.:-]*$/D', (string) $name) !== 1
                || in_array(strtolower((string) $name), Oidc::RESERVED_PARAMETERS, true)
            ) {
                throw new AidConfigurationError("additionalParameters cannot override reserved parameter: {$name}");
            }
            if ($value === '' || preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
                throw new AidConfigurationError("additionalParameters.{$name} must be non-empty with no control characters");
            }
            $out[$name] = $value;
        }
        return $out;
    }
}
