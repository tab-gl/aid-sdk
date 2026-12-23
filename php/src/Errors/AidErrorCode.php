<?php

declare(strict_types=1);

namespace AceId\Errors;

/** Stable error codes, shared by every Ace ID SDK. */
enum AidErrorCode: string
{
    case Configuration = 'CONFIGURATION_ERROR';
    case Discovery = 'DISCOVERY_ERROR';
    case Callback = 'CALLBACK_ERROR';
    case Token = 'TOKEN_ERROR';
    case Authentication = 'AUTHENTICATION_ERROR';
    case Session = 'SESSION_ERROR';
    case Profile = 'PROFILE_ERROR';
    case Network = 'NETWORK_ERROR';
    case Storage = 'STORAGE_ERROR';

    public function category(): AidErrorCategory
    {
        return match ($this) {
            self::Configuration => AidErrorCategory::Configuration,
            self::Discovery => AidErrorCategory::Discovery,
            self::Callback => AidErrorCategory::Callback,
            self::Token => AidErrorCategory::Token,
            self::Authentication => AidErrorCategory::Authentication,
            self::Session => AidErrorCategory::Session,
            self::Profile => AidErrorCategory::Profile,
            self::Network => AidErrorCategory::Network,
            self::Storage => AidErrorCategory::Storage,
        };
    }

    /** What an application or its operator can do about the error. */
    public function recovery(): string
    {
        return match ($this) {
            self::Configuration => 'Verify issuer, clientId, redirectUri, and SDK options using validateConfiguration().',
            self::Discovery => 'Confirm the issuer URL is reachable and serves a valid /.well-known/openid-configuration document.',
            self::Callback => 'Start a fresh sign-in flow and confirm the registered redirect URI matches the callback URL.',
            self::Token => 'Re-authenticate if the grant expired or was revoked; retry only when isRetryable() is true.',
            self::Authentication => 'Prompt the user to sign in again.',
            self::Session => 'Clear local session state and ask the user to sign in again.',
            self::Profile => 'Retry fetching the profile if retryable, or verify the provider exposes a userinfo_endpoint.',
            self::Network => 'Check connectivity and retry with backoff once the network or provider recovers.',
            self::Storage => 'Verify storage permissions or supply another AidStorageInterface implementation.',
        };
    }
}
