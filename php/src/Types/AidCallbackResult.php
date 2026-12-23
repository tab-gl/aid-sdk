<?php

declare(strict_types=1);

namespace AceId\Types;

/** The outcome of a completed sign-in. */
final class AidCallbackResult
{
    public readonly AidUser $user;
    public readonly AidTokens $tokens;

    /** @param string|null $returnTo the validated destination passed to createAuthorizationRequest() */
    public function __construct(public readonly AidSession $session, public readonly ?string $returnTo = null)
    {
        $this->user = $session->user;
        $this->tokens = $session->tokens;
    }
}
