<?php

declare(strict_types=1);

namespace AceId\Http;

/** An OIDC endpoint answered with a redirect, which could lead to an internal host. */
final class RedirectNotAllowedException extends \RuntimeException
{
    public function __construct(public readonly int $status)
    {
        parent::__construct(
            "Unexpected HTTP redirect ({$status}) from OIDC endpoint; redirects are disabled for SSRF protection",
        );
    }
}
