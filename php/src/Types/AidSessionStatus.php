<?php

declare(strict_types=1);

namespace AceId\Types;

/** Lifecycle state of the stored session. */
enum AidSessionStatus: string
{
    case Authenticated = 'authenticated';
    case Unauthenticated = 'unauthenticated';
    case Refreshing = 'refreshing';
    case Expired = 'expired';
    case RefreshFailed = 'refresh-failed';
}
