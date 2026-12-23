<?php

declare(strict_types=1);

namespace AceId\Types;

/** How usable the stored session is right now. */
enum AidSessionHealth: string
{
    case Valid = 'valid';
    case Expiring = 'expiring';
    case Expired = 'expired';
    case Unknown = 'unknown';
    case Unauthenticated = 'unauthenticated';
    case RefreshFailed = 'refresh-failed';
}
