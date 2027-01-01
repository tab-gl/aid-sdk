<?php

declare(strict_types=1);

namespace AceId\Types;

/**
 * Polling state machine: Pending, then (SlowDown), then ApprovedOnPhone.
 *
 * `Pending` covers both browser approval and GitHub-style mobile verification
 * (the signed-in Ace ID app confirms with a number match) — on the wire both
 * are `authorization_pending`, so the SDK sees one state. `SlowDown` means the
 * provider asked for a longer interval; the SDK has already added five
 * seconds. `ApprovedOnPhone` means the token exchange succeeded and a session
 * was stored.
 */
enum AidDevicePollStatus: string
{
    case Pending = 'Pending';
    case SlowDown = 'SlowDown';
    case ApprovedOnPhone = 'ApprovedOnPhone';
}
