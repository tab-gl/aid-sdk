<?php

declare(strict_types=1);

namespace AceId\Types;

/** Outcome of one configuration check. */
enum AidCheckStatus: string
{
    case Pass = 'pass';
    case Warn = 'warn';
    case Fail = 'fail';
}
