<?php

declare(strict_types=1);

namespace AceId\Errors;

/** Error categories, shared by every Ace ID SDK. */
enum AidErrorCategory: string
{
    case Configuration = 'configuration';
    case Discovery = 'discovery';
    case Callback = 'callback';
    case Token = 'token';
    case Authentication = 'authentication';
    case Session = 'session';
    case Profile = 'profile';
    case Network = 'network';
    case Storage = 'storage';
}
