<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Exceptions;

use RuntimeException;

class QuotaExceeded extends RuntimeException
{
    /**
     * @param  string  $window  per_minute, per_day or per_month
     * @param  int  $retryAfter  seconds until that window resets
     */
    public function __construct(
        public readonly string $provider,
        public readonly string $window,
        public readonly int $retryAfter,
    ) {
        parent::__construct("{$provider} {$window} quota exceeded, retry in {$retryAfter}s.");
    }
}
