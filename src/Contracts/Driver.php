<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Contracts;

use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Quota;
use JeffersonGoncalves\IpReputation\Reputation;

interface Driver
{
    /**
     * Ask the provider about one IP. No caching here: IpReputation::check() caches.
     *
     * @throws QuotaExceeded when the provider's quota has no room left
     */
    public function lookup(string $ip): Reputation;

    /** The quota this driver spends, or null when it has no limits. */
    public function quota(): ?Quota;
}
