<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Facades;

use Illuminate\Support\Facades\Facade;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * @method static Reputation check(string $ip, bool $fresh = false, ?string $driver = null)
 * @method static Reputation|null cached(string $ip, ?string $driver = null)
 * @method static \JeffersonGoncalves\IpReputation\Network network(string $ip, bool $fresh = false)
 * @method static bool available(?string $driver = null)
 * @method static bool isPublic(string $ip)
 * @method static Driver driver(?string $driver = null)
 * @method static \JeffersonGoncalves\IpReputation\IpReputation extend(string $driver, \Closure $callback)
 *
 * @see \JeffersonGoncalves\IpReputation\IpReputation
 */
class IpReputation extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \JeffersonGoncalves\IpReputation\IpReputation::class;
    }
}
