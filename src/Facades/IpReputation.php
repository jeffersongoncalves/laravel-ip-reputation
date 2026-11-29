<?php

namespace JeffersonGoncalves\IpReputation\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @see \JeffersonGoncalves\IpReputation\IpReputation
 */
class IpReputation extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'laravel-ip-reputation';
    }
}
