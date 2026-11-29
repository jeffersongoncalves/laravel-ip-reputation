<?php

namespace JeffersonGoncalves\IpReputation\Tests;

use JeffersonGoncalves\IpReputation\IpReputationServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [
            IpReputationServiceProvider::class,
        ];
    }
}
