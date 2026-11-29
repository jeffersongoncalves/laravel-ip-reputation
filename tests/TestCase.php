<?php

namespace JeffersonGoncalves\IpReputation\Tests;

use JeffersonGoncalves\IpReputation\IpReputationServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [IpReputationServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('ip-reputation.drivers.virustotal.api_key', 'test-key');
    }
}
