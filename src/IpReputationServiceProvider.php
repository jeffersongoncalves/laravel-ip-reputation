<?php

namespace JeffersonGoncalves\IpReputation;

use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

class IpReputationServiceProvider extends PackageServiceProvider
{
    public function configurePackage(Package $package): void
    {
        $package
            ->name('laravel-ip-reputation')
            ->hasConfigFile()
            ->hasViews()
            ->hasMigrations();
    }
}
