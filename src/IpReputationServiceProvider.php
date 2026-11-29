<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use JeffersonGoncalves\IpReputation\Commands\CheckCommand;
use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

class IpReputationServiceProvider extends PackageServiceProvider
{
    public function configurePackage(Package $package): void
    {
        $package
            ->name('laravel-ip-reputation')
            ->hasConfigFile()
            ->hasCommand(CheckCommand::class);
    }

    public function packageRegistered(): void
    {
        // scoped: Octane workers get a fresh manager (and config) per request.
        $this->app->scoped(IpReputation::class, fn ($app) => new IpReputation($app));
        $this->app->alias(IpReputation::class, 'laravel-ip-reputation');
    }
}
