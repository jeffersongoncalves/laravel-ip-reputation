<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Support\Manager;
use InvalidArgumentException;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Drivers\VirusTotalDriver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;

/**
 * @method Reputation lookup(string $ip) uncached call on the default driver
 * @method Quota|null quota() the default driver's quota
 */
class IpReputation extends Manager
{
    public function getDefaultDriver(): string
    {
        return (string) $this->config->get('ip-reputation.driver', 'virustotal');
    }

    /**
     * Reputation of one public IP, from the cache when it was checked within
     * cache_ttl. $fresh skips the cache (and spends quota).
     *
     * @throws InvalidArgumentException for anything but a public IPv4/IPv6 address
     * @throws QuotaExceeded when the driver has no requests left
     */
    public function check(string $ip, bool $fresh = false, ?string $driver = null): Reputation
    {
        if (! self::isPublic($ip)) {
            throw new InvalidArgumentException("[{$ip}] is not a public IP address.");
        }

        $driver ??= $this->getDefaultDriver();
        $key = "ip-reputation:result:{$driver}:{$ip}";

        if (! $fresh && is_array($cached = $this->cache()->get($key))) {
            return Reputation::fromArray($cached);
        }

        $reputation = $this->driver($driver)->lookup($ip);
        $this->cache()->put($key, $reputation->toArray(), (int) $this->config->get('ip-reputation.cache_ttl', 86400));

        return $reputation;
    }

    /** The cached result, without ever calling the API. */
    public function cached(string $ip, ?string $driver = null): ?Reputation
    {
        $driver ??= $this->getDefaultDriver();
        $cached = $this->cache()->get("ip-reputation:result:{$driver}:{$ip}");

        return is_array($cached) ? Reputation::fromArray($cached) : null;
    }

    /** Whether the driver can take one more lookup right now. */
    public function available(?string $driver = null): bool
    {
        return $this->driver($driver)->quota()?->available() ?? true;
    }

    public static function isPublic(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /** @return Driver */
    public function driver($driver = null)
    {
        return parent::driver($driver);
    }

    protected function createVirustotalDriver(): VirusTotalDriver
    {
        /** @var array{api_key?: string|null, base_url?: string, timeout?: int, limits?: array<string, int|null>} $config */
        $config = (array) $this->config->get('ip-reputation.drivers.virustotal', []);

        return new VirusTotalDriver(
            http: $this->container->make(Http::class),
            quota: new Quota($this->cache(), 'virustotal', $config['limits'] ?? []),
            apiKey: $config['api_key'] ?? null,
            baseUrl: $config['base_url'] ?? 'https://www.virustotal.com/api/v3',
            timeout: (int) ($config['timeout'] ?? 10),
        );
    }

    private function cache(): Repository
    {
        return $this->container->make('cache')->store($this->config->get('ip-reputation.cache_store'));
    }
}
