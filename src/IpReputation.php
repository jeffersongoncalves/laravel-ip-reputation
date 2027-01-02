<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Manager;
use InvalidArgumentException;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Drivers\AbuseIpDbDriver;
use JeffersonGoncalves\IpReputation\Drivers\CrowdSecDriver;
use JeffersonGoncalves\IpReputation\Drivers\GreyNoiseDriver;
use JeffersonGoncalves\IpReputation\Drivers\HttpDriver;
use JeffersonGoncalves\IpReputation\Drivers\IpQualityScoreDriver;
use JeffersonGoncalves\IpReputation\Drivers\OtxDriver;
use JeffersonGoncalves\IpReputation\Drivers\ShodanDriver;
use JeffersonGoncalves\IpReputation\Drivers\VirusTotalDriver;
use JeffersonGoncalves\IpReputation\Drivers\VpnDetectionDriver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;

/**
 * @method Reputation lookup(string $ip) uncached call on the default driver
 * @method Quota|null quota() the default driver's quota
 */
class IpReputation extends Manager
{
    /** @var array<string, class-string<HttpDriver>> bundled drivers by config name */
    public const DRIVERS = [
        'virustotal' => VirusTotalDriver::class,
        'abuseipdb' => AbuseIpDbDriver::class,
        'greynoise' => GreyNoiseDriver::class,
        'otx' => OtxDriver::class,
        'shodan' => ShodanDriver::class,
        'ipqualityscore' => IpQualityScoreDriver::class,
        'crowdsec' => CrowdSecDriver::class,
        'vpndetection' => VpnDetectionDriver::class,
    ];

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

    /**
     * BGP prefix, origin AS and registry country of one public IP, from
     * RIPEstat (no key). Cached for network.cache_ttl; $fresh skips the cache.
     *
     * @throws InvalidArgumentException for anything but a public IPv4/IPv6 address
     * @throws RequestException when RIPEstat fails
     */
    public function network(string $ip, bool $fresh = false): Network
    {
        if (! self::isPublic($ip)) {
            throw new InvalidArgumentException("[{$ip}] is not a public IP address.");
        }

        $key = "ip-reputation:network:{$ip}";

        if (! $fresh && is_array($cached = $this->cache()->get($key))) {
            return Network::fromArray($cached);
        }

        $config = (array) $this->config->get('ip-reputation.network', []);
        $base = rtrim((string) ($config['base_url'] ?? 'https://stat.ripe.net/data'), '/');
        $query = array_filter(['resource' => $ip, 'sourceapp' => $config['sourceapp'] ?? null]);
        $client = fn () => $this->container->make(Http::class)->acceptJson()->timeout((int) ($config['timeout'] ?? 10));

        $prefix = (array) $client()->get("{$base}/prefix-overview/data.json", $query)->throw()->json('data', []);
        $geo = (array) ($client()->get("{$base}/rir-geo/data.json", $query)->throw()->json('data.located_resources.0') ?? []);
        $as = (array) ($prefix['asns'][0] ?? []);

        $network = new Network(
            ip: $ip,
            announced: (bool) ($prefix['announced'] ?? false),
            prefix: isset($prefix['resource']) && ($prefix['announced'] ?? false) ? (string) $prefix['resource'] : null,
            asn: isset($as['asn']) ? (int) $as['asn'] : null,
            asName: isset($as['holder']) ? (string) $as['holder'] : null,
            registryCountry: isset($geo['location']) ? (string) $geo['location'] : null,
            registryBlock: isset($geo['resource']) ? (string) $geo['resource'] : null,
            checkedAt: CarbonImmutable::now(),
        );

        $this->cache()->put($key, $network->toArray(), (int) ($config['cache_ttl'] ?? 604800));

        return $network;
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

    /** extend() wins, then the bundled drivers, each with its own quota counters. */
    protected function createDriver($driver)
    {
        if (isset($this->customCreators[$driver]) || ! isset(self::DRIVERS[$driver])) {
            return parent::createDriver($driver);
        }

        $config = (array) $this->config->get("ip-reputation.drivers.{$driver}", []);
        $class = self::DRIVERS[$driver];

        return new $class(
            $this->container->make(Http::class),
            new Quota($this->cache(), $driver, (array) ($config['limits'] ?? [])),
            $driver,
            $config,
        );
    }

    private function cache(): Repository
    {
        return $this->container->make('cache')->store($this->config->get('ip-reputation.cache_store'));
    }
}
