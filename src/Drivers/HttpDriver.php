<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Quota;
use JeffersonGoncalves\IpReputation\Reputation;
use RuntimeException;
use Throwable;

/**
 * What every bundled driver shares: the API key check, one quota slot per
 * lookup, a 429 turned into QuotaExceeded, and a 404 read as "the provider
 * knows nothing bad about this IP" (a clean result, not an error).
 */
abstract class HttpDriver implements Driver
{
    /** Window a 429 most likely means for this provider. */
    protected string $rateLimitWindow = 'per_minute';

    protected bool $needsKey = true;

    /**
     * @param  array<string, mixed>  $config  ip-reputation.drivers.<name>
     */
    public function __construct(
        protected readonly Http $http,
        protected readonly Quota $quota,
        protected readonly string $name,
        protected readonly array $config = [],
    ) {}

    abstract protected function request(string $ip): Response;

    /** @param  array<string, mixed>  $json  the response body, [] on a 404 */
    abstract protected function map(string $ip, array $json): Reputation;

    public function lookup(string $ip): Reputation
    {
        if ($this->needsKey && blank($this->apiKey())) {
            throw new RuntimeException("{$this->name} API key missing: set ip-reputation.drivers.{$this->name}.api_key.");
        }

        $this->quota->consume();
        $response = $this->request($ip);

        if ($response->status() === 429) {
            $this->quota->exhaust($this->rateLimitWindow);

            throw new QuotaExceeded($this->name, $this->rateLimitWindow, $this->retryAfter($response));
        }

        if ($response->status() === 404) {
            return $this->map($ip, []);
        }

        $response->throw();

        return $this->map($ip, (array) $response->json());
    }

    public function quota(): Quota
    {
        return $this->quota;
    }

    protected function client(): PendingRequest
    {
        return $this->http->acceptJson()->timeout((int) ($this->config['timeout'] ?? 10));
    }

    protected function apiKey(): string
    {
        return (string) ($this->config['api_key'] ?? '');
    }

    protected function baseUrl(string $default): string
    {
        return rtrim((string) ($this->config['base_url'] ?? $default), '/');
    }

    protected function retryAfter(Response $response): int
    {
        $header = $response->header('Retry-After');

        return is_numeric($header) && (int) $header > 0 ? (int) $header : $this->quota->resetsIn($this->rateLimitWindow);
    }

    /**
     * A Reputation with this driver's name and now as checkedAt; every
     * count defaults to 0 and every detail to null.
     *
     * @param  array<string, mixed>  $fields  Reputation constructor arguments by name
     */
    protected function reputation(string $ip, array $fields = []): Reputation
    {
        return new Reputation(...[
            'ip' => $ip,
            'provider' => $this->name,
            'malicious' => 0,
            'suspicious' => 0,
            'harmless' => 0,
            'undetected' => 0,
            'score' => null,
            'country' => null,
            'asn' => null,
            'asOwner' => null,
            'network' => null,
            'analyzedAt' => null,
            'checkedAt' => CarbonImmutable::now(),
            ...$fields,
        ]);
    }

    /** A provider date (ISO 8601, "Y-m-d H:i:s" or a timestamp), null when missing or unreadable. */
    protected function date(mixed $value): ?CarbonImmutable
    {
        if ($value === null || $value === '') {
            return null;
        }

        try {
            return is_numeric($value) ? CarbonImmutable::createFromTimestampUTC((int) $value) : CarbonImmutable::parse((string) $value);
        } catch (Throwable) {
            return null;
        }
    }

    /** "AS15169", "AS15169 Google LLC" or 15169 → 15169. */
    protected function asn(mixed $value): ?int
    {
        return preg_match('/(\d+)/', (string) $value, $m) === 1 ? (int) $m[1] : null;
    }

    /** @param  array<string, mixed>  $data */
    protected function string(array $data, string $key): ?string
    {
        $value = data_get($data, $key);

        return is_scalar($value) && (string) $value !== '' ? (string) $value : null;
    }
}
