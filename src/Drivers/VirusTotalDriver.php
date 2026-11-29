<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\Factory as Http;
use JeffersonGoncalves\IpReputation\Contracts\Driver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Quota;
use JeffersonGoncalves\IpReputation\Reputation;
use RuntimeException;

/**
 * GET /ip_addresses/{ip} — https://docs.virustotal.com/reference/ip-info
 */
class VirusTotalDriver implements Driver
{
    public function __construct(
        private readonly Http $http,
        private readonly Quota $quota,
        private readonly ?string $apiKey,
        private readonly string $baseUrl = 'https://www.virustotal.com/api/v3',
        private readonly int $timeout = 10,
    ) {}

    public function lookup(string $ip): Reputation
    {
        if (blank($this->apiKey)) {
            throw new RuntimeException('VirusTotal API key missing: set VIRUSTOTAL_API_KEY.');
        }

        $this->quota->consume();

        $response = $this->http
            ->withHeaders(['x-apikey' => (string) $this->apiKey])
            ->acceptJson()
            ->timeout($this->timeout)
            ->get(rtrim($this->baseUrl, '/').'/ip_addresses/'.rawurlencode($ip));

        if ($response->status() === 429) {
            // VirusTotal doesn't say which window ran out; the minute is the
            // usual one, and our own day/month counters catch the others.
            $this->quota->exhaust('per_minute');

            throw new QuotaExceeded('virustotal', 'per_minute', $this->quota->resetsIn('per_minute'));
        }

        $response->throw();

        /** @var array<string, mixed> $attributes */
        $attributes = $response->json('data.attributes', []);
        /** @var array<string, int> $stats */
        $stats = $attributes['last_analysis_stats'] ?? [];

        return new Reputation(
            ip: $ip,
            provider: 'virustotal',
            malicious: (int) ($stats['malicious'] ?? 0),
            suspicious: (int) ($stats['suspicious'] ?? 0),
            harmless: (int) ($stats['harmless'] ?? 0),
            undetected: (int) ($stats['undetected'] ?? 0),
            score: isset($attributes['reputation']) ? (int) $attributes['reputation'] : null,
            country: isset($attributes['country']) ? (string) $attributes['country'] : null,
            asn: isset($attributes['asn']) ? (int) $attributes['asn'] : null,
            asOwner: isset($attributes['as_owner']) ? (string) $attributes['as_owner'] : null,
            network: isset($attributes['network']) ? (string) $attributes['network'] : null,
            analyzedAt: isset($attributes['last_analysis_date'])
                ? CarbonImmutable::createFromTimestampUTC((int) $attributes['last_analysis_date'])
                : null,
            checkedAt: CarbonImmutable::now(),
        );
    }

    public function quota(): Quota
    {
        return $this->quota;
    }
}
