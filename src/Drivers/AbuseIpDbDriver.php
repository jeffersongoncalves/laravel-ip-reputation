<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Carbon\CarbonInterface;
use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Quota;
use JeffersonGoncalves\IpReputation\Reputation;
use RuntimeException;

/**
 * GET /check — https://docs.abuseipdb.com/#check-endpoint
 * score = abuseConfidenceScore (0-100, higher = worse); malicious = 1 from
 * `threshold` up, suspicious = 1 below it but above 0.
 */
class AbuseIpDbDriver extends HttpDriver
{
    /** Report categories (https://www.abuseipdb.com/categories) a scanner guard deals with. */
    public const PORT_SCAN = 14;

    public const HACKING = 15;

    public const BRUTE_FORCE = 18;

    public const BAD_WEB_BOT = 19;

    public const WEB_APP_ATTACK = 21;

    public const SSH = 22;

    /** AbuseIPDB's limits are daily only. */
    protected string $rateLimitWindow = 'per_day';

    protected function request(string $ip): Response
    {
        return $this->client()
            ->withHeaders(['Key' => $this->apiKey()])
            ->get($this->baseUrl('https://api.abuseipdb.com/api/v2').'/check', [
                'ipAddress' => $ip,
                'maxAgeInDays' => (int) ($this->config['max_age_days'] ?? 90),
            ]);
    }

    protected function map(string $ip, array $json): Reputation
    {
        $data = (array) ($json['data'] ?? []);
        $score = (int) ($data['abuseConfidenceScore'] ?? 0);
        $threshold = (int) ($this->config['threshold'] ?? 75);

        return $this->reputation($ip, [
            'malicious' => $score >= $threshold ? 1 : 0,
            'suspicious' => $score > 0 && $score < $threshold ? 1 : 0,
            'harmless' => ($data['isWhitelisted'] ?? false) === true ? 1 : 0,
            'score' => $data === [] ? null : $score,
            'country' => $this->string($data, 'countryCode'),
            'asOwner' => $this->string($data, 'isp'),
            'analyzedAt' => $this->date($data['lastReportedAt'] ?? null),
            'tags' => array_values(array_filter([
                $this->string($data, 'usageType'),
                ($data['isTor'] ?? false) === true ? 'tor' : null,
                isset($data['totalReports']) ? "reports:{$data['totalReports']}" : null,
            ])),
        ]);
    }

    /**
     * Report an abusive IP (POST /report). Spends the `report_limits` quota.
     * AbuseIPDB takes the same IP once per 15 minutes; a refusal throws
     * QuotaExceeded without touching the counters.
     *
     * @param  list<int>  $categories  e.g. [self::WEB_APP_ATTACK, self::BAD_WEB_BOT]
     * @param  string|null  $comment  shown publicly: never put personal data in it
     * @return int the IP's abuse confidence score after the report
     */
    public function report(string $ip, array $categories, ?string $comment = null, ?CarbonInterface $at = null): int
    {
        if (blank($this->apiKey())) {
            throw new RuntimeException('abuseipdb API key missing: set ip-reputation.drivers.abuseipdb.api_key.');
        }

        $this->reportQuota()->consume();

        $response = $this->client()
            ->asForm()
            ->withHeaders(['Key' => $this->apiKey()])
            ->post($this->baseUrl('https://api.abuseipdb.com/api/v2').'/report', array_filter([
                'ip' => $ip,
                'categories' => implode(',', $categories),
                'comment' => $comment,
                'timestamp' => $at?->toIso8601String(),
            ], fn ($value) => $value !== null));

        if ($response->status() === 429) {
            throw new QuotaExceeded('abuseipdb', 'report', $this->retryAfter($response));
        }

        return (int) $response->throw()->json('data.abuseConfidenceScore', 0);
    }

    public function reportQuota(): Quota
    {
        return $this->quota->sibling('abuseipdb-report', (array) ($this->config['report_limits'] ?? []));
    }
}
