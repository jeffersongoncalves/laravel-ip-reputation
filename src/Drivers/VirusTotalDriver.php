<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * GET /ip_addresses/{ip} — https://docs.virustotal.com/reference/ip-info
 * Counts are antivirus engines; score is the community reputation (negative = bad).
 */
class VirusTotalDriver extends HttpDriver
{
    protected function request(string $ip): Response
    {
        return $this->client()
            ->withHeaders(['x-apikey' => $this->apiKey()])
            ->get($this->baseUrl('https://www.virustotal.com/api/v3').'/ip_addresses/'.rawurlencode($ip));
    }

    protected function map(string $ip, array $json): Reputation
    {
        /** @var array<string, mixed> $attributes */
        $attributes = (array) data_get($json, 'data.attributes', []);
        $stats = (array) ($attributes['last_analysis_stats'] ?? []);

        return $this->reputation($ip, [
            'malicious' => (int) ($stats['malicious'] ?? 0),
            'suspicious' => (int) ($stats['suspicious'] ?? 0),
            'harmless' => (int) ($stats['harmless'] ?? 0),
            'undetected' => (int) ($stats['undetected'] ?? 0),
            'score' => isset($attributes['reputation']) ? (int) $attributes['reputation'] : null,
            'country' => $this->string($attributes, 'country'),
            'asn' => isset($attributes['asn']) ? (int) $attributes['asn'] : null,
            'asOwner' => $this->string($attributes, 'as_owner'),
            'network' => $this->string($attributes, 'network'),
            'analyzedAt' => $this->date($attributes['last_analysis_date'] ?? null),
            'tags' => array_values(array_map('strval', (array) ($attributes['tags'] ?? []))),
        ]);
    }
}
