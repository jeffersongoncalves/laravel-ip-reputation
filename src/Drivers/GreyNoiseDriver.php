<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * GET /v3/ip/{ip} — GreyNoise. internet_scanner_intelligence: is it scanning
 * the internet, and how is that classified (malicious, suspicious, benign).
 * business_service_intelligence: a known business service (a CDN, a
 * crawler), counted as harmless. Unknown to GreyNoise (404): clean.
 */
class GreyNoiseDriver extends HttpDriver
{
    protected function request(string $ip): Response
    {
        return $this->client()
            ->withHeaders(['key' => $this->apiKey()])
            ->get($this->baseUrl('https://api.greynoise.io').'/v3/ip/'.rawurlencode($ip));
    }

    protected function map(string $ip, array $json): Reputation
    {
        $scanner = (array) ($json['internet_scanner_intelligence'] ?? []);
        $business = (array) ($json['business_service_intelligence'] ?? []);
        $classification = ($scanner['found'] ?? false) === true ? ($scanner['classification'] ?? null) : null;
        $actor = $this->string($scanner, 'actor');

        $tags = array_map(
            fn ($tag): string => is_array($tag) ? (string) ($tag['name'] ?? '') : (string) $tag,
            (array) ($scanner['tags'] ?? []),
        );

        return $this->reputation($ip, [
            'malicious' => $classification === 'malicious' ? 1 : 0,
            'suspicious' => $classification === 'suspicious' ? 1 : 0,
            'harmless' => $classification === 'benign' || ($business['found'] ?? false) === true ? 1 : 0,
            'country' => $this->string($scanner, 'metadata.source_country_code'),
            'asn' => $this->asn($scanner['metadata']['asn'] ?? null),
            'asOwner' => $this->string($scanner, 'metadata.organization') ?? $this->string($business, 'name'),
            'analyzedAt' => $this->date($scanner['last_seen_timestamp'] ?? null),
            'tags' => array_values(array_filter([
                ...$tags,
                $actor !== null && $actor !== 'unknown' ? "actor:{$actor}" : null,
                ($scanner['tor'] ?? false) === true ? 'tor' : null,
                ($scanner['vpn'] ?? false) === true ? 'vpn' : null,
                ($scanner['bot'] ?? false) === true ? 'bot' : null,
                ($business['found'] ?? false) === true ? 'business:'.($business['name'] ?? 'unknown') : null,
            ])),
        ]);
    }
}
