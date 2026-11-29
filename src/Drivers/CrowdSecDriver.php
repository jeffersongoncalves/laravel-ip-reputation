<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * GET /v2/smoke/{ip} — CrowdSec CTI, what its community of agents saw the
 * IP do. reputation malicious / suspicious maps to the counts, anything else
 * it knows (safe, known...) to harmless. score = scores.overall.total (0-5).
 * tags = its behaviors and classifications. Never seen (404): clean.
 */
class CrowdSecDriver extends HttpDriver
{
    protected function request(string $ip): Response
    {
        return $this->client()
            ->withHeaders(['x-api-key' => $this->apiKey()])
            ->get($this->baseUrl('https://cti.api.crowdsec.net/v2').'/smoke/'.rawurlencode($ip));
    }

    protected function map(string $ip, array $json): Reputation
    {
        $reputation = $this->string($json, 'reputation');
        $names = fn (mixed $items): array => array_values(array_filter(array_map(
            fn ($item): ?string => is_array($item) && isset($item['name']) ? (string) $item['name'] : null,
            (array) $items,
        )));

        return $this->reputation($ip, [
            'malicious' => $reputation === 'malicious' ? 1 : 0,
            'suspicious' => $reputation === 'suspicious' ? 1 : 0,
            'harmless' => $reputation !== null && ! in_array($reputation, ['malicious', 'suspicious', 'unknown'], true) ? 1 : 0,
            'score' => isset($json['scores']['overall']['total']) ? (int) $json['scores']['overall']['total'] : null,
            'country' => $this->string($json, 'location.country'),
            'asn' => isset($json['as_num']) ? (int) $json['as_num'] : null,
            'asOwner' => $this->string($json, 'as_name'),
            'network' => $this->string($json, 'ip_range'),
            'analyzedAt' => $this->date(data_get($json, 'history.last_seen')),
            'tags' => [...$names($json['behaviors'] ?? []), ...$names(data_get($json, 'classifications.classifications', []))],
        ]);
    }
}
