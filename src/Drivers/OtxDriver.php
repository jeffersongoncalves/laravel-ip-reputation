<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * GET /api/v1/indicators/{IPv4|IPv6}/{ip}/general — AlienVault OTX (LevelBlue).
 * malicious = how many threat pulses list the IP. An IP on OTX's allowlist
 * (`validation`, e.g. a public DNS resolver) counts as harmless instead,
 * whatever pulses mention it.
 */
class OtxDriver extends HttpDriver
{
    protected function request(string $ip): Response
    {
        $type = str_contains($ip, ':') ? 'IPv6' : 'IPv4';

        return $this->client()
            ->withHeaders(['X-OTX-API-KEY' => $this->apiKey()])
            ->get($this->baseUrl('https://otx.alienvault.com/api/v1')."/indicators/{$type}/".rawurlencode($ip).'/general');
    }

    protected function map(string $ip, array $json): Reputation
    {
        $allowlisted = ! empty($json['validation']);
        $pulses = (int) data_get($json, 'pulse_info.count', 0);
        $asn = $this->string($json, 'asn');

        return $this->reputation($ip, [
            'malicious' => $allowlisted ? 0 : $pulses,
            'harmless' => $allowlisted ? 1 : 0,
            'score' => isset($json['reputation']) && is_numeric($json['reputation']) ? (int) $json['reputation'] : null,
            'country' => $this->string($json, 'country_code'),
            'asn' => $this->asn($asn),
            // "AS15169 Google LLC" → "Google LLC"
            'asOwner' => $asn !== null ? (trim((string) preg_replace('/^AS\d+\s*/i', '', $asn)) ?: null) : null,
            'tags' => $allowlisted ? ['allowlisted'] : [],
        ]);
    }
}
