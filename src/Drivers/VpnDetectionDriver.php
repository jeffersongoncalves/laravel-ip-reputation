<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;
use RuntimeException;

/**
 * GET https://api.vpndetection.io/{ip} — is the IP a VPN, a Tor relay or a
 * privacy relay, with its country and network. suspicious = 1 when a tag in
 * `suspicious_tags` is present, and never malicious: plenty of people use a
 * VPN for good reasons. The proxy and hosting tags need a paid key.
 */
class VpnDetectionDriver extends HttpDriver
{
    /** The quota's month starts the day the account was made, so ask again tomorrow. */
    protected string $rateLimitWindow = 'per_day';

    private const FLAGS = [
        'is_vpn' => 'vpn', 'is_tor' => 'tor', 'is_relay' => 'relay',
        'is_resproxy' => 'proxy', 'is_dcproxy' => 'proxy', 'is_mobproxy' => 'proxy', 'is_ispproxy' => 'proxy', 'is_pubproxy' => 'proxy',
        'is_hosting' => 'hosting',
    ];

    protected function request(string $ip): Response
    {
        return $this->client()
            ->withToken($this->apiKey())
            ->get($this->baseUrl('https://api.vpndetection.io').'/'.rawurlencode($ip));
    }

    protected function map(string $ip, array $json): Reputation
    {
        // Without the flag nothing was checked, and a clean result would be cached for a day.
        if (! isset($json['is_vpn'])) {
            throw new RuntimeException('VPNDetection answered without is_vpn.');
        }

        $tags = array_values(array_unique(array_map(
            fn (string $field): string => self::FLAGS[$field],
            array_filter(array_keys(self::FLAGS), fn (string $field): bool => ($json[$field] ?? false) === true),
        )));

        return $this->reputation($ip, [
            'suspicious' => array_intersect($tags, (array) ($this->config['suspicious_tags'] ?? ['vpn', 'tor', 'proxy'])) !== [] ? 1 : 0,
            'country' => $this->string($json, 'location.country'),
            'asn' => $this->asn(data_get($json, 'asn.asn')) ?: null,
            'asOwner' => $this->string($json, 'asn.name'),
            'network' => $this->string($json, 'asn.prefix'),
            'tags' => $tags,
        ]);
    }
}
