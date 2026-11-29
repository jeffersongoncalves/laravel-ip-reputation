<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Reputation;

/**
 * GET https://internetdb.shodan.io/{ip} — no key, free for non-commercial
 * use, refreshed weekly. Exposure more than reputation: open ports and known
 * CVEs, for your own servers. suspicious = how many CVEs; malicious = 1 when
 * a tag in `malicious_tags` is present. tags = Shodan's tags, port:N and the CVEs.
 */
class ShodanDriver extends HttpDriver
{
    protected bool $needsKey = false;

    protected function request(string $ip): Response
    {
        return $this->client()->get($this->baseUrl('https://internetdb.shodan.io').'/'.rawurlencode($ip));
    }

    protected function map(string $ip, array $json): Reputation
    {
        $tags = array_values(array_map('strval', (array) ($json['tags'] ?? [])));
        $vulns = array_values(array_map('strval', (array) ($json['vulns'] ?? [])));
        $ports = array_map(fn ($port): string => "port:{$port}", (array) ($json['ports'] ?? []));

        // ponytail: Shodan doesn't publish its tag list; these are the ones seen on hostile hosts. Configurable.
        $hostile = (array) ($this->config['malicious_tags'] ?? ['compromised', 'malware', 'c2']);

        return $this->reputation($ip, [
            'malicious' => array_intersect($tags, $hostile) !== [] ? 1 : 0,
            'suspicious' => count($vulns),
            'tags' => [...$tags, ...$ports, ...$vulns],
        ]);
    }
}
