<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Drivers;

use Illuminate\Http\Client\Response;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Reputation;
use RuntimeException;

/**
 * GET /api/json/ip/{key}/{ip} — IPQualityScore proxy & VPN detection.
 * score = fraud_score (0-100); IPQS calls 75+ suspicious and recommends
 * blocking from 90: malicious = 1 from `threshold` (90), suspicious = 1 from
 * `suspicious_threshold` (75). Errors come back as HTTP 200 with success=false.
 */
class IpQualityScoreDriver extends HttpDriver
{
    protected string $rateLimitWindow = 'per_month';

    private const FLAGS = [
        'proxy' => 'proxy', 'vpn' => 'vpn', 'tor' => 'tor', 'active_vpn' => 'active_vpn', 'active_tor' => 'active_tor',
        'recent_abuse' => 'recent_abuse', 'frequent_abuser' => 'frequent_abuser', 'high_risk_attacks' => 'high_risk_attacks',
        'bot_status' => 'bot', 'is_crawler' => 'crawler', 'security_scanner' => 'scanner',
    ];

    protected function request(string $ip): Response
    {
        // ponytail: the key goes in the path (IPQS has no header auth); keep HTTP client logging off for this host.
        return $this->client()->get(
            $this->baseUrl('https://ipqualityscore.com/api/json/ip').'/'.rawurlencode($this->apiKey()).'/'.rawurlencode($ip),
            ['strictness' => (int) ($this->config['strictness'] ?? 0)],
        );
    }

    protected function map(string $ip, array $json): Reputation
    {
        if (($json['success'] ?? true) === false) {
            $message = (string) ($json['message'] ?? 'IPQualityScore request failed.');

            if (str_contains(strtolower($message), 'credits')) {
                $this->quota->exhaust($this->rateLimitWindow);

                throw new QuotaExceeded($this->name, $this->rateLimitWindow, $this->quota->resetsIn($this->rateLimitWindow));
            }

            throw new RuntimeException("IPQualityScore: {$message}");
        }

        $score = isset($json['fraud_score']) ? (int) $json['fraud_score'] : null;
        $isp = $this->string($json, 'ISP');

        return $this->reputation($ip, [
            'malicious' => $score !== null && $score >= (int) ($this->config['threshold'] ?? 90) ? 1 : 0,
            'suspicious' => $score !== null && $score >= (int) ($this->config['suspicious_threshold'] ?? 75)
                && $score < (int) ($this->config['threshold'] ?? 90) ? 1 : 0,
            'score' => $score,
            'country' => $this->string($json, 'country_code'),
            'asn' => isset($json['ASN']) ? (int) $json['ASN'] : null,
            'asOwner' => $isp === 'N/A' ? null : $isp,
            'tags' => array_values(array_map(
                fn (string $field): string => self::FLAGS[$field],
                array_filter(array_keys(self::FLAGS), fn (string $field): bool => ($json[$field] ?? false) === true),
            )),
        ]);
    }
}
