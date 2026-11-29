<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use Carbon\CarbonImmutable;

/**
 * The health of one IP address as one provider sees it.
 */
final class Reputation
{
    public const VERDICT_MALICIOUS = 'malicious';

    public const VERDICT_SUSPICIOUS = 'suspicious';

    public const VERDICT_CLEAN = 'clean';

    /**
     * @param  int  $malicious  engines flagging the IP as malicious
     * @param  int  $suspicious  engines flagging it as suspicious
     * @param  int  $harmless  engines saying it is harmless
     * @param  int  $undetected  engines with no opinion
     * @param  int|null  $score  provider's community score (VirusTotal: negative = bad), null when unknown
     * @param  CarbonImmutable|null  $analyzedAt  when the provider last analyzed the IP
     * @param  CarbonImmutable  $checkedAt  when we asked the provider
     * @param  list<string>  $tags  provider labels: tor, vpn, a behavior, an actor, a CVE...
     */
    public function __construct(
        public readonly string $ip,
        public readonly string $provider,
        public readonly int $malicious,
        public readonly int $suspicious,
        public readonly int $harmless,
        public readonly int $undetected,
        public readonly ?int $score,
        public readonly ?string $country,
        public readonly ?int $asn,
        public readonly ?string $asOwner,
        public readonly ?string $network,
        public readonly ?CarbonImmutable $analyzedAt,
        public readonly CarbonImmutable $checkedAt,
        public readonly array $tags = [],
    ) {}

    public function isMalicious(int $threshold = 1): bool
    {
        return $this->malicious >= $threshold;
    }

    public function isSuspicious(): bool
    {
        return $this->malicious === 0 && $this->suspicious > 0;
    }

    public function verdict(): string
    {
        return match (true) {
            $this->isMalicious() => self::VERDICT_MALICIOUS,
            $this->isSuspicious() => self::VERDICT_SUSPICIOUS,
            default => self::VERDICT_CLEAN,
        };
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'provider' => $this->provider,
            'verdict' => $this->verdict(),
            'malicious' => $this->malicious,
            'suspicious' => $this->suspicious,
            'harmless' => $this->harmless,
            'undetected' => $this->undetected,
            'score' => $this->score,
            'country' => $this->country,
            'asn' => $this->asn,
            'as_owner' => $this->asOwner,
            'network' => $this->network,
            'analyzed_at' => $this->analyzedAt?->toIso8601String(),
            'checked_at' => $this->checkedAt->toIso8601String(),
            'tags' => $this->tags,
        ];
    }

    /** @param  array<string, mixed>  $data  the shape toArray() returns */
    public static function fromArray(array $data): self
    {
        return new self(
            ip: (string) $data['ip'],
            provider: (string) $data['provider'],
            malicious: (int) $data['malicious'],
            suspicious: (int) $data['suspicious'],
            harmless: (int) $data['harmless'],
            undetected: (int) $data['undetected'],
            score: isset($data['score']) ? (int) $data['score'] : null,
            country: isset($data['country']) ? (string) $data['country'] : null,
            asn: isset($data['asn']) ? (int) $data['asn'] : null,
            asOwner: isset($data['as_owner']) ? (string) $data['as_owner'] : null,
            network: isset($data['network']) ? (string) $data['network'] : null,
            analyzedAt: isset($data['analyzed_at']) ? CarbonImmutable::parse((string) $data['analyzed_at']) : null,
            checkedAt: CarbonImmutable::parse((string) $data['checked_at']),
            tags: array_values(array_map('strval', (array) ($data['tags'] ?? []))),
        );
    }
}
