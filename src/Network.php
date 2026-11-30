<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use Carbon\CarbonImmutable;

/**
 * Where an IP sits on the internet, from the routing table (BGP) and the
 * regional registries, as RIPEstat reports it.
 *
 * $registryCountry is the country the address block is registered to, not
 * where the server stands: a São Paulo VPS of a Lithuanian host reads "LT".
 * Country blocklists (geo-IP by registry) go by this one.
 */
final class Network
{
    /**
     * @param  string|null  $prefix  the announced BGP prefix holding the IP, e.g. 72.60.149.0/24
     * @param  string|null  $asName  the origin AS holder, e.g. "AS-HOSTINGER Hostinger Operations UAB"
     * @param  string|null  $registryCountry  ISO country of the registered block (rir-geo)
     * @param  string|null  $registryBlock  the registered block that country applies to, e.g. 72.60.0.0/16
     */
    public function __construct(
        public readonly string $ip,
        public readonly bool $announced,
        public readonly ?string $prefix,
        public readonly ?int $asn,
        public readonly ?string $asName,
        public readonly ?string $registryCountry,
        public readonly ?string $registryBlock,
        public readonly CarbonImmutable $checkedAt,
    ) {}

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'announced' => $this->announced,
            'prefix' => $this->prefix,
            'asn' => $this->asn,
            'as_name' => $this->asName,
            'registry_country' => $this->registryCountry,
            'registry_block' => $this->registryBlock,
            'checked_at' => $this->checkedAt->toIso8601String(),
        ];
    }

    /** @param  array<string, mixed>  $data  the shape toArray() returns */
    public static function fromArray(array $data): self
    {
        return new self(
            ip: (string) $data['ip'],
            announced: (bool) $data['announced'],
            prefix: isset($data['prefix']) ? (string) $data['prefix'] : null,
            asn: isset($data['asn']) ? (int) $data['asn'] : null,
            asName: isset($data['as_name']) ? (string) $data['as_name'] : null,
            registryCountry: isset($data['registry_country']) ? (string) $data['registry_country'] : null,
            registryBlock: isset($data['registry_block']) ? (string) $data['registry_block'] : null,
            checkedAt: CarbonImmutable::parse((string) $data['checked_at']),
        );
    }
}
