<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Cache\Repository;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;

/**
 * Calendar-window request counters in the cache: per minute, per UTC day and
 * per UTC month (VirusTotal resets its daily quota at 00:00 UTC).
 *
 * ponytail: counters live in the cache, so a cache flush forgets what was
 * spent. Move them to a table if that ever matters more than one extra day.
 */
class Quota
{
    public const WINDOWS = ['per_minute', 'per_day', 'per_month'];

    /**
     * @param  array<string, int|null>  $limits  per_minute / per_day / per_month, null or missing = unlimited
     */
    public function __construct(
        private readonly Repository $cache,
        private readonly string $provider,
        private readonly array $limits,
    ) {}

    /**
     * Take one request out of every window, or none at all.
     *
     * @throws QuotaExceeded
     */
    public function consume(): void
    {
        $taken = [];

        foreach ($this->limitedWindows() as $window => $limit) {
            $key = $this->key($window);
            $this->cache->add($key, 0, $this->resetsIn($window) + 60);
            $taken[] = $key;

            if ((int) $this->cache->increment($key) > $limit) {
                foreach ($taken as $undo) {
                    $this->cache->decrement($undo);
                }

                throw new QuotaExceeded($this->provider, $window, $this->resetsIn($window));
            }
        }
    }

    /**
     * Another set of counters in the same cache, e.g. a provider's report quota.
     *
     * @param  array<string, int|null>  $limits
     */
    public function sibling(string $provider, array $limits): self
    {
        return new self($this->cache, $provider, $limits);
    }

    /** The provider said a window is full (HTTP 429): stop asking until it resets. */
    public function exhaust(string $window): void
    {
        $limit = $this->limitedWindows()[$window] ?? null;

        if ($limit !== null) {
            $this->cache->put($this->key($window), $limit, $this->resetsIn($window) + 60);
        }
    }

    public function available(): bool
    {
        return ! in_array(0, $this->remaining(), true);
    }

    /** @return array<string, int|null> requests left per window, null = unlimited */
    public function remaining(): array
    {
        $remaining = [];

        foreach (self::WINDOWS as $window) {
            $limit = $this->limits[$window] ?? null;
            $remaining[$window] = $limit === null
                ? null
                : max(0, (int) $limit - (int) $this->cache->get($this->key($window), 0));
        }

        return $remaining;
    }

    /** Seconds until the window resets. */
    public function resetsIn(string $window): int
    {
        $now = CarbonImmutable::now('UTC');

        $end = match ($window) {
            'per_minute' => $now->startOfMinute()->addMinute(),
            'per_day' => $now->startOfDay()->addDay(),
            'per_month' => $now->startOfMonth()->addMonth(),
            default => throw new \InvalidArgumentException("Unknown quota window [{$window}]."),
        };

        return max(1, (int) $now->diffInSeconds($end, true));
    }

    /** @return array<string, int> */
    private function limitedWindows(): array
    {
        $limited = [];

        foreach (self::WINDOWS as $window) {
            if (isset($this->limits[$window])) {
                $limited[$window] = (int) $this->limits[$window];
            }
        }

        return $limited;
    }

    private function key(string $window): string
    {
        $format = match ($window) {
            'per_minute' => 'Y-m-d\TH:i',
            'per_day' => 'Y-m-d',
            default => 'Y-m',
        };

        return "ip-reputation:quota:{$this->provider}:{$window}:".CarbonImmutable::now('UTC')->format($format);
    }
}
