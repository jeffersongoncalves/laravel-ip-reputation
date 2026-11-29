<?php

declare(strict_types=1);

namespace JeffersonGoncalves\IpReputation\Commands;

use Illuminate\Console\Command;
use InvalidArgumentException;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\IpReputation;

class CheckCommand extends Command
{
    protected $signature = 'ip-reputation:check {ip : public IPv4 or IPv6 address} {--fresh : skip the cache} {--driver= : driver, default from config}';

    protected $description = 'Show the reputation of an IP address and the quota left';

    public function handle(IpReputation $reputations): int
    {
        // input->get*() is mixed on every Laravel version; argument()/option() types differ between them.
        $driver = $this->input->getOption('driver');
        $driver = is_string($driver) && $driver !== '' ? $driver : null;
        $ip = $this->input->getArgument('ip');

        try {
            $reputation = $reputations->check(is_string($ip) ? $ip : '', $this->input->getOption('fresh') === true, $driver);
        } catch (InvalidArgumentException|QuotaExceeded $e) {
            $this->components->error($e->getMessage());

            return self::FAILURE;
        }

        $this->components->twoColumnDetail('<options=bold>'.$reputation->ip.'</>', strtoupper($reputation->verdict()));

        foreach ($reputation->toArray() as $field => $value) {
            if ($field !== 'ip' && $field !== 'verdict') {
                $this->components->twoColumnDetail($field, match (true) {
                    $value === null, $value === [] => '-',
                    is_array($value) => implode(', ', $value),
                    default => (string) $value,
                });
            }
        }

        foreach ($reputations->driver($driver)->quota()?->remaining() ?? [] as $window => $left) {
            $this->components->twoColumnDetail("quota left {$window}", $left === null ? 'unlimited' : (string) $left);
        }

        return self::SUCCESS;
    }
}
