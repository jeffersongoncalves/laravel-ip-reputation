<div class="filament-hidden">

![Laravel IP Reputation](https://raw.githubusercontent.com/jeffersongoncalves/laravel-ip-reputation/main/art/jeffersongoncalves-laravel-ip-reputation.png)

</div>

# Laravel IP Reputation

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=flat-square&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/jeffersongoncalves)

[![Latest Version on Packagist](https://img.shields.io/packagist/v/jeffersongoncalves/laravel-ip-reputation.svg?style=flat-square)](https://packagist.org/packages/jeffersongoncalves/laravel-ip-reputation)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-ip-reputation/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-ip-reputation/actions/workflows/tests.yml)
[![Total Downloads](https://img.shields.io/packagist/dt/jeffersongoncalves/laravel-ip-reputation.svg?style=flat-square)](https://packagist.org/packages/jeffersongoncalves/laravel-ip-reputation)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-ip-reputation?style=flat-square)](LICENSE.md)

Check the health of an IP address from Laravel. Ships a [VirusTotal](https://docs.virustotal.com/reference/ip-info) driver that **respects the free-tier limits on its own** (4 lookups/min, 500/day, 15.5K/month), **caches results** so repeat checks cost nothing, and refuses private addresses before spending a lookup.

## Installation

```bash
composer require jeffersongoncalves/laravel-ip-reputation
```

Add your key ([VirusTotal → API key](https://www.virustotal.com/gui/my-apikey)):

```dotenv
VIRUSTOTAL_API_KEY=your-key
```

Publish the config (optional):

```bash
php artisan vendor:publish --tag="laravel-ip-reputation-config"
```

## Usage

```php
use JeffersonGoncalves\IpReputation\Facades\IpReputation;

$reputation = IpReputation::check('1.2.3.4');

$reputation->verdict();       // 'malicious' | 'suspicious' | 'clean'
$reputation->isMalicious();   // at least one engine says malicious
$reputation->isMalicious(3);  // at least three do
$reputation->malicious;       // engines flagging it malicious
$reputation->suspicious;
$reputation->harmless;
$reputation->undetected;
$reputation->score;           // VirusTotal community reputation (negative = bad)
$reputation->country;         // 'BR'
$reputation->asn;             // 64500
$reputation->asOwner;         // 'ACME'
$reputation->network;         // '1.2.3.0/24'
$reputation->analyzedAt;      // last VirusTotal analysis
$reputation->checkedAt;       // when we asked
$reputation->toArray();
```

| Method | What it does |
| --- | --- |
| `check($ip, fresh: false)` | Cached result when it's younger than `cache_ttl`, otherwise one API call. `fresh: true` skips the cache. |
| `cached($ip)` | The cached result or `null`. Never calls the API. |
| `available()` | Whether one more lookup fits in the quota right now. |
| `driver()->quota()->remaining()` | `['per_minute' => 3, 'per_day' => 497, 'per_month' => 15497]` |
| `isPublic($ip)` | `false` for private, loopback, reserved and invalid addresses. |

`check()` throws:

- `InvalidArgumentException` for a non-public or invalid address (no lookup spent).
- `JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded` when a window is full. It carries `window` (`per_minute`, `per_day`, `per_month`) and `retryAfter` in seconds, so a queued job can `release($e->retryAfter)`.
- `Illuminate\Http\Client\RequestException` for other API errors.

### Command

```bash
php artisan ip-reputation:check 1.2.3.4
php artisan ip-reputation:check 1.2.3.4 --fresh
```

Prints the verdict, every field and the quota left.

## Quota

Counters are kept in the cache in calendar windows: the current minute, the UTC day (VirusTotal resets its daily quota at 00:00 UTC) and the UTC month. A call that would cross any limit is refused **before** it reaches the API and doesn't count. A `429` from VirusTotal marks the current minute as spent.

With a premium key, raise or remove the limits (`null` = unlimited):

```php
'limits' => [
    'per_minute' => null,
    'per_day' => null,
    'per_month' => null,
],
```

Several servers sharing one key? Point `IP_REPUTATION_CACHE_STORE` at a shared store (redis, database) so they share the counters too.

## Config

| Key | Env | Default |
| --- | --- | --- |
| `driver` | `IP_REPUTATION_DRIVER` | `virustotal` |
| `cache_ttl` | `IP_REPUTATION_CACHE_TTL` | `86400` (one day) |
| `cache_store` | `IP_REPUTATION_CACHE_STORE` | default store |
| `drivers.virustotal.api_key` | `VIRUSTOTAL_API_KEY` | — |
| `drivers.virustotal.timeout` | `VIRUSTOTAL_TIMEOUT` | `10` |
| `drivers.virustotal.limits` | — | 4 / 500 / 15500 |

## Custom drivers

Implement `JeffersonGoncalves\IpReputation\Contracts\Driver` and register it:

```php
IpReputation::extend('abuseipdb', fn ($app) => new AbuseIpDbDriver(...));

IpReputation::check('1.2.3.4', driver: 'abuseipdb');
```

## Testing

```bash
composer test
```

## Changelog

See [CHANGELOG](CHANGELOG.md).

## License

The MIT License (MIT). See [License File](LICENSE.md).
