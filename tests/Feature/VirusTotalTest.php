<?php

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Facades\IpReputation;
use JeffersonGoncalves\IpReputation\Reputation;

function vtBody(int $malicious = 0, int $suspicious = 0): array
{
    return ['data' => ['id' => '1.2.3.4', 'type' => 'ip_address', 'attributes' => [
        'as_owner' => 'ACME',
        'asn' => 64500,
        'country' => 'BR',
        'network' => '1.2.3.0/24',
        'reputation' => -12,
        'last_analysis_date' => 1764288000,
        'last_analysis_stats' => [
            'harmless' => 60, 'malicious' => $malicious, 'suspicious' => $suspicious, 'undetected' => 28, 'timeout' => 0,
        ],
    ]]];
}

it('maps the VirusTotal IP report', function () {
    Http::fake(['www.virustotal.com/*' => Http::response(vtBody(malicious: 3))]);

    $reputation = IpReputation::check('1.2.3.4');

    expect($reputation)
        ->provider->toBe('virustotal')
        ->malicious->toBe(3)
        ->harmless->toBe(60)
        ->score->toBe(-12)
        ->asn->toBe(64500)
        ->asOwner->toBe('ACME')
        ->country->toBe('BR')
        ->network->toBe('1.2.3.0/24')
        ->and($reputation->verdict())->toBe(Reputation::VERDICT_MALICIOUS)
        ->and($reputation->analyzedAt?->timestamp)->toBe(1764288000);

    Http::assertSent(fn (Request $request) => $request->url() === 'https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4'
        && $request->hasHeader('x-apikey', 'test-key'));
});

it('tells suspicious from clean', function () {
    Http::fake(['www.virustotal.com/*' => Http::sequence()
        ->push(vtBody(suspicious: 1))
        ->push(vtBody())]);

    expect(IpReputation::check('1.2.3.4')->verdict())->toBe(Reputation::VERDICT_SUSPICIOUS)
        ->and(IpReputation::check('5.6.7.8')->verdict())->toBe(Reputation::VERDICT_CLEAN);
});

it('serves repeat checks from the cache without spending quota', function () {
    Http::fake(['www.virustotal.com/*' => Http::response(vtBody())]);

    IpReputation::check('1.2.3.4');
    $again = IpReputation::check('1.2.3.4');

    Http::assertSentCount(1);
    expect($again->ip)->toBe('1.2.3.4')
        ->and(IpReputation::cached('1.2.3.4'))->not->toBeNull()
        ->and(IpReputation::driver()->quota()->remaining()['per_minute'])->toBe(3);

    IpReputation::check('1.2.3.4', fresh: true);
    Http::assertSentCount(2);
});

it('stops before the API once the minute window is spent', function () {
    $this->travelTo(CarbonImmutable::parse('2026-11-28 12:00:30', 'UTC'));
    Http::fake(['www.virustotal.com/*' => Http::response(vtBody())]);

    foreach (['1.1.1.1', '8.8.8.8', '9.9.9.9', '1.0.0.1'] as $ip) {
        IpReputation::check($ip);
    }

    expect(IpReputation::available())->toBeFalse()
        ->and(fn () => IpReputation::check('8.8.4.4'))->toThrow(QuotaExceeded::class, 'per_minute');

    Http::assertSentCount(4);

    // A refused call doesn't count: the next minute has all 4 again.
    $this->travelTo(CarbonImmutable::now()->addMinute());
    expect(IpReputation::driver()->quota()->remaining())
        ->toMatchArray(['per_minute' => 4, 'per_day' => 496, 'per_month' => 15496]);
});

it('honors the daily window', function () {
    config()->set('ip-reputation.drivers.virustotal.limits', ['per_minute' => null, 'per_day' => 2, 'per_month' => null]);
    Http::fake(['www.virustotal.com/*' => Http::response(vtBody())]);

    IpReputation::check('1.1.1.1');
    IpReputation::check('8.8.8.8');

    expect(fn () => IpReputation::check('9.9.9.9'))->toThrow(QuotaExceeded::class, 'per_day');
});

it('treats a 429 as a full minute', function () {
    Http::fake(['www.virustotal.com/*' => Http::response(['error' => ['code' => 'QuotaExceededError']], 429)]);

    expect(fn () => IpReputation::check('1.2.3.4'))->toThrow(QuotaExceeded::class)
        ->and(IpReputation::available())->toBeFalse();
});

it('rejects private and invalid addresses without calling the API', function (string $ip) {
    Http::fake();

    expect(fn () => IpReputation::check($ip))->toThrow(InvalidArgumentException::class);
    Http::assertNothingSent();
})->with(['10.0.0.1', '192.168.1.1', '127.0.0.1', '::1', 'not-an-ip']);

it('needs an API key', function () {
    config()->set('ip-reputation.drivers.virustotal.api_key', null);
    Http::fake();

    expect(fn () => IpReputation::check('1.2.3.4'))->toThrow(RuntimeException::class, 'virustotal API key missing');
});

it('prints a report from the command', function () {
    Http::fake(['www.virustotal.com/*' => Http::response(vtBody(malicious: 2))]);

    $this->artisan('ip-reputation:check', ['ip' => '1.2.3.4'])
        ->expectsOutputToContain('MALICIOUS')
        ->assertSuccessful();

    $this->artisan('ip-reputation:check', ['ip' => '10.0.0.1'])->assertFailed();
});
