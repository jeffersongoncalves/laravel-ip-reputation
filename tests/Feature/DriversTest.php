<?php

use Carbon\CarbonImmutable;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use JeffersonGoncalves\IpReputation\Drivers\AbuseIpDbDriver;
use JeffersonGoncalves\IpReputation\Exceptions\QuotaExceeded;
use JeffersonGoncalves\IpReputation\Facades\IpReputation;
use JeffersonGoncalves\IpReputation\Reputation;

beforeEach(function () {
    foreach (['abuseipdb', 'greynoise', 'otx', 'ipqualityscore', 'crowdsec', 'vpndetection'] as $driver) {
        config()->set("ip-reputation.drivers.{$driver}.api_key", "{$driver}-key");
    }
});

it('maps each provider into one Reputation', function (string $driver, string $url, array $body, string $header, array $expected, string $verdict) {
    Http::fake([$url => Http::response($body)]);

    $reputation = IpReputation::check('1.2.3.4', driver: $driver);

    expect($reputation->provider)->toBe($driver)
        ->and($reputation->verdict())->toBe($verdict)
        ->and($reputation->toArray())->toMatchArray($expected);

    Http::assertSent(fn (Request $request) => $header === '' || $request->hasHeader($header, "{$driver}-key"));
})->with([
    'abuseipdb' => ['abuseipdb', 'api.abuseipdb.com/api/v2/check*', ['data' => [
        'ipAddress' => '1.2.3.4', 'isWhitelisted' => false, 'abuseConfidenceScore' => 100, 'countryCode' => 'CN',
        'usageType' => 'Data Center/Web Hosting/Transit', 'isp' => 'ACME', 'isTor' => true, 'totalReports' => 42,
        'lastReportedAt' => '2026-11-28T10:00:00+00:00',
    ]], 'Key', [
        'malicious' => 1, 'score' => 100, 'country' => 'CN', 'as_owner' => 'ACME',
        'tags' => ['Data Center/Web Hosting/Transit', 'tor', 'reports:42'],
    ], Reputation::VERDICT_MALICIOUS],

    'greynoise' => ['greynoise', 'api.greynoise.io/v3/ip/1.2.3.4', [
        'ip' => '1.2.3.4',
        'internet_scanner_intelligence' => [
            'found' => true, 'classification' => 'malicious', 'actor' => 'unknown', 'tor' => false, 'vpn' => true, 'bot' => false,
            'tags' => [['name' => 'SSH Bruteforcer'], ['name' => 'Web Crawler']],
            'metadata' => ['asn' => 'AS64500', 'organization' => 'ACME'], 'last_seen_timestamp' => '2026-11-27 08:00:00',
        ],
        'business_service_intelligence' => ['found' => false],
    ], 'key', ['malicious' => 1, 'asn' => 64500, 'as_owner' => 'ACME', 'tags' => ['SSH Bruteforcer', 'Web Crawler', 'vpn']],
        Reputation::VERDICT_MALICIOUS],

    'otx' => ['otx', 'otx.alienvault.com/api/v1/indicators/IPv4/1.2.3.4/general', [
        'reputation' => 0, 'country_code' => 'RU', 'asn' => 'AS64500 ACME Hosting', 'validation' => [], 'pulse_info' => ['count' => 3],
    ], 'X-OTX-API-KEY', ['malicious' => 3, 'country' => 'RU', 'asn' => 64500, 'as_owner' => 'ACME Hosting'],
        Reputation::VERDICT_MALICIOUS],

    'shodan' => ['shodan', 'internetdb.shodan.io/1.2.3.4', [
        'ip' => '1.2.3.4', 'ports' => [22, 443], 'cpes' => [], 'hostnames' => [], 'tags' => ['vpn'], 'vulns' => ['CVE-2017-15906'],
    ], '', ['malicious' => 0, 'suspicious' => 1, 'tags' => ['vpn', 'port:22', 'port:443', 'CVE-2017-15906']],
        Reputation::VERDICT_SUSPICIOUS],

    'ipqualityscore' => ['ipqualityscore', 'ipqualityscore.com/api/json/ip/*', [
        'success' => true, 'message' => 'Success.', 'fraud_score' => 80, 'country_code' => 'US', 'ASN' => 64500, 'ISP' => 'ACME',
        'proxy' => true, 'vpn' => true, 'tor' => false, 'recent_abuse' => true, 'bot_status' => false,
    ], '', ['malicious' => 0, 'suspicious' => 1, 'score' => 80, 'asn' => 64500, 'tags' => ['proxy', 'vpn', 'recent_abuse']],
        Reputation::VERDICT_SUSPICIOUS],

    'crowdsec' => ['crowdsec', 'cti.api.crowdsec.net/v2/smoke/1.2.3.4', [
        'ip' => '1.2.3.4', 'reputation' => 'malicious', 'as_name' => 'ACME', 'as_num' => 64500, 'ip_range' => '1.2.3.0/24',
        'location' => ['country' => 'FR'], 'history' => ['last_seen' => '2026-11-28T09:00:00+00:00'],
        'behaviors' => [['name' => 'http:scan', 'label' => 'HTTP Scan']],
        'classifications' => ['classifications' => [['name' => 'community-blocklist']]],
        'scores' => ['overall' => ['total' => 4]],
    ], 'x-api-key', ['malicious' => 1, 'score' => 4, 'network' => '1.2.3.0/24', 'tags' => ['http:scan', 'community-blocklist']],
        Reputation::VERDICT_MALICIOUS],

    'vpndetection' => ['vpndetection', 'api.vpndetection.io/1.2.3.4', [
        'ip' => '1.2.3.4', 'is_bogon' => false, 'is_vpn' => true, 'is_relay' => false, 'is_tor' => false, 'is_anycast' => false,
        'location' => ['continent' => 'EU', 'country' => 'AT', 'country_name' => 'Austria'],
        'asn' => ['asn' => 64500, 'name' => 'ACME', 'domain' => 'example.com', 'prefix' => '1.2.3.0/24', 'country' => 'RO'],
    ], '', ['malicious' => 0, 'suspicious' => 1, 'score' => null, 'country' => 'AT', 'asn' => 64500, 'as_owner' => 'ACME',
        'network' => '1.2.3.0/24', 'tags' => ['vpn']],
        Reputation::VERDICT_SUSPICIOUS],
]);

it('reads an IP the provider never saw as clean', function (string $driver, string $url) {
    Http::fake([$url => Http::response(['message' => 'not found'], 404)]);

    expect(IpReputation::check('1.2.3.4', driver: $driver)->verdict())->toBe(Reputation::VERDICT_CLEAN);
})->with([
    ['greynoise', 'api.greynoise.io/*'],
    ['crowdsec', 'cti.api.crowdsec.net/*'],
    ['shodan', 'internetdb.shodan.io/*'],
]);

it('counts an allowlisted OTX IP as harmless whatever pulses mention it', function () {
    Http::fake(['otx.alienvault.com/*' => Http::response([
        'validation' => [['source' => 'whitelist', 'message' => 'Known public DNS']], 'pulse_info' => ['count' => 50],
    ])]);

    $reputation = IpReputation::check('8.8.8.8', driver: 'otx');

    expect($reputation->verdict())->toBe(Reputation::VERDICT_CLEAN)
        ->and($reputation->harmless)->toBe(1)
        ->and($reputation->tags)->toBe(['allowlisted']);
});

it('asks OTX about IPv6 on its IPv6 path', function () {
    Http::fake(['otx.alienvault.com/*' => Http::response(['pulse_info' => ['count' => 0]])]);

    IpReputation::check('2a03:2880:10:1f02:face:b00c::25', driver: 'otx');

    Http::assertSent(fn (Request $request) => str_contains($request->url(), '/indicators/IPv6/'));
});

it('turns IPQualityScore running out of credits into QuotaExceeded', function () {
    Http::fake(['ipqualityscore.com/*' => Http::response([
        'success' => false, 'message' => 'You have insufficient credits to make this query.',
    ])]);

    expect(fn () => IpReputation::check('1.2.3.4', driver: 'ipqualityscore'))->toThrow(QuotaExceeded::class, 'per_month')
        ->and(IpReputation::available('ipqualityscore'))->toBeFalse();
});

it('tells VPNDetection flags apart from a clean IP', function (array $flags, array $tags, string $verdict) {
    Http::fake(['api.vpndetection.io/*' => Http::response([
        'ip' => '1.2.3.4', 'is_vpn' => false, 'is_relay' => false, 'is_tor' => false, 'location' => ['country' => ''], 'asn' => ['asn' => 0, 'name' => ''],
        ...$flags,
    ])]);

    $reputation = IpReputation::check('1.2.3.4', driver: 'vpndetection');

    expect($reputation->tags)->toBe($tags)
        ->and($reputation->verdict())->toBe($verdict)
        ->and($reputation->country)->toBeNull()
        ->and($reputation->asn)->toBeNull();

    Http::assertSent(fn (Request $request) => $request->hasHeader('Authorization', 'Bearer vpndetection-key'));
})->with([
    'nothing' => [[], [], Reputation::VERDICT_CLEAN],
    'tor' => [['is_tor' => true], ['tor'], Reputation::VERDICT_SUSPICIOUS],
    'a privacy relay' => [['is_relay' => true], ['relay'], Reputation::VERDICT_CLEAN],
    'two kinds of proxy' => [['is_resproxy' => true, 'is_pubproxy' => true], ['proxy'], Reputation::VERDICT_SUSPICIOUS],
    'a server' => [['is_hosting' => true], ['hosting'], Reputation::VERDICT_CLEAN],
]);

it('lets the config choose which VPNDetection tags are suspicious', function () {
    config()->set('ip-reputation.drivers.vpndetection.suspicious_tags', ['tor']);
    Http::fake(['api.vpndetection.io/*' => Http::response(['is_vpn' => true])]);

    expect(IpReputation::check('1.2.3.4', driver: 'vpndetection')->verdict())->toBe(Reputation::VERDICT_CLEAN);
});

it('never caches a VPNDetection answer without the VPN flag as clean', function () {
    Http::fake(['api.vpndetection.io/*' => Http::response(['ip' => '1.2.3.4', 'is_tor' => false])]);

    expect(fn () => IpReputation::check('1.2.3.4', driver: 'vpndetection'))->toThrow(RuntimeException::class, 'without is_vpn')
        ->and(IpReputation::cached('1.2.3.4', 'vpndetection'))->toBeNull();
});

it('asks VPNDetection again the next day once its quota is spent', function () {
    Http::fake(['api.vpndetection.io/*' => Http::response(['error' => 'quota exceeded'], 429)]);

    expect(fn () => IpReputation::check('1.2.3.4', driver: 'vpndetection'))->toThrow(QuotaExceeded::class, 'per_day');
});

it('uses the Retry-After of a 429 when the provider sends one', function () {
    Http::fake(['cti.api.crowdsec.net/*' => Http::response([], 429, ['Retry-After' => '120'])]);

    try {
        IpReputation::check('1.2.3.4', driver: 'crowdsec');
        $this->fail('QuotaExceeded expected');
    } catch (QuotaExceeded $e) {
        expect($e->retryAfter)->toBe(120)->and($e->provider)->toBe('crowdsec');
    }
});

it('stops AbuseIPDB at its daily limit', function () {
    config()->set('ip-reputation.drivers.abuseipdb.limits.per_day', 1);
    Http::fake(['api.abuseipdb.com/*' => Http::response(['data' => ['abuseConfidenceScore' => 0]])]);

    IpReputation::check('1.2.3.4', driver: 'abuseipdb');

    expect(fn () => IpReputation::check('5.6.7.8', driver: 'abuseipdb'))->toThrow(QuotaExceeded::class, 'per_day');
});

it('reports an IP to AbuseIPDB on its own quota', function () {
    Http::fake(['api.abuseipdb.com/api/v2/report' => Http::response(['data' => ['ipAddress' => '1.2.3.4', 'abuseConfidenceScore' => 52]])]);

    /** @var AbuseIpDbDriver $abuseipdb */
    $abuseipdb = IpReputation::driver('abuseipdb');
    $score = $abuseipdb->report('1.2.3.4', [AbuseIpDbDriver::WEB_APP_ATTACK, AbuseIpDbDriver::BAD_WEB_BOT], 'GET /.env', CarbonImmutable::parse('2026-11-28 10:00:00', 'UTC'));

    expect($score)->toBe(52)
        ->and($abuseipdb->reportQuota()->remaining()['per_day'])->toBe(999)
        ->and($abuseipdb->quota()->remaining()['per_day'])->toBe(1000);

    Http::assertSent(fn (Request $request) => $request->method() === 'POST'
        && $request['ip'] === '1.2.3.4'
        && $request['categories'] === '21,19'
        && $request['comment'] === 'GET /.env'
        && $request['timestamp'] === '2026-11-28T10:00:00+00:00'
        && $request->hasHeader('Key', 'abuseipdb-key'));
});

it('refuses a report AbuseIPDB rate-limits (same IP within 15 minutes)', function () {
    Http::fake(['api.abuseipdb.com/*' => Http::response(['errors' => [['status' => 429]]], 429, ['Retry-After' => '900'])]);

    /** @var AbuseIpDbDriver $abuseipdb */
    $abuseipdb = IpReputation::driver('abuseipdb');

    expect(fn () => $abuseipdb->report('1.2.3.4', [AbuseIpDbDriver::PORT_SCAN]))->toThrow(QuotaExceeded::class, 'retry in 900s');
});

it('needs no key for Shodan InternetDB but one for the others', function () {
    config()->set('ip-reputation.drivers.greynoise.api_key', null);
    Http::fake(['internetdb.shodan.io/*' => Http::response(['ip' => '1.2.3.4'])]);

    expect(IpReputation::check('1.2.3.4', driver: 'shodan')->verdict())->toBe(Reputation::VERDICT_CLEAN)
        ->and(fn () => IpReputation::check('1.2.3.4', driver: 'greynoise'))->toThrow(RuntimeException::class, 'greynoise API key missing');
});

it('keeps tags through the cache', function () {
    Http::fake(['internetdb.shodan.io/*' => Http::response(['tags' => ['vpn'], 'ports' => [80]])]);

    IpReputation::check('1.2.3.4', driver: 'shodan');

    expect(IpReputation::cached('1.2.3.4', 'shodan')?->tags)->toBe(['vpn', 'port:80']);
});
