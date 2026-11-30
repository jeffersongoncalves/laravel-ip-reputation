<?php

use Illuminate\Support\Facades\Http;
use JeffersonGoncalves\IpReputation\Facades\IpReputation;

function fakeRipestat(): void
{
    Http::fake([
        'stat.ripe.net/data/prefix-overview/*' => Http::response(['data' => [
            'announced' => true, 'resource' => '72.60.149.0/24',
            'asns' => [['asn' => 47583, 'holder' => 'AS-HOSTINGER Hostinger Operations UAB']],
        ]]),
        'stat.ripe.net/data/rir-geo/*' => Http::response(['data' => [
            'located_resources' => [['resource' => '72.60.0.0/16', 'location' => 'LT']],
        ]]),
    ]);
}

it('reads the BGP prefix, origin AS and registry country of an IP', function () {
    fakeRipestat();

    expect(IpReputation::network('72.60.149.85')->toArray())->toMatchArray([
        'ip' => '72.60.149.85',
        'announced' => true,
        'prefix' => '72.60.149.0/24',
        'asn' => 47583,
        'as_name' => 'AS-HOSTINGER Hostinger Operations UAB',
        'registry_country' => 'LT',
        'registry_block' => '72.60.0.0/16',
    ]);
});

it('caches the network and asks again when fresh', function () {
    fakeRipestat();

    IpReputation::network('72.60.149.85');
    IpReputation::network('72.60.149.85');
    Http::assertSentCount(2);

    IpReputation::network('72.60.149.85', fresh: true);
    Http::assertSentCount(4);
});

it('leaves the prefix and AS empty for an unannounced IP', function () {
    Http::fake([
        'stat.ripe.net/data/prefix-overview/*' => Http::response(['data' => ['announced' => false, 'resource' => '203.0.113.0/24', 'asns' => []]]),
        'stat.ripe.net/data/rir-geo/*' => Http::response(['data' => ['located_resources' => []]]),
    ]);

    $network = IpReputation::network('8.8.4.4');

    expect($network->announced)->toBeFalse()
        ->and($network->prefix)->toBeNull()
        ->and($network->asn)->toBeNull()
        ->and($network->registryCountry)->toBeNull();
});

it('refuses a private IP', function () {
    IpReputation::network('10.0.0.1');
})->throws(InvalidArgumentException::class);
