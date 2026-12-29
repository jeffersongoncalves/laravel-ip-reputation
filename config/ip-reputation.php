<?php

return [

    /*
    | Driver used by IpReputation::check() when none is given: virustotal,
    | abuseipdb, greynoise, otx, shodan, ipqualityscore, crowdsec or
    | vpndetection. Add your own with
    | IpReputation::extend('name', fn ($app) => new MyDriver).
    */
    'driver' => env('IP_REPUTATION_DRIVER', 'virustotal'),

    /*
    | How long a lookup is reused before the API is asked again, in seconds.
    | Reputation moves slowly and the free tiers are tight: one day by default.
    */
    'cache_ttl' => (int) env('IP_REPUTATION_CACHE_TTL', 86400),

    // Cache store for results and quota counters; null = the default store.
    // Use a shared store (redis, database) when several servers share one key.
    'cache_store' => env('IP_REPUTATION_CACHE_STORE'),

    /*
    | IpReputation::network(): BGP prefix, origin AS and registry country
    | from RIPEstat, free and without a key. sourceapp names your app to
    | RIPE (asked of heavy users). Routing moves slowly: a week of cache.
    */
    'network' => [
        'base_url' => env('IP_REPUTATION_RIPESTAT_URL', 'https://stat.ripe.net/data'),
        'sourceapp' => env('IP_REPUTATION_RIPESTAT_SOURCEAPP'),
        'timeout' => (int) env('IP_REPUTATION_RIPESTAT_TIMEOUT', 10),
        'cache_ttl' => (int) env('IP_REPUTATION_NETWORK_CACHE_TTL', 604800),
    ],

    /*
    | Each driver: api_key, optional base_url and timeout, and limits per
    | minute / UTC day / UTC month (null = no limit of ours; a 429 still
    | stops the calls until its Retry-After). Defaults are each free plan
    | where the provider publishes it: raise or null them for a paid key.
    */
    'drivers' => [

        'virustotal' => [
            'api_key' => env('VIRUSTOTAL_API_KEY'),
            'base_url' => env('VIRUSTOTAL_BASE_URL', 'https://www.virustotal.com/api/v3'),
            'timeout' => (int) env('VIRUSTOTAL_TIMEOUT', 10),
            'limits' => ['per_minute' => 4, 'per_day' => 500, 'per_month' => 15500],
        ],

        'abuseipdb' => [
            'api_key' => env('ABUSEIPDB_API_KEY'),
            'timeout' => (int) env('ABUSEIPDB_TIMEOUT', 10),
            'max_age_days' => 90, // reports considered, 1-365
            'threshold' => 75, // abuseConfidenceScore from which the IP is malicious
            'limits' => ['per_minute' => null, 'per_day' => 1000, 'per_month' => null],
            'report_limits' => ['per_minute' => null, 'per_day' => 1000, 'per_month' => null],
        ],

        'greynoise' => [
            'api_key' => env('GREYNOISE_API_KEY'),
            'timeout' => (int) env('GREYNOISE_TIMEOUT', 10),
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => null],
        ],

        'otx' => [
            'api_key' => env('OTX_API_KEY'),
            'timeout' => (int) env('OTX_TIMEOUT', 10),
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => null],
        ],

        // InternetDB: no key, free for non-commercial use.
        'shodan' => [
            'timeout' => (int) env('SHODAN_TIMEOUT', 10),
            'malicious_tags' => ['compromised', 'malware', 'c2'],
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => null],
        ],

        'ipqualityscore' => [
            'api_key' => env('IPQUALITYSCORE_API_KEY'),
            'timeout' => (int) env('IPQUALITYSCORE_TIMEOUT', 10),
            'strictness' => 0, // 0-3; IPQS recommends 0 or 1 for the fewest false positives
            'threshold' => 90, // fraud_score from which the IP is malicious
            'suspicious_threshold' => 75,
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => 1000],
        ],

        'crowdsec' => [
            'api_key' => env('CROWDSEC_CTI_API_KEY'),
            'timeout' => (int) env('CROWDSEC_TIMEOUT', 10),
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => null],
        ],

        // Key: app.vpndetection.io/auth/signup. Terms and privacy: vpndetection.io/terms, vpndetection.io/privacy.
        'vpndetection' => [
            'api_key' => env('VPNDETECTION_API_KEY'),
            'timeout' => (int) env('VPNDETECTION_TIMEOUT', 10),
            'suspicious_tags' => ['vpn', 'tor', 'proxy'], // also: relay, hosting
            'limits' => ['per_minute' => null, 'per_day' => null, 'per_month' => null],
        ],

    ],

];
