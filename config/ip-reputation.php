<?php

return [

    /*
    | Driver used by IpReputation::check(). Only "virustotal" ships today;
    | add your own with IpReputation::extend('name', fn ($app) => new MyDriver).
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

    'drivers' => [

        'virustotal' => [
            'api_key' => env('VIRUSTOTAL_API_KEY'),
            'base_url' => env('VIRUSTOTAL_BASE_URL', 'https://www.virustotal.com/api/v3'),
            'timeout' => (int) env('VIRUSTOTAL_TIMEOUT', 10),

            // Public (free) API defaults. Set any of them to null for a premium key.
            'limits' => [
                'per_minute' => 4,
                'per_day' => 500,
                'per_month' => 15500,
            ],
        ],

    ],

];
