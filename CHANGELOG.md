# Changelog

All notable changes to this project will be documented in this file.

## 1.0.0 - 2026-11-28

First release.

- `IpReputation::check($ip)` with a VirusTotal driver (`GET /ip_addresses/{ip}`): verdict, engine counts, reputation score, ASN, owner, country, network.
- Free-tier quota kept for you: 4 lookups/min, 500/UTC day, 15.5K/month, counted in the cache; a call over the limit is refused before the API and doesn't count. A 429 marks the minute as spent.
- Results cached a day (`cache_ttl`); private and invalid IPs refused without a lookup.
- `ip-reputation:check {ip} --fresh` command.
- Custom drivers via `IpReputation::extend()`.

## [Unreleased]
