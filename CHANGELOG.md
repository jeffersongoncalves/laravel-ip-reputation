# Changelog

All notable changes to this project will be documented in this file.

## 1.1.0 - 2026-11-29

Six drivers next to VirusTotal, all answering with the same `Reputation`:

- `abuseipdb` — `abuseConfidenceScore` (malicious from `threshold`, 75), 1,000 checks/day free. `AbuseIpDbDriver::report()` reports an IP on its own `report_limits` quota.
- `greynoise` — internet scanner classification; benign scanners and known business services count as harmless.
- `otx` — AlienVault OTX pulses listing the IP; allowlisted IPs count as harmless.
- `shodan` — Shodan InternetDB (no key): open ports and CVEs, `malicious_tags` configurable.
- `ipqualityscore` — `fraud_score` (malicious from 90, suspicious from 75), 1,000 lookups free.
- `crowdsec` — CrowdSec CTI reputation, behaviors and classifications.

Also:

- Shared `Drivers\HttpDriver` base: API key check, per-driver quota, 429 → `QuotaExceeded` with the provider's `Retry-After`, 404 (IP never seen) read as clean.
- `Reputation::$tags`: Tor/VPN/proxy flags, behaviors, ports, CVEs.
- `VirusTotalDriver` now extends `HttpDriver`: its constructor changed (only matters if you built it by hand instead of through the manager).

## 1.0.0 - 2026-11-28

First release.

- `IpReputation::check($ip)` with a VirusTotal driver (`GET /ip_addresses/{ip}`): verdict, engine counts, reputation score, ASN, owner, country, network.
- Free-tier quota kept for you: 4 lookups/min, 500/UTC day, 15.5K/month, counted in the cache; a call over the limit is refused before the API and doesn't count. A 429 marks the minute as spent.
- Results cached a day (`cache_ttl`); private and invalid IPs refused without a lookup.
- `ip-reputation:check {ip} --fresh` command.
- Custom drivers via `IpReputation::extend()`.

## [Unreleased]
