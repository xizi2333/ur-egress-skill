# Changelog

All notable changes to `home-egress-skill` are documented here.

## [2.1.1] — 2026-12-18

### Added

- **`urnetwork hunt` automated residential screening**: Added `skills/home-egress/scripts/hunt.py` and wired `urnetwork hunt` into `egress.py` with multi-city location discovery, cross-run exclusion caching, commercial-transit filtering, `URLError`/`429` backoff retries, two-stage probing, and post-restore liveness verification.
- **`v2rayn` export format**: `urnetwork export --format v2rayn` emits ready-to-use v2rayN HTTP/TLS/SNI server parameters and percent-encoded URI with default secret masking.
- **Additional HK/TW broadband PTRs**: Added `.ctinets.com`, `-on-nets.com`, and `.veetime.com` to `RESIDENTIAL_PTR_PATTERNS`.

### Fixed

- **Windows compatibility**: Guarded POSIX-only `os.getuid()`, `os.O_NOFOLLOW`, `os.O_NONBLOCK`, and mode-bit checks across `egress.py` and unit tests while preserving strict POSIX enforcement on Linux/macOS.

## [2.1.0] — 2026-12-12

Forked and extended from upstream `Aviatorxx/residential-egress-skill` v2.0.0 (MIT).

### Added

- **`urnetwork export` new formats (`sing-box` & `uri`)**: Export URnetwork hosted proxies directly as sing-box JSON outbound objects (with TLS SNI & verification enabled for HTTPS) or standard percent-encoded proxy URIs (`https://`, `http://`, `socks5h://`) for `ALL_PROXY` / Playwright / SDKs, with default credential masking and private `0600` `--out` writes.
- **`ledger` subcommand (`ledger PATH [--label ...] [--limit N] [--fail-on-drift]`)**: Safely reads private `0600` JSONL audit ledgers created by `check-ip --ledger` to summarize pass rates, unique exit IPs, country coverage, per-label rollups, and cross-session IP drift transitions (exiting `3` under `--fail-on-drift`).
- **Structured check breakdown & probe latency stats**: `check-ip` now reports `latency_summary` (`min_ms`, `avg_ms`, `max_ms`) across successful probes and an explicit boolean gate breakdown (`assessment.checks`) so agents and automation can diagnose unmet strict criteria deterministically.
- **Expanded broadband PTR & datacenter detection**: Added consumer residential broadband PTR patterns across HK, SG, TW, KR, AU/NZ, UK/EU, and North America alongside additional cloud/VPS datacenter patterns (Scaleway, Kamatera, M247, Datacamp, UpCloud, Leaseweb, Psychz).
- **`sing-box` environment check & Python packaging**: `doctor` now detects `sing-box` alongside `mihomo` and `openvpn`, and `pyproject.toml` exposes the zero-dependency `home-egress` CLI entry point for `pipx` / `uv tool install`.

### Changed

- Renamed skill directory and installer target to `home-egress` (`skills/home-egress/`), honoring `HOME_EGRESS_CONFIG_DIR` with backward-compatible fallback to `RESIDENTIAL_EGRESS_CONFIG_DIR`.

## [2.0.0] — 2026-12-12 (Upstream `residential-egress-skill`)

- Evidence-based `RESIDENTIAL_CANDIDATE` verdicts requiring 3/3 successful probes, HTTPS IPQuery metadata, local PTR checks, `--strict` exit code `3`, `--expect-country` / `--expect-ip`, whitelist OpenVPN auditing, private stdin/file credential handling, OpenAPI-aligned URnetwork mutations, and offline + loopback regression tests.
