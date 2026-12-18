# home-egress-skill

**Verify residential exit IPs with evidence, track cross-session drift, audit OpenVPN configs, and export private URnetwork / VPN Gate routes — built for AI agents and humans.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20stdlib%20only-brightgreen.svg)](pyproject.toml)
[![Tests](https://github.com/0xkaka/home-egress-skill/actions/workflows/tests.yml/badge.svg)](https://github.com/0xkaka/home-egress-skill/actions/workflows/tests.yml)

**English** · [简体中文](README.zh-CN.md) · [Quick start](#quick-start) · [Commands](#commands) · [What's new in v2.1](#whats-new-in-v21) · [Security boundaries](#security-boundaries)

---

## Overview

`home-egress-skill` packages a portable `SKILL.md` agent skill and a zero-dependency Python 3.9+ CLI ([`skills/home-egress/scripts/egress.py`](skills/home-egress/scripts/egress.py)) for working with home broadband egress proxies:

- **Evidence-based exit checks (`check-ip`)**: Runs 3 full `curl` probes (no ambient proxy leakage, no argv credential exposure), queries `api.ipquery.io` over HTTPS plus local reverse DNS, outputs latency stats (`min`/`avg`/`max`) and a boolean `assessment.checks` breakdown, and enforces `--strict` (exit `3` on unmet checks).
- **Cross-session drift ledger (`ledger`)**: Summarizes private `0600` JSONL audit ledgers written by `check-ip --ledger` — tracking pass rate, unique IPs, countries, per-label rollups, and IP drift transitions (`--fail-on-drift`).
- **Whitelist OpenVPN auditor (`ovpn-audit`)**: Scans untrusted `.ovpn` files (or Base64 VPN Gate blobs) for dangerous execution/credential directives, blocks unsupported syntax, and writes re-verified `0600` filtered copies.
- **URnetwork Operator API & automated hunter (`urnetwork`)**: Anonymous multi-city location lookup, offline `--dry-run` previews, stdin auth-code login, automated `urnetwork hunt` (multi-city discovery, datacenter/commercial-transit exclusion, backoff retries, two-stage probing, post-restore liveness verification), hosted proxy management, in-memory checks (`--urnetwork-client-id`), and private exports for **v2rayN**, **Clash/Mihomo**, **sing-box**, **Shadowrocket**, **curl**, and **proxy URI**.
- **VPN Gate mode advisor (`vpngate decide`)**: Deterministic 4-mode deployment triage for [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub) based strictly on confirmed user assets.

## Quick start

### Option 1: Install as an Agent Skill

Install into Antigravity, Claude Code, Codex, Cursor, Hermes, Grok, OpenClaw, or `~/.agents/skills`:

```bash
npx skills add 0xkaka/home-egress-skill
```

Or use the zero-Node conflict-safe shell installer:

```bash
git clone https://github.com/0xkaka/home-egress-skill.git
cd home-egress-skill
./install.sh --target antigravity --dry-run --backup
./install.sh --target antigravity --backup
```

Supported `--target` values: `agents,claude,codex,hermes,grok,antigravity,cursor,openclaw` (also supports `--copy` and `--uninstall`).

### Option 2: Install CLI directly (`pipx` / `uv`) or run from source

```bash
# Install `home-egress` command (zero runtime dependencies)
pipx install git+https://github.com/0xkaka/home-egress-skill.git
# or: uv tool install git+https://github.com/0xkaka/home-egress-skill.git

# Or run directly without installation (Python 3.9+ stdlib only; live probes need curl)
CLI=skills/home-egress/scripts/egress.py
python3 "$CLI" doctor
python3 "$CLI" urnetwork create --country JP --dry-run --json
python3 "$CLI" vpngate decide --has-vps --json
```

## Commands

| Command | Purpose |
| --- | --- |
| `doctor` | Check Python, `curl`, `git`, `npx`, `mihomo >= 1.19.34`, `sing-box`, `openvpn`, URnetwork auth state, and installed skills. |
| `check-ip` | Run 3-probe stability + latency checks, HTTPS IPQuery + PTR lookup, strict country/IP matching, and optional `0600` JSONL ledger logging. |
| `ledger` | Summarize a private `0600` JSONL audit ledger (pass rate, unique IPs, countries, per-label rollups, drift events, `--fail-on-drift`). |
| `ovpn-audit` | Whitelist-audit `.ovpn` configs (supports `- --base64`) and optionally write a re-audited `0600` copy via `--sanitize-out`. |
| `urnetwork ...` | `hunt`, `login`, `locations`, `providers`, `create`, `list`, `remove`, `rotate`, and `export` (`v2rayn` / `clash` / `sing-box` / `shadowrocket` / `curl` / `uri`). |
| `vpngate decide` | Recommend one of 4 `vpngate-auto-sub` deployment modes from confirmed assets (`--overseas`, `--has-vps`, `--has-airport`, `--has-cloudflare`). |

<details>
<summary>Common CLI recipes</summary>

```bash
CLI="python3 skills/home-egress/scripts/egress.py"

# 1. Verify a local Clash/Mihomo/sing-box proxy listener against Japan in strict mode
$CLI check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json

# 2. Record periodic checks to a private 0600 ledger and check for cross-session IP drift
$CLI check-ip --proxy http://127.0.0.1:7890 --label jp-main --ledger "$HOME/egress-audit.jsonl" --strict --json
$CLI ledger "$HOME/egress-audit.jsonl" --label jp-main --fail-on-drift --json

# 3. Check live URnetwork supply anonymously, then login privately via stdin
$CLI urnetwork locations --query "Singapore" --type country --json
printf '%s' "<AUTH_CODE>" | $CLI urnetwork login --code-stdin --save --json
$CLI urnetwork list --json

# 4. Auto-hunt a clean US residential node in memory and export directly to v2rayN
$CLI urnetwork hunt --country US --replace-existing --export-format v2rayn --export-out "$HOME/ur-v2rayn.txt" --json

# 5. Check an existing hosted URnetwork proxy in memory and export to sing-box or Clash
$CLI check-ip --urnetwork-client-id "$PROXY_ID" --expect-country US --strict --json
$CLI urnetwork export --client-id "$PROXY_ID" --format v2rayn --protocol https --out "$HOME/ur-v2rayn.txt"
$CLI urnetwork export --client-id "$PROXY_ID" --format sing-box --protocol https --out "$HOME/ur-singbox.json"
$CLI urnetwork export --client-id "$PROXY_ID" --format clash --protocol https --out "$HOME/ur-clash.yaml"
$CLI urnetwork export --client-id "$PROXY_ID" --format uri --protocol https --out "$HOME/ur-proxy.uri"

# 6. Audit a downloaded OpenVPN profile before running it
$CLI ovpn-audit candidate.ovpn --sanitize-out "$HOME/filtered.ovpn" --json
```

</details>

## What's new in v2.1

Building on upstream `residential-egress-skill` v2.0.0, this release adds:

1. **`sing-box` & `uri` exports**: Export URnetwork hosted proxies directly as sing-box JSON outbounds (with TLS SNI & certificate validation for HTTPS) or standard percent-encoded proxy URIs (`https://`, `http://`, `socks5h://`) for `ALL_PROXY` / Playwright / HTTP clients.
2. **Audit ledger drift analysis (`ledger`)**: Inspect private `0600` JSONL ledgers from `check-ip --ledger` to report pass rate, unique exit IPs, per-label rollups, and IP drift transitions — with `--fail-on-drift` returning exit code `3` for automated monitoring.
3. **Structured gate breakdown & latency stats**: `check-ip --json` now outputs `latency_summary` (`min_ms`, `avg_ms`, `max_ms`) and `assessment.checks` (boolean map of every strict gate) so AI agents don't need to parse prose to see what failed.
4. **Broader residential PTR & datacenter coverage**: Added broadband PTR patterns across Hong Kong, Singapore, Taiwan, South Korea, Australia/New Zealand, Europe, and North America, plus additional VPS/cloud datacenter signatures.
5. **`pyproject.toml` packaging & `sing-box` diagnostics**: Installable via `pipx` / `uv tool install` as `home-egress`, while keeping zero third-party runtime dependencies and full compatibility with `npx skills add`.
6. **Automated `urnetwork hunt` & `v2rayn` export + Windows compatibility**: Added `urnetwork hunt` ([`skills/home-egress/scripts/hunt.py`](skills/home-egress/scripts/hunt.py)) for multi-city residential screening with retry/backoff, cross-run datacenter exclusion, commercial-transit filtering, and post-restore liveness checks; added `urnetwork export --format v2rayn`; fixed POSIX-only `os.getuid`/`O_NOFOLLOW` calls so ledger, auth, and exports run cleanly on Windows as well as Linux/macOS.

## Testing

```bash
REQUIRE_LOOPBACK_TESTS=1 python3 -m unittest discover -s tests -v
```

All tests use Python's built-in `unittest` with synthetic fixtures, isolated temporary directories, and two local loopback mock servers (automated in GitHub Actions across Python 3.9, 3.12, and 3.14).

## Security boundaries

- `check-ip` evaluates local evidence only (`RESIDENTIAL_CANDIDATE` is a heuristic, not a guarantee of household ownership, fraud score, or future uptime).
- Hosted URnetwork proxies and optional MCP `fetch` ([`.mcp.json`](.mcp.json)) terminate on URnetwork's servers; volunteer relays are untrusted third parties. Always connect to `https://` targets and never route banking, payment, or primary password traffic over public residential relays.
- Credentials, exported configs, and audit ledgers use `0600` private files with symlink/hardlink refusal. See [SECURITY.md](SECURITY.md) for full details.

## Credits & License

- Licensed under the [MIT License](LICENSE).
- Forked and extended from [`Aviatorxx/residential-egress-skill`](https://github.com/Aviatorxx/residential-egress-skill) (MIT, Copyright (c) 2026 Aviatorxx).
- Upstream ecosystems: [URnetwork](https://ur.io) · [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub) · [VPN Gate](https://www.vpngate.net/)
