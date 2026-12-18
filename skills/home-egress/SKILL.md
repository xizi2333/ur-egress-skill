---
name: home-egress
description: >-
  Automatically hunt, verify, and export clean low-latency residential exit
  proxies (URnetwork), inspect residential exit IP stability and metadata, track
  cross-session IP drift via JSONL ledgers, audit untrusted OpenVPN profiles,
  and plan VPN Gate deployments. Use for home broadband proxy checks,
  家宽出口核验, URnetwork 自动筛选住宅节点, .ovpn review, ledger drift reports,
  or exports to v2rayN, Clash/Mihomo, sing-box, Shadowrocket, and URI.
license: MIT
metadata:
  version: "2.1.0"
  homepage: https://github.com/0xkaka/home-egress-skill
---

# Home Egress

Resolve `CLI` to the absolute path of `scripts/egress.py` beside this file (or use
`home-egress` if installed via `pyproject.toml`). Use `python` on Windows or
`python3` on POSIX (`python "$CLI" <command> --json`).
Use `doctor` for environment or installation issues. A profile review, ledger summary,
or offline `--dry-run` preview does not require login, curl, or a VPN.

## Choose the smallest workflow

- **Hunt a clean, low-latency residential proxy (recommended for URnetwork)**:
  Run `urnetwork hunt --country US --code-stdin --replace-existing --export-format v2rayn --export-out NEW_PATH --json`
  (or pass `URNETWORK_JWT` in env). Multi-query city discovery, datacenter/transit
  rejection, two-stage latency/stability probing, and post-restore liveness checks
  are handled automatically.
- **Inspect an address or live proxy** with `check-ip --ip ADDRESS` (metadata lookup
  only) or `check-ip --proxy-stdin --expect-country US --strict --json` (live probe).
- **Analyze historical drift** with `ledger PATH [--label LABEL] [--fail-on-drift]`.
- **Review an OpenVPN profile locally** with `ovpn-audit FILE` or `ovpn-audit - --base64`.
  Report line numbers and categories only. Use `--sanitize-out` for a filtered copy.
  Never execute a downloaded profile as part of an audit.
- **Plan VPN Gate** using `vpngate decide` with confirmed assets only (`--overseas`,
  `--has-vps`, `--has-airport`, `--has-cloudflare`). See [deployment checks](references/vpngate-modes.md).

## URnetwork Workflow

1. **Authentication (prefer memory-only on Windows)**:
   - Prefer `URNETWORK_JWT` / `URNETWORK_API_KEY` env vars or piping a single-use
     5-minute auth code from [account settings](https://ur.io/app/account/settings)
     via `--code-stdin` without `--save`. Never print tokens in chat or logs.
   - Mint a persistent `urn_...` API key only on explicit request.
2. **Automated residential hunting (`urnetwork hunt`)**:
   - Preview offline first with `urnetwork hunt --country US --dry-run --json`.
   - When authorized to replace an existing free-tier slot, pass `--replace-existing`.
   - Use `--exclude-file PATH` (outside the repo) to remember rejected datacenter
     and dead `provider_client_id`s across runs.
   - Search North America (`US`, `CA`) first for lower relay RTT, or pass multiple
     countries (`--country US CA TW JP HK KR SG`).
   - Never pay, upgrade, or bypass rate limits; `hunt` backs off on `429` and stops
     on `upgrade_required`.
3. **Manual pinning & inspection (when targeting a specific location)**:
   - Discover locations with `urnetwork locations --query "Dallas" --type city`.
   - Enumerate providers with `urnetwork providers --location-id LOCATION_ID`.
   - Create via `urnetwork create --client-id PROVIDER_ID` and verify in memory
     with `check-ip --urnetwork-client-id PROXY_ID --expect-country US --strict`.
4. **Private export**:
   - Export outside the repo with `urnetwork export --client-id PROXY_ID --format v2rayn --protocol https --out NEW_PATH`.
   - Supported formats: `v2rayn`, `clash`, `sing-box`, `shadowrocket`, `curl`, and `uri`.
   - Without `--out` the preview is masked. Avoid `--reveal` in chat and logs.
   - See [API and protocol reference](references/urnetwork-api.md).

## Report evidence

Always report:
- Observed `exit_ip`, `successful_probes / attempted_probes`, `latency_summary` (`min_ms`, `avg_ms`, `max_ms`), `country_code`, `isp`, `reverse_dns`, risk flags (`hosting`, `proxy`, `mobile`), `assessment.verdict`, `assessment.checks`, and any missing evidence.
- `RESIDENTIAL_CANDIDATE` (`passes_checks: true`) remains a heuristic based on local probes, PTR, and IPQuery metadata; never guarantee fraud score, household ownership, or future uptime.
- If live verification is unavailable, label the route unverified. See [verdicts and exit codes](references/ip-verification.md).

Treat volunteer relays as untrusted. Use `https://` targets and keep banking,
payment, or primary credential traffic off public residential relays.
