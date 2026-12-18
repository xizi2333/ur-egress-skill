#!/usr/bin/env python3
"""Automated residential proxy hunting for URnetwork free/hosted accounts.

Combines multi-query location discovery, cross-run exclusion of datacenter/dead
providers, backoff retries for transient network/429 errors, two-stage fast
filtering, post-restore liveness verification, and secret-safe export.
"""

from __future__ import annotations

import argparse
import getpass
import http.client
import json
import os
import sys
import time
import urllib.error
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import egress  # noqa: E402

DC_HEAVY_CITY_KEYWORDS = (
    "ashburn",
    "fremont",
    "secaucus",
    "cedar knolls",
    "elk grove village",
    "north bergen",
    "clifton",
    "piscataway",
    "herndon",
    "reston",
    "manassas",
    "dulles",
    "buffalo",
    "alviso",
    "falkenstein",
    "helsinki",
    "limburg",
    "gravelines",
    "roubaix",
    "strasbourg",
)

COUNTRY_CITY_QUERIES: Dict[str, List[str]] = {
    "US": [
        "California", "Los Angeles", "San Jose", "San Diego", "Seattle", "Washington",
        "Oregon", "Arizona", "Phoenix", "Nevada", "Las Vegas", "Utah", "Salt Lake City",
        "Colorado", "Denver", "Texas", "Dallas", "Houston", "Illinois", "Chicago",
        "Florida", "Miami", "Georgia", "Atlanta", "Ohio", "Columbus", "New York",
        "North Carolina", "United States",
    ],
    "CA": ["Vancouver", "Toronto", "Montreal", "Calgary", "Ontario", "Canada"],
    "TW": ["Taiwan", "Taipei", "Taichung", "Kaohsiung"],
    "JP": ["Japan", "Tokyo", "Osaka"],
    "HK": ["Hong Kong", "Tsuen Wan", "Kwai Chung"],
    "KR": ["South Korea", "Seoul", "Gyeonggi-do"],
    "SG": ["Singapore"],
    "GB": ["United Kingdom", "London", "Manchester"],
    "DE": ["Germany", "Berlin", "Munich"],
    "AU": ["Australia", "Sydney", "Melbourne"],
}

DEFAULT_ANY_COUNTRIES = ("US", "CA", "TW", "JP", "HK", "KR", "SG")

NATIVE_RESIDENTIAL_ISPS = (
    "comcast", "xfinity", "at&t", "sbcglobal", "verizon", "fios",
    "charter", "spectrum", "cox communications", "frontier", "centurylink",
    "quantum fiber", "google fiber", "optimum", "altice", "cablevision",
    "mediacom", "windstream", "kinetic", "suddenlink", "astound", "rcn",
    "sonic", "ziply", "telus", "rogers", "bell canada", "bell aliant", "shaw",
    "videotron", "eastlink", "sasktel",
    "ocn", "kddi", "au one", "softbank", "yahoo japan", "j:com",
    "sony network", "so-net", "nifty", "biglobe", "plala", "eonet", "chubu",
    "ntt communications", "ntt east", "ntt west",
    "chunghwa", "hinet", "taiwan fixed", "seednet", "kbro", "fetnet", "vee time",
    "pccw", "hkt", "netvigator", "hkbn", "hong kong broadband", "hgc", "i-cable",
    "singtel", "singnet", "starhub", "m1 ", "myrepublic", "viewqwest",
    "korea telecom", "kornet", "sk broadband", "lg uplus", "lg powercomm",
    "british telecommunications", "virgin media", "sky uk", "talktalk", "zen internet",
    "deutsche telekom", "vodafone", "o2 deutschland", "telefonica", "1&1",
    "orange", "free sas", "proxad", "bouygues", "sfr",
    "kpn", "ziggo", "swisscom", "telia", "telenor",
    "telstra", "optus", "tpg", "aussie broadband", "spark", "one nz",
)

COMMERCIAL_TRANSIT_ISPS = (
    "cogent communications",
    "ntt america",
    "hurricane electric",
    "zayo",
    "gtt communications",
    "arelion",
    "twelve99",
)


def is_native_broadband_isp(meta: Dict[str, Any]) -> bool:
    """Return True if metadata ISP/Org matches a consumer residential broadband ISP."""
    hay = f"{meta.get('isp') or ''} {meta.get('org') or ''}".lower()
    if any(t in hay for t in COMMERCIAL_TRANSIT_ISPS):
        return False
    return any(kw in hay for kw in NATIVE_RESIDENTIAL_ISPS)


def is_commercial_transit_isp(meta: Dict[str, Any]) -> bool:
    hay = f"{meta.get('isp') or ''} {meta.get('org') or ''}".lower()
    return any(t in hay for t in COMMERCIAL_TRANSIT_ISPS)


def resolve_hunt_token(
    *,
    token_env: Optional[str] = None,
    code_stdin: bool = False,
    allow_prompt: bool = False,
) -> str:
    """Resolve URnetwork JWT/API key in memory without persisting credentials."""
    if code_stdin:
        secret = sys.stdin.read().strip()
        if not secret:
            raise egress.InputError("Expected an auth code or JWT on stdin.")
        if secret.startswith("eyJ") and secret.count(".") == 2:
            return secret
        status, resp = egress.urnetwork_request(
            "POST",
            "/auth/code-login",
            body={"auth_code": secret, "request_id": str(uuid.uuid4())},
        )
        diag = egress.diagnose_urnetwork_error(status, resp)
        if diag:
            raise egress.ResponseError("URnetwork code-login failed: " + diag["hint"])
        by_jwt = resp.get("by_jwt")
        if not isinstance(by_jwt, str) or not by_jwt.strip():
            raise egress.ResponseError("Code-login response did not include by_jwt.")
        return by_jwt.strip()

    token, _ = egress.load_urnetwork_token(token_env)
    if token:
        return token
    if not allow_prompt:
        raise egress.InputError(
            "URnetwork token required (set URNETWORK_JWT / URNETWORK_API_KEY or pass --code-stdin)."
        )
    secret = getpass.getpass("URnetwork Auth Code or JWT (hidden): ").strip()
    if not secret:
        raise egress.InputError("No auth code or JWT entered.")
    if secret.startswith("eyJ") and secret.count(".") == 2:
        return secret
    status, resp = egress.urnetwork_request(
        "POST",
        "/auth/code-login",
        body={"auth_code": secret, "request_id": str(uuid.uuid4())},
    )
    diag = egress.diagnose_urnetwork_error(status, resp)
    if diag:
        raise egress.ResponseError("URnetwork code-login failed: " + diag["hint"])
    by_jwt = resp.get("by_jwt")
    if not isinstance(by_jwt, str) or not by_jwt.strip():
        raise egress.ResponseError("Code-login response did not include by_jwt.")
    return by_jwt.strip()


def api_call_with_backoff(
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
    max_retries: int = 5,
    sleep_fn=time.sleep,
) -> Tuple[int, Dict[str, Any], Optional[Dict[str, Any]]]:
    """Call URnetwork API with retries for transient socket errors and 429 rate limits."""
    rate_delay = 15
    status = 0
    resp: Dict[str, Any] = {}
    diag: Optional[Dict[str, Any]] = None
    for attempt in range(max_retries + 1):
        try:
            status, resp = egress.urnetwork_request(method, path, token=token, body=body)
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
            if attempt < max_retries:
                sleep_fn(min(2 * (attempt + 1), 10))
                continue
            return 0, {}, {"http_status": 0, "api_error": {}, "hint": f"Network error: {type(exc).__name__}"}
        diag = egress.diagnose_urnetwork_error(status, resp)
        if diag is None:
            return status, resp, None
        api_err = diag.get("api_error") or {}
        if (status == 429 or api_err.get("rate_limited")) and attempt < max_retries:
            sleep_fn(rate_delay)
            rate_delay = min(rate_delay * 2, 60)
            continue
        return status, resp, diag
    return status, resp, diag


def discover_targets(
    countries: List[str],
    token: Optional[str] = None,
    rank_mode: str = "speed",
    sleep_fn=time.sleep,
) -> List[Dict[str, Any]]:
    """Discover granular city/region locations via multi-query search and interleave across countries."""
    want = [c.upper() for c in countries] if countries else list(DEFAULT_ANY_COUNTRIES)
    want_set = {c.lower() for c in want}
    by_id: Dict[str, Dict[str, Any]] = {}

    _, prom_resp, prom_diag = api_call_with_backoff("GET", "/network/provider-locations", token=token, sleep_fn=sleep_fn)
    if not prom_diag:
        for row in prom_resp.get("locations") or []:
            if (
                isinstance(row, dict)
                and row.get("location_id")
                and str(row.get("country_code") or "").lower() in want_set
                and int(row.get("provider_count") or 0) >= 1
            ):
                by_id[row["location_id"]] = row

    seen_queries = set()
    for cc in want:
        for query in COUNTRY_CITY_QUERIES.get(cc, [cc]):
            if query in seen_queries:
                continue
            seen_queries.add(query)
            _, q_resp, q_diag = api_call_with_backoff(
                "POST",
                "/network/find-provider-locations",
                token=token,
                body={"query": query, "rank_mode": rank_mode},
                sleep_fn=sleep_fn,
            )
            if not q_diag:
                for row in q_resp.get("locations") or []:
                    if (
                        isinstance(row, dict)
                        and row.get("location_id")
                        and str(row.get("country_code") or "").lower() in want_set
                        and int(row.get("provider_count") or 0) >= 1
                    ):
                        by_id[row["location_id"]] = row
            sleep_fn(0.05)

    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for row in by_id.values():
        cc = str(row.get("country_code") or "").lower()
        buckets.setdefault(cc, []).append(row)

    def loc_key(row: Dict[str, Any]) -> Tuple[int, int, int, int]:
        ltype = row.get("location_type") or ""
        name = (row.get("name") or "").lower()
        count = int(row.get("provider_count") or 0)
        stable = 0 if row.get("stable") else 1
        is_dc = 1 if any(k in name for k in DC_HEAVY_CITY_KEYWORDS) else 0
        t_ord = 0 if (ltype == "city" and not is_dc) else (1 if ltype == "region" else (2 if ltype == "country" else 3))
        sweet = 0 if (3 <= count <= 300 and not is_dc) else 1
        return (stable, t_ord, sweet, -min(count, 500))

    for cc in buckets:
        buckets[cc].sort(key=loc_key)

    interleaved: List[Dict[str, Any]] = []
    ordered_ccs = [c.lower() for c in want if c.lower() in buckets]
    max_depth = max((len(buckets[cc]) for cc in ordered_ccs), default=0)
    for depth in range(max_depth):
        for cc in ordered_ccs:
            if depth < len(buckets[cc]):
                interleaved.append(buckets[cc][depth])
    return interleaved


def sort_providers_for_residential_hunt(providers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Prioritize healthy tiers (<=3) and realistic broadband speeds (10..300 Mbps) over >300 Mbps DC links."""
    healthy = [p for p in providers if int(p.get("tier") if p.get("tier") is not None else 99) <= 3]
    pool = list(healthy if healthy else providers)

    def key_fn(p: Dict[str, Any]) -> Tuple[int, int, float]:
        tier = int(p.get("tier") if p.get("tier") is not None else 99)
        has_bw = bool(p.get("has_estimated_bytes_per_second"))
        mbps = ((int(p.get("estimated_bytes_per_second") or 0) * 8) / 1_000_000) if has_bw else -1.0
        if 10.0 <= mbps <= 300.0:
            bw_bucket = 0
        elif 4.0 <= mbps < 10.0:
            bw_bucket = 1
        elif mbps < 0:
            bw_bucket = 2
        elif mbps > 300.0:
            bw_bucket = 3
        else:
            bw_bucket = 4
        return (min(tier, 5), bw_bucket, -mbps if mbps >= 0 else 0.0)

    pool.sort(key=key_fn)
    return pool


def evaluate_candidate(
    proxy_url: str,
    *,
    expected_country: Optional[str] = None,
    stage1_timeout: int = 8,
    stage2_probes: int = 5,
    stage2_timeout: int = 10,
    probe_url: str = "https://api.ipify.org?format=json",
    sleep_fn=time.sleep,
) -> Dict[str, Any]:
    """Two-stage probe: 1 quick probe + metadata filter, then multi-probe stability check."""
    probes: List[Dict[str, Any]] = []
    observed_ips: List[str] = []

    ip1, lat1, err1 = egress.probe_exit_ip_once(proxy_url, None, stage1_timeout, endpoint=probe_url)
    probes.append({"attempt": 1, "ip": ip1, "latency_ms": lat1, "error": err1})
    if not ip1:
        assessment = egress.classify_exit_ip([], {}, attempts=1, expected_country=expected_country or "")
        return {
            "stage": 1,
            "exit_ip": None,
            "probes": probes,
            "latency_summary": None,
            "meta": {},
            "assessment": assessment,
            "native_broadband_isp": False,
        }
    observed_ips.append(ip1)

    meta = egress.lookup_ip_metadata(ip1, timeout=10)
    if meta.get("lookup_error"):
        sleep_fn(1.0)
        meta = egress.lookup_ip_metadata(ip1, timeout=10)
    pre_assess = egress.classify_exit_ip([ip1], meta, attempts=1, expected_country=expected_country or "")
    pre_checks = pre_assess["checks"]

    hard_fail = (
        pre_checks["country_match"] is False
        or not pre_checks["no_datacenter_signal"]
        or not pre_checks["no_public_relay_signal"]
        or not pre_checks["no_hosting_flag"]
        or not pre_checks["no_proxy_signal"]
        or not pre_checks["no_mobile_signal"]
    )
    if hard_fail:
        return {
            "stage": 1,
            "exit_ip": ip1,
            "probes": probes,
            "latency_summary": {"min_ms": lat1, "avg_ms": float(lat1), "max_ms": lat1} if lat1 is not None else None,
            "meta": meta,
            "assessment": pre_assess,
            "native_broadband_isp": is_native_broadband_isp(meta),
        }

    for idx in range(2, stage2_probes + 1):
        sleep_fn(0.4)
        ip_k, lat_k, err_k = egress.probe_exit_ip_once(proxy_url, None, stage2_timeout, endpoint=probe_url)
        probes.append({"attempt": idx, "ip": ip_k, "latency_ms": lat_k, "error": err_k})
        if ip_k:
            observed_ips.append(ip_k)

    assessment = egress.classify_exit_ip(
        observed_ips, meta, attempts=len(probes), expected_country=expected_country or ""
    )
    lats = [p["latency_ms"] for p in probes if p.get("ip") and isinstance(p.get("latency_ms"), int)]
    lat_summary = (
        {"min_ms": min(lats), "avg_ms": round(sum(lats) / len(lats), 1), "max_ms": max(lats)}
        if lats
        else None
    )
    return {
        "stage": 2,
        "exit_ip": observed_ips[0] if observed_ips else None,
        "probes": probes,
        "latency_summary": lat_summary,
        "meta": meta,
        "assessment": assessment,
        "native_broadband_isp": is_native_broadband_isp(meta),
    }


def score_candidate(ev: Dict[str, Any]) -> Tuple[int, int, int, float]:
    """Lower tuple is better: (quality_tier, probe_failures, high_jitter_flag, avg_latency_ms)."""
    a = ev["assessment"]
    verdict = a["verdict"]
    checks = a["checks"]
    meta = ev.get("meta") or {}
    if verdict == "RESIDENTIAL_CANDIDATE" and ev["native_broadband_isp"]:
        tier = 0
    elif verdict == "RESIDENTIAL_CANDIDATE":
        tier = 1
    elif (
        verdict == "UNKNOWN_NEEDS_MANUAL_CHECK"
        and a["stable"]
        and checks.get("public_ip")
        and checks.get("country_known")
        and checks.get("country_match") is not False
        and checks.get("no_datacenter_signal")
        and checks.get("no_public_relay_signal")
        and checks.get("no_hosting_flag")
        and checks.get("no_proxy_signal")
        and checks.get("no_mobile_signal")
        and not is_commercial_transit_isp(meta)
    ):
        tier = 2 if ev["native_broadband_isp"] else 3
    else:
        tier = 9
    failures = sum(1 for p in ev["probes"] if not p.get("ip"))
    avg_ms = (ev["latency_summary"] or {}).get("avg_ms") or 99999.0
    jitter = (
        (ev["latency_summary"]["max_ms"] - ev["latency_summary"]["min_ms"])
        if ev["latency_summary"]
        else 99999
    )
    return (tier, failures, int(jitter > 800), float(avg_ms))


def _remove_proxy_safe(token: str, client_id: str, sleep_fn=time.sleep) -> None:
    status, resp, diag = api_call_with_backoff(
        "POST", "/network/remove-client", token=token, body={"client_id": client_id}, sleep_fn=sleep_fn
    )
    if diag:
        raise egress.ResponseError(f"Failed to remove client {client_id}: {diag['hint']}")
    if status != 204 and resp and resp.get("removed", resp.get("success")) is not True:
        raise egress.ResponseError(f"Removal not confirmed for {client_id}.")


def _clear_active_slots(token: str, sleep_fn=time.sleep) -> None:
    _, resp, diag = api_call_with_backoff("GET", "/network/proxies", token=token, sleep_fn=sleep_fn)
    if diag:
        raise egress.ResponseError("Failed to list URnetwork proxies: " + diag["hint"])
    for client in egress.response_rows(resp, "clients"):
        cid = client.get("client_id")
        if cid:
            _remove_proxy_safe(token, cid, sleep_fn=sleep_fn)
            sleep_fn(1.0)


def _load_exclusions(exclude_file: Optional[Path]) -> List[str]:
    if not exclude_file or not exclude_file.exists():
        return []
    try:
        data = json.loads(exclude_file.read_text(encoding="utf-8"))
        return [x for x in data if isinstance(x, str)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _save_exclusions(exclude_file: Optional[Path], ids: List[str]) -> None:
    if not exclude_file:
        return
    egress.private_write(exclude_file, json.dumps(sorted(set(ids)), indent=2) + "\n", replace=True)


def cmd_urnetwork_hunt(args: argparse.Namespace) -> int:
    """Execute automated residential proxy hunting and optionally export the winning proxy."""
    countries = [c.upper() for c in args.countries] if args.countries else list(DEFAULT_ANY_COUNTRIES)
    expected_country = countries[0] if len(countries) == 1 else None

    if args.dry_run:
        preview = {
            "ok": True,
            "dry_run": True,
            "countries": countries,
            "rank_modes": list(args.rank_modes),
            "max_tests": args.max_tests,
            "max_locations": args.max_locations,
            "max_per_bucket": args.max_per_bucket,
            "target_avg_ms": args.target_avg_ms,
            "acceptable_avg_ms": args.acceptable_avg_ms,
            "export_format": args.export_format,
            "export_out": args.export_out,
        }
        egress.print_output(preview, args.json)
        return 0

    token = resolve_hunt_token(
        token_env=args.token_env,
        code_stdin=args.code_stdin,
        allow_prompt=not args.non_interactive and not args.json,
    )

    if args.replace_existing:
        _clear_active_slots(token)

    targets = discover_targets(countries, token=token, rank_mode=args.rank_modes[0])
    exclude_path = Path(args.exclude_file) if args.exclude_file else None
    tested_ids: List[str] = _load_exclusions(exclude_path)
    newly_rejected: List[str] = []
    records: List[Dict[str, Any]] = []
    passing_pool: List[Tuple[Tuple[int, int, int, float], Dict[str, Any]]] = []
    best_candidate: Optional[Dict[str, Any]] = None
    best_score: Optional[Tuple[int, int, int, float]] = None
    current_hosted_id: Optional[str] = None
    stop_early = False

    try:
        for rank_mode in args.rank_modes:
            if stop_early or len(records) >= args.max_tests:
                break
            for loc in targets[: args.max_locations]:
                if stop_early or len(records) >= args.max_tests:
                    break
                loc_id = loc["location_id"]
                loc_label = f"{loc['name']} [{str(loc.get('country_code') or '?').upper()}/{loc.get('location_type')}]"
                body: Dict[str, Any] = {
                    "specs": [{"location_id": loc_id}],
                    "count": args.per_location_fetch,
                    "rank_mode": rank_mode,
                }
                if tested_ids:
                    body["exclude_client_ids"] = tested_ids[-250:]
                _, p_resp, p_diag = api_call_with_backoff("POST", "/network/find-providers2", token=token, body=body)
                if p_diag:
                    continue
                providers = sort_providers_for_residential_hunt(egress.response_rows(p_resp, "providers"))
                tested_in_bucket = 0
                for prov in providers:
                    if stop_early or len(records) >= args.max_tests or tested_in_bucket >= args.max_per_bucket:
                        break
                    pid = prov.get("client_id")
                    if not pid or pid in tested_ids:
                        continue
                    tested_ids.append(pid)
                    tested_in_bucket += 1

                    if current_hosted_id:
                        try:
                            _remove_proxy_safe(token, current_hosted_id)
                            current_hosted_id = None
                            time.sleep(1.0)
                        except Exception:
                            _clear_active_slots(token)
                            current_hosted_id = None

                    payload = egress.build_auth_client_payload(provider_client_id=pid, description=args.description)
                    _, c_resp, c_diag = api_call_with_backoff("POST", "/network/auth-client", token=token, body=payload)
                    if c_diag:
                        api_err = c_diag.get("api_error") or {}
                        if api_err.get("upgrade_required") and not api_err.get("client_limit_exceeded"):
                            stop_early = True
                            break
                        if api_err.get("client_limit_exceeded"):
                            _clear_active_slots(token)
                        continue

                    pcr = c_resp.get("proxy_config_result") or {}
                    cid = c_resp.get("client_id")
                    https_url = pcr.get("https_proxy_url")
                    if not cid or not https_url:
                        continue
                    current_hosted_id = cid
                    time.sleep(0.5)

                    ev = evaluate_candidate(
                        https_url,
                        expected_country=expected_country,
                        stage1_timeout=args.stage1_timeout,
                        stage2_probes=args.probes,
                    )
                    m = ev["meta"]
                    a = ev["assessment"]
                    ls = ev["latency_summary"]
                    rec = {
                        "provider_client_id": pid,
                        "location_id": loc_id,
                        "location_label": loc_label,
                        "rank_mode": rank_mode,
                        "tier": prov.get("tier"),
                        "exit_ip": ev["exit_ip"],
                        "native_broadband_isp": ev["native_broadband_isp"],
                        "proxy_masked": egress.mask_proxy_url(https_url),
                        "latency_summary": ls,
                        "probes": ev["probes"],
                        "meta": {
                            "country": m.get("country"),
                            "country_code": m.get("countryCode"),
                            "region": m.get("regionName"),
                            "city": m.get("city"),
                            "isp": m.get("isp"),
                            "org": m.get("org"),
                            "as": m.get("as"),
                            "reverse_dns": m.get("reverse"),
                            "hosting": m.get("hosting"),
                            "proxy": m.get("proxy"),
                            "mobile": m.get("mobile"),
                            "lookup_error": m.get("lookup_error"),
                        },
                        "assessment": a,
                    }
                    records.append(rec)
                    if a["verdict"] in ("DATACENTER_REJECT", "PUBLIC_RELAY_REJECT", "PROBE_FAILED"):
                        newly_rejected.append(pid)

                    sc = score_candidate(ev)
                    if sc[0] <= 3:
                        cand_copy = dict(rec, hosted_client_id=current_hosted_id)
                        passing_pool.append((sc, cand_copy))
                        passing_pool.sort(key=lambda item: item[0])
                        if best_score is None or sc < best_score:
                            best_score = sc
                            best_candidate = cand_copy

                    if sc[0] == 0 and sc[1] == 0 and (ls or {}).get("avg_ms", 99999) <= args.target_avg_ms:
                        stop_early = True
                        break
                    if (
                        best_score is not None
                        and best_score[0] <= 1
                        and len(passing_pool) >= 2
                        and len(records) >= args.min_compare_when_found
                        and (best_candidate.get("latency_summary") or {}).get("avg_ms", 99999) <= args.acceptable_avg_ms
                    ):
                        stop_early = True
                        break
    finally:
        if exclude_path and newly_rejected:
            _save_exclusions(exclude_path, [*tested_ids, *newly_rejected])

        if passing_pool:
            selected: Optional[Dict[str, Any]] = None
            for _, cand in passing_pool:
                if current_hosted_id == cand.get("hosted_client_id"):
                    selected = cand
                    break
                if current_hosted_id:
                    try:
                        _remove_proxy_safe(token, current_hosted_id)
                    except Exception:
                        pass
                    current_hosted_id = None
                    time.sleep(1.0)
                payload = egress.build_auth_client_payload(
                    provider_client_id=cand["provider_client_id"], description=args.description
                )
                _, r_resp, r_diag = api_call_with_backoff("POST", "/network/auth-client", token=token, body=payload)
                if r_diag or not r_resp.get("client_id"):
                    continue
                new_cid = r_resp["client_id"]
                new_url = (r_resp.get("proxy_config_result") or {}).get("https_proxy_url")
                if not new_url:
                    continue
                current_hosted_id = new_cid
                cand["hosted_client_id"] = new_cid
                time.sleep(0.8)
                re_ev = evaluate_candidate(
                    new_url,
                    expected_country=expected_country,
                    stage1_timeout=args.stage1_timeout,
                    stage2_probes=args.probes,
                )
                if not re_ev.get("exit_ip"):
                    continue
                cand["exit_ip"] = re_ev["exit_ip"]
                cand["latency_summary"] = re_ev["latency_summary"]
                cand["probes"] = re_ev["probes"]
                cand["assessment"] = re_ev["assessment"]
                cand["proxy_masked"] = egress.mask_proxy_url(new_url)
                selected = cand
                break
            best_candidate = selected

    if best_candidate is None:
        if current_hosted_id:
            try:
                _remove_proxy_safe(token, current_hosted_id)
            except Exception:
                pass
        out_payload = {"ok": False, "total_tested": len(records), "winner": None, "records": records}
        if args.report_out:
            egress.private_write(Path(args.report_out), json.dumps(out_payload, indent=2, ensure_ascii=False) + "\n", replace=True)
        egress.print_output(out_payload, args.json, [f"No qualifying residential candidate found across {len(records)} probes."])
        return 3

    export_saved = None
    if args.export_out:
        _, p_resp, p_diag = api_call_with_backoff("GET", "/network/proxies", token=token)
        if p_diag:
            return egress.fail("Winner preserved, but failed to fetch proxy details for export.", args.json, details=p_diag)
        match = next(
            (
                c
                for c in egress.response_rows(p_resp, "clients")
                if c.get("client_id") == best_candidate["hosted_client_id"] and isinstance(c.get("proxy_client"), dict)
            ),
            None,
        )
        if not match:
            return egress.fail("Winner proxy not found during export.", args.json)
        cc = (best_candidate.get("meta") or {}).get("country_code") or "XX"
        exported = egress.format_proxy_export(
            match["proxy_client"],
            fmt=args.export_format,
            protocol="https",
            name=f"URnetwork-{cc}-Residential",
            reveal=True,
        )
        egress.private_write(Path(args.export_out), exported["snippet"] + "\n", replace=True)
        export_saved = args.export_out

    result = {
        "ok": True,
        "total_tested": len(records),
        "winner": best_candidate,
        "exported_to": export_saved,
        "export_format": args.export_format if export_saved else None,
        "records": records,
    }
    if args.report_out:
        egress.private_write(Path(args.report_out), json.dumps(result, indent=2, ensure_ascii=False) + "\n", replace=True)

    m = best_candidate["meta"]
    ls = best_candidate.get("latency_summary") or {}
    lines = [
        f"URnetwork Hunt Complete — Winner: {best_candidate['exit_ip']} ({m.get('country_code')})",
        f"  Hosted ID : {best_candidate['hosted_client_id']}",
        f"  ISP / PTR : {m.get('isp')} | {m.get('reverse_dns') or '(none)'}",
        f"  Verdict   : {best_candidate['assessment']['verdict']}",
        f"  Latency   : min={ls.get('min_ms')}ms avg={ls.get('avg_ms')}ms max={ls.get('max_ms')}ms",
    ]
    if export_saved:
        lines.append(f"  Exported  : {export_saved} ({args.export_format})")
    egress.print_output(result, args.json, lines)
    return 0
