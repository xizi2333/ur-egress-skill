"""Offline regression tests for `urnetwork hunt` and residential hunting helpers."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import test_egress
from test_egress import SCRIPT_PATH, egress
from test_v2 import cli

if str(SCRIPT_PATH.parent) not in sys.path:
    sys.path.insert(0, str(SCRIPT_PATH.parent))
sys.modules.setdefault("egress", egress)

import hunt  # noqa: E402


class TestHuntHelpers(unittest.TestCase):
    def test_hunt_dry_run_no_network_no_auth(self) -> None:
        with (
            patch.object(egress, "urnetwork_request", side_effect=AssertionError),
            patch.object(egress, "load_urnetwork_token", side_effect=AssertionError),
        ):
            code, out = cli("urnetwork", "hunt", "--country", "US", "--dry-run", "--export-format", "v2rayn")
        self.assertEqual(code, 0)
        self.assertTrue(out["dry_run"])
        self.assertEqual(out["countries"], ["US"])
        self.assertEqual(out["export_format"], "v2rayn")

    def test_native_isp_vs_commercial_transit_distinction(self) -> None:
        self.assertTrue(hunt.is_native_broadband_isp({"isp": "AT&T Enterprises, LLC", "org": "AT&T"}))
        self.assertTrue(hunt.is_native_broadband_isp({"isp": "Comcast Cable Communications, LLC", "org": ""}))
        self.assertTrue(hunt.is_native_broadband_isp({"isp": "Hong Kong Broadband Network Ltd.", "org": ""}))
        self.assertFalse(hunt.is_native_broadband_isp({"isp": "NTT America, Inc.", "org": "NTT America"}))
        self.assertFalse(hunt.is_native_broadband_isp({"isp": "Cogent Communications, LLC", "org": "Cogent"}))
        self.assertTrue(hunt.is_commercial_transit_isp({"isp": "Cogent Communications, LLC"}))

    def test_provider_sorting_prefers_healthy_broadband_over_oversized_or_degraded(self) -> None:
        raw = [
            {"client_id": "degraded", "tier": 22, "has_estimated_bytes_per_second": True, "estimated_bytes_per_second": 2_500_000},
            {"client_id": "gigabit-vps", "tier": 1, "has_estimated_bytes_per_second": True, "estimated_bytes_per_second": 100_000_000},
            {"client_id": "home-fiber", "tier": 1, "has_estimated_bytes_per_second": True, "estimated_bytes_per_second": 5_000_000},
        ]
        ordered = hunt.sort_providers_for_residential_hunt(raw)
        self.assertEqual([p["client_id"] for p in ordered], ["home-fiber", "gigabit-vps"])

    def test_api_call_with_backoff_retries_transient_url_error_and_429(self) -> None:
        calls = []

        def fake_req(method, path, token=None, body=None, timeout=20):
            calls.append(len(calls) + 1)
            if len(calls) == 1:
                raise urllib.error.URLError("transient")
            if len(calls) == 2:
                return 429, {"error": {"rate_limited": True}}
            return 200, {"ok": True}

        with patch.object(egress, "urnetwork_request", side_effect=fake_req):
            status, resp, diag = hunt.api_call_with_backoff("GET", "/network/proxies", sleep_fn=lambda _: None)
        self.assertEqual(status, 200)
        self.assertIsNone(diag)
        self.assertEqual(resp["ok"], True)
        self.assertEqual(len(calls), 3)


class TestHuntEndToEnd(unittest.TestCase):
    def test_hunt_skips_dc_keeps_residential_and_exports_v2rayn(self) -> None:
        active = {"clients": [{"client_id": "old-linode", "proxy_client": {"https_proxy_url": "https://old.example:443"}}]}
        created_seq = []

        def fake_req(method, path, token=None, body=None, timeout=20):
            if path == "/auth/code-login":
                return 200, {"by_jwt": "jwt_mem_only_secret"}
            if path == "/network/proxies":
                return 200, {"plan": {"pro": False}, "clients": list(active["clients"])}
            if path == "/network/remove-client":
                cid = body["client_id"]
                active["clients"] = [c for c in active["clients"] if c["client_id"] != cid]
                return 200, {}
            if path == "/network/provider-locations":
                return 200, {"locations": [{"location_id": "loc-us", "location_type": "country", "name": "United States", "country_code": "us", "provider_count": 100, "stable": True}]}
            if path == "/network/find-provider-locations":
                return 200, {"locations": [{"location_id": "loc-dal", "location_type": "city", "name": "Dallas", "country_code": "us", "provider_count": 17, "stable": True}]}
            if path == "/network/find-providers2":
                return 200, {
                    "providers": [
                        {"client_id": "prov-dc", "tier": 1, "has_estimated_bytes_per_second": True, "estimated_bytes_per_second": 4_000_000},
                        {"client_id": "prov-att", "tier": 3, "has_estimated_bytes_per_second": True, "estimated_bytes_per_second": 3_600_000},
                    ]
                }
            if path == "/network/auth-client":
                pid = body["proxy_config"]["initial_device_state"]["location"]["connect_location_id"]["client_id"]
                created_seq.append(pid)
                cid = f"hosted-{pid}"
                pc = {
                    "proxy_host": "proxy.bringyour.com",
                    "https_proxy_port": 7143,
                    "https_proxy_url": f"https://tok_secret_{pid}.proxy.bringyour.com:7143",
                    "auth_token": f"tok_secret_{pid}",
                }
                active["clients"] = [{"client_id": cid, "description": body.get("description"), "proxy_client": pc}]
                return 200, {"client_id": cid, "proxy_config_result": pc}
            raise AssertionError(f"Unexpected call: {method} {path}")

        def fake_probe(proxy_url, proxy_user, timeout, endpoint="https://api.ipify.org?format=json"):
            if "prov-dc" in proxy_url:
                return "45.33.41.99", 1200, None
            return "104.11.106.91", 1350, None

        def fake_meta(ip_str, timeout=10):
            if ip_str == "45.33.41.99":
                return {
                    "source": "ipquery.io",
                    "country": "United States",
                    "countryCode": "US",
                    "regionName": "California",
                    "city": "Fremont",
                    "isp": "Akamai Connected Cloud",
                    "org": "Linode",
                    "as": "AS63949",
                    "reverse": "45-33-41-99.ip.linodeusercontent.com",
                    "hosting": True,
                    "proxy": False,
                    "mobile": False,
                }
            return {
                "source": "ipquery.io",
                "country": "United States",
                "countryCode": "US",
                "regionName": "Texas",
                "city": "Dallas",
                "isp": "AT&T Enterprises, LLC",
                "org": "AT&T Enterprises, LLC",
                "as": "AS7018",
                "reverse": "104-11-106-91.lightspeed.hstntx.sbcglobal.net",
                "hosting": False,
                "proxy": False,
                "mobile": False,
            }

        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, {}, clear=True),
            patch.object(egress, "urnetwork_request", side_effect=fake_req),
            patch.object(egress, "probe_exit_ip_once", side_effect=fake_probe),
            patch.object(egress, "lookup_ip_metadata", side_effect=fake_meta),
            patch.object(hunt.time, "sleep", lambda _: None),
        ):
            out_txt = Path(d) / "ur-v2rayn.txt"
            excl = Path(d) / "excluded.json"
            rep = Path(d) / "report.json"
            code, res = cli(
                "urnetwork",
                "hunt",
                "--country",
                "US",
                "--code-stdin",
                "--replace-existing",
                "--exclude-file",
                str(excl),
                "--export-format",
                "v2rayn",
                "--export-out",
                str(out_txt),
                "--report-out",
                str(rep),
                "--max-tests",
                "5",
                stdin="AUTH_CODE_DEMO",
            )
            self.assertEqual(code, 0, res)
            self.assertTrue(res["ok"])
            self.assertEqual(res["winner"]["exit_ip"], "104.11.106.91")
            self.assertEqual(res["winner"]["assessment"]["verdict"], "RESIDENTIAL_CANDIDATE")
            self.assertNotIn("tok_secret_", json.dumps(res))
            self.assertNotIn("jwt_mem_only_secret", json.dumps(res))
            self.assertIn("prov-dc", json.loads(excl.read_text(encoding="utf-8")))
            exported_text = out_txt.read_text(encoding="utf-8")
            self.assertIn("tok_secret_prov-att", exported_text)
            self.assertIn("Transport TLS : tls", exported_text)
            self.assertIn("SNI           : proxy.bringyour.com", exported_text)
            self.assertEqual(len(active["clients"]), 1)
            self.assertEqual(active["clients"][0]["client_id"], "hosted-prov-att")


if __name__ == "__main__":
    unittest.main()
