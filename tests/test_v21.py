"""Offline regression tests for v2.1.0 enhancements in home-egress-skill."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_egress
from test_egress import REPO_ROOT, egress
from test_v2 import IP, META, PC, cli

PC_WITH_SOCKS = {
    **PC,
    "socks_proxy_url": "socks5h://proxy.bringyour.com:1080",
}


class TestV21Exports(unittest.TestCase):
    def test_singbox_https_http_and_socks5_exports(self) -> None:
        masked = egress.format_proxy_export(PC, fmt="sing-box", protocol="https", name="US-Home", reveal=False)
        obj = json.loads(masked["snippet"])
        self.assertEqual(obj["type"], "http")
        self.assertEqual(obj["tag"], "US-Home")
        self.assertEqual(obj["server"], "proxy.bringyour.com")
        self.assertEqual(obj["server_port"], 443)
        self.assertEqual(obj["username"], "***")
        self.assertEqual(obj["tls"], {"enabled": True, "server_name": "proxy.bringyour.com", "insecure": False})
        self.assertNotIn(PC["auth_token"], masked["snippet"])

        http_obj = json.loads(
            egress.format_proxy_export(PC, fmt="sing-box", protocol="http", reveal=True)["snippet"]
        )
        self.assertEqual(http_obj["type"], "http")
        self.assertNotIn("tls", http_obj)
        self.assertEqual(http_obj["username"], PC["auth_token"])

        socks_obj = json.loads(
            egress.format_proxy_export(PC_WITH_SOCKS, fmt="sing-box", protocol="socks5", reveal=True)["snippet"]
        )
        self.assertEqual(socks_obj["type"], "socks")
        self.assertEqual(socks_obj["version"], "5")
        self.assertEqual(socks_obj["server_port"], 1080)
        self.assertNotIn("tls", socks_obj)

    def test_uri_export_masking_and_percent_encoding(self) -> None:
        pc_special = {**PC_WITH_SOCKS, "auth_token": "tok+a/b=c"}
        masked = egress.format_proxy_export(pc_special, fmt="uri", protocol="https", reveal=False)
        self.assertEqual(masked["snippet"], "https://***:@proxy.bringyour.com:443")

        revealed = egress.format_proxy_export(pc_special, fmt="uri", protocol="https", reveal=True)
        self.assertEqual(revealed["snippet"], "https://tok%2Ba%2Fb%3Dc:@proxy.bringyour.com:443")

        socks_uri = egress.format_proxy_export(pc_special, fmt="uri", protocol="socks5", reveal=True)
        self.assertEqual(socks_uri["snippet"], "socks5h://tok%2Ba%2Fb%3Dc:@proxy.bringyour.com:1080")

    def test_cli_export_singbox_to_private_file(self) -> None:
        response = {"clients": [{"client_id": "id", "proxy_client": PC}]}
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, URNETWORK_API_KEY="private"),
            patch.object(egress, "urnetwork_request", return_value=(200, response)),
        ):
            dest = Path(d) / "singbox.json"
            code, r = cli(
                "urnetwork", "export", "--client-id", "id", "--format", "sing-box", "--out", str(dest)
            )
            self.assertEqual(code, 0)
            self.assertNotIn(PC["auth_token"], json.dumps(r))
            written = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(written["username"], PC["auth_token"])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)

    def test_v2rayn_export_masking_and_tls_fields(self) -> None:
        masked = egress.format_proxy_export(PC, fmt="v2rayn", protocol="https", name="US-AT&T", reveal=False)
        self.assertIn("Protocol      : HTTP", masked["snippet"])
        self.assertIn("Transport TLS : tls", masked["snippet"])
        self.assertIn("SNI           : proxy.bringyour.com", masked["snippet"])
        self.assertIn("https://***:@proxy.bringyour.com:443", masked["snippet"])
        self.assertNotIn(PC["auth_token"], masked["snippet"])

        revealed = egress.format_proxy_export(PC, fmt="v2rayn", protocol="https", name="US-AT&T", reveal=True)
        self.assertIn(f"Username      : {PC['auth_token']}", revealed["snippet"])
        self.assertIn(f"https://{PC['auth_token']}:@proxy.bringyour.com:443", revealed["snippet"])


class TestV21ChecksAndLatency(unittest.TestCase):
    def test_check_ip_latency_summary_and_checks_breakdown(self) -> None:
        samples = [(IP, 120, None), (IP, 150, None), (IP, 180, None)]
        with (
            patch.object(egress, "probe_exit_ip_once", side_effect=samples),
            patch.object(egress, "lookup_ip_metadata", return_value=META),
        ):
            code, r = cli("check-ip", "--expect-country", "US", "--expect-ip", IP, "--interval", "0", "--strict")
        self.assertEqual(code, 0)
        self.assertEqual(r["latency_summary"], {"min_ms": 120, "avg_ms": 150.0, "max_ms": 180})
        checks = r["assessment"]["checks"]
        self.assertTrue(checks["stable_probes"])
        self.assertTrue(checks["country_match"])
        self.assertTrue(checks["ip_match"])
        self.assertTrue(checks["residential_ptr"])
        self.assertTrue(checks["no_datacenter_signal"])

    def test_expanded_apac_eu_broadband_ptrs_and_new_datacenters(self) -> None:
        for ptr, cc in (
            ("pcd123.netvigator.com", "HK"),
            ("bb118-1.singnet.com.sg", "SG"),
            ("host-1.dynamic.seed.net.tw", "TW"),
            ("node-9.kornet.net", "KR"),
            ("cpe-1.vic.aussiebb.net", "AU"),
            ("ip-1.kpn.net", "NL"),
            ("cpe-2.bell.ca", "CA"),
            ("183179187054.ctinets.com", "HK"),
            ("189-0-19-223-on-nets.com", "HK"),
            ("121-254-89-99.veetime.com", "TW"),
        ):
            res = egress.classify_exit_ip(
                [IP] * 3,
                dict(countryCode=cc, isp="Local ISP", hosting=False, proxy=False, mobile=False, reverse=ptr),
                expected_country=cc,
            )
            self.assertEqual(res["verdict"], "RESIDENTIAL_CANDIDATE", ptr)
            self.assertTrue(res["checks"]["residential_ptr"], ptr)

        for ptr, isp in (
            ("node.rev.scaleway.com", "Online SAS"),
            ("vps-1.m247.ro", "M247 Europe"),
            ("host.upcloud.host", "UpCloud"),
        ):
            res = egress.classify_exit_ip(
                [IP] * 3,
                dict(countryCode="FR", isp=isp, hosting=False, proxy=False, mobile=False, reverse=ptr),
            )
            self.assertEqual(res["verdict"], "DATACENTER_REJECT", ptr)
            self.assertFalse(res["checks"]["no_datacenter_signal"], ptr)


class TestV21LedgerSubcommand(unittest.TestCase):
    def test_ledger_summary_filter_limit_and_fail_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ledger = Path(d) / "audit.jsonl"
            records = [
                {
                    "timestamp_utc": "2026-12-12T01:00:00Z",
                    "label": "jp-node",
                    "exit_ip": "1.1.1.10",
                    "country_code": "JP",
                    "verdict": "RESIDENTIAL_CANDIDATE",
                    "passes_checks": True,
                },
                {
                    "timestamp_utc": "2026-12-12T02:00:00Z",
                    "label": "jp-node",
                    "exit_ip": "1.1.1.10",
                    "country_code": "JP",
                    "verdict": "RESIDENTIAL_CANDIDATE",
                    "passes_checks": True,
                },
                {
                    "timestamp_utc": "2026-12-12T03:00:00Z",
                    "label": "us-node",
                    "exit_ip": "2.2.2.20",
                    "country_code": "US",
                    "verdict": "UNKNOWN_NEEDS_MANUAL_CHECK",
                    "passes_checks": False,
                },
                {
                    "timestamp_utc": "2026-12-12T04:00:00Z",
                    "label": "jp-node",
                    "exit_ip": "1.1.1.99",
                    "country_code": "JP",
                    "verdict": "RESIDENTIAL_CANDIDATE",
                    "passes_checks": True,
                },
            ]
            for rec in records:
                egress.append_ledger(ledger, rec)

            code, out = cli("ledger", str(ledger))
            self.assertEqual(code, 0)
            self.assertEqual(out["entries"], 4)
            self.assertEqual(out["pass_count"], 3)
            self.assertEqual(out["pass_rate"], 75.0)
            self.assertEqual(out["drift_count"], 1)
            self.assertEqual(out["drift_events"][0]["from_ip"], "1.1.1.10")
            self.assertEqual(out["drift_events"][0]["to_ip"], "1.1.1.99")

            code_drift, out_drift = cli("ledger", str(ledger), "--label", "jp-node", "--fail-on-drift")
            self.assertEqual(code_drift, 3)
            self.assertFalse(out_drift["ok"])
            self.assertEqual(out_drift["entries"], 3)
            self.assertEqual(out_drift["drift_count"], 1)

            code_us, out_us = cli("ledger", str(ledger), "--label", "us-node", "--fail-on-drift")
            self.assertEqual(code_us, 0)
            self.assertEqual(out_us["drift_count"], 0)

            code_lim, out_lim = cli("ledger", str(ledger), "--label", "jp-node", "--limit", "1")
            self.assertEqual(code_lim, 0)
            self.assertEqual(out_lim["entries"], 1)
            self.assertEqual(out_lim["drift_count"], 0)

    def test_ledger_rejects_symlink_loose_perms_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "missing.jsonl"
            self.assertEqual(cli("ledger", str(missing))[0], 2)

            ledger = Path(d) / "audit.jsonl"
            egress.append_ledger(ledger, {"exit_ip": "1.1.1.1", "passes_checks": True})
            if os.name != "nt":
                link = Path(d) / "link.jsonl"
                link.symlink_to(ledger)
                self.assertEqual(cli("ledger", str(link))[0], 1)

                ledger.chmod(0o644)
                self.assertEqual(cli("ledger", str(ledger))[0], 2)


class TestV21DoctorAndPackaging(unittest.TestCase):
    def test_doctor_includes_singbox_and_pyproject_version_matches(self) -> None:
        code, doc = cli("doctor")
        self.assertIn("sing_box", doc["tools"])
        self.assertIn(f'version = "{egress.VERSION}"', (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(code, 0 if doc["ok"] else 1)


if __name__ == "__main__":
    unittest.main()
