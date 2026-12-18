#!/usr/bin/env python3
"""Offline deterministic unit tests for home-egress-skill."""

from __future__ import annotations

import base64
import http.server
import importlib.util
import json
import os
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = REPO_ROOT / "skills" / "home-egress"
SCRIPT_PATH = SKILL_DIR / "scripts" / "egress.py"

spec = importlib.util.spec_from_file_location("egress", SCRIPT_PATH)
assert spec and spec.loader
egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress)


class TestUrnetworkPayloadsAndErrors(unittest.TestCase):
    def test_auth_client_payload_pinned_provider(self) -> None:
        payload = egress.build_auth_client_payload(
            provider_client_id="prov-123",
            description="us-pinned",
            lock_caller_ip=True,
        )
        self.assertEqual(payload["description"], "us-pinned")
        pc = payload["proxy_config"]
        self.assertTrue(pc["lock_caller_ip"])
        self.assertEqual(
            pc["initial_device_state"]["location"]["connect_location_id"]["client_id"],
            "prov-123",
        )

    def test_auth_client_payload_location_and_pro_options(self) -> None:
        payload = egress.build_auth_client_payload(
            location_id="loc-us",
            unique_exit=True,
            replace_mode="strict",
            exit_class="residential",
            enable_wg=True,
            wg_preshared_key=True,
        )
        pc = payload["proxy_config"]
        self.assertEqual(
            pc["initial_device_state"]["location"]["connect_location_id"]["location_id"],
            "loc-us",
        )
        self.assertTrue(pc["unique_exit"])
        self.assertEqual(pc["unique_exit_replace"], "strict")
        self.assertEqual(pc["exit_class"], "residential")
        self.assertTrue(pc["enable_wg"])
        self.assertTrue(pc["wg_preshared_key"])

    def test_auth_client_payload_country_and_best_available(self) -> None:
        p_cc = egress.build_auth_client_payload(country_code="jp")
        self.assertEqual(p_cc["proxy_config"]["initial_device_state"]["country_code"], "JP")

        p_best = egress.build_auth_client_payload(best_available=True)
        self.assertTrue(
            p_best["proxy_config"]["initial_device_state"]["location"]["connect_location_id"]["best_available"]
        )

    def test_auth_client_payload_requires_target(self) -> None:
        with self.assertRaises(ValueError):
            egress.build_auth_client_payload()

    def test_http_200_upgrade_required_error_detected(self) -> None:
        resp = {
            "error": {
                "client_limit_exceeded": True,
                "upgrade_required": True,
                "message": "Proxy limit exceeded",
            }
        }
        diag = egress.diagnose_urnetwork_error(200, resp)
        self.assertIsNotNone(diag)
        assert diag is not None
        self.assertTrue(diag["api_error"]["upgrade_required"])

    def test_http_200_success_returns_none(self) -> None:
        self.assertIsNone(egress.diagnose_urnetwork_error(200, {"client_id": "abc"}))


class TestSecretMaskingAndExports(unittest.TestCase):
    SAMPLE_PC = {
        "proxy_host": "proxy.bringyour.com",
        "https_proxy_port": 443,
        "http_proxy_port": 8080,
        "socks_proxy_port": 1080,
        "auth_token": "tok_super_secret_1234567890",
        "https_proxy_url": "https://tok_super_secret_1234567890.proxy.bringyour.com:443",
        "http_proxy_url": "http://proxy.bringyour.com:8080",
        "socks_proxy_url": "",
        "wg_config": {"client_private_key": "priv_abc", "config": "[Interface]\nPrivateKey=priv_abc"},
    }

    def test_sanitize_proxy_client_masks_by_default(self) -> None:
        masked = egress.sanitize_proxy_client(self.SAMPLE_PC, reveal=False)
        self.assertNotIn("tok_super_secret_1234567890", masked["auth_token"])
        self.assertNotIn("tok_super_secret_1234567890", masked["https_proxy_url"])
        self.assertIn("REDACTED", masked["wg_config"]["client_private_key"])
        self.assertIn("REDACTED", masked["wg_config"]["config"])

        revealed = egress.sanitize_proxy_client(self.SAMPLE_PC, reveal=True)
        self.assertEqual(revealed["auth_token"], "tok_super_secret_1234567890")

    def test_clash_export_sets_correct_tls_flags(self) -> None:
        https_exp = egress.format_proxy_export(self.SAMPLE_PC, fmt="clash", protocol="https", reveal=False)
        self.assertIn("tls: true", https_exp["snippet"])
        self.assertIn("port: 443", https_exp["snippet"])
        self.assertNotIn("tok_super_secret_1234567890", https_exp["snippet"])

        http_exp = egress.format_proxy_export(self.SAMPLE_PC, fmt="clash", protocol="http", reveal=True)
        self.assertIn("tls: false", http_exp["snippet"])
        self.assertIn("port: 8080", http_exp["snippet"])
        self.assertIn("tok_super_secret_1234567890", http_exp["snippet"])

    def test_socks5_export_rejects_free_tier_empty_url(self) -> None:
        with self.assertRaises(ValueError):
            egress.format_proxy_export(self.SAMPLE_PC, fmt="curl", protocol="socks5", reveal=False)


class TestIpClassifier(unittest.TestCase):
    def test_clean_residential(self) -> None:
        res = egress.classify_exit_ip(
            ["8.8.8.8"] * 3,
            {
                "isp": "Example", "countryCode": "US",
                "org": "AT&T Internet",
                "reverse": "10-113-0-203.lightspeed.sntcca.sbcglobal.net",
                "hosting": False,
                "proxy": False,
                "mobile": False,
            },
        )
        self.assertEqual(res["verdict"], "RESIDENTIAL_CANDIDATE")
        self.assertTrue(res["passes_checks"])
        self.assertTrue(res["stable"])
        self.assertTrue(res["ptr_residential_signal"])

    def test_rotating_ip_rejected(self) -> None:
        res = egress.classify_exit_ip(
            ["203.0.113.10", "203.0.113.11"],
            {"isp": "Comcast Cable", "org": "Comcast", "hosting": False, "proxy": False},
        )
        self.assertEqual(res["verdict"], "UNSTABLE_ROTATING")
        self.assertFalse(res["passes_checks"])

    def test_datacenter_rejected(self) -> None:
        res = egress.classify_exit_ip(
            ["198.51.100.5"],
            {"isp": "Amazon.com", "org": "AWS", "hosting": True, "proxy": False},
        )
        self.assertEqual(res["verdict"], "DATACENTER_REJECT")
        self.assertFalse(res["passes_checks"])

    def test_public_vpn_relay_rejected(self) -> None:
        res = egress.classify_exit_ip(
            ["219.100.37.1"],
            {"isp": "SoftEther", "reverse": "public-vpn-101.opengw.net", "hosting": False, "proxy": False},
        )
        self.assertEqual(res["verdict"], "PUBLIC_RELAY_REJECT")
        self.assertFalse(res["passes_checks"])

    def test_proxy_flagged_residential_demoted(self) -> None:
        res = egress.classify_exit_ip(
            ["203.0.113.88"],
            {"isp": "SoftBank BB", "reverse": "softbank123.bbtec.net", "hosting": False, "proxy": True},
        )
        self.assertEqual(res["verdict"], "PROXY_FLAGGED")
        self.assertFalse(res["passes_checks"])


class TestOvpnAudit(unittest.TestCase):
    SAMPLE_UNSAFE = """client
dev tun
proto tcp
remote 198.51.100.10 443
script-security 2
up /tmp/evil.sh
plugin /usr/lib/evil.so
management 127.0.0.1 7505
<ca>
-----BEGIN CERTIFICATE-----
script-security 2 inside cert block must not be modified
-----END CERTIFICATE-----
</ca>
"""

    def test_detects_and_sanitizes_critical_directives(self) -> None:
        audit = egress.audit_ovpn_text(self.SAMPLE_UNSAFE)
        self.assertFalse(audit["no_flagged_options"])
        self.assertEqual(audit["critical_count"], 3)
        self.assertEqual(audit["warning_count"], 1)
        sanitized = audit["sanitized_text"]
        self.assertNotIn("/tmp/evil.sh", sanitized)
        self.assertNotIn("/usr/lib/evil.so", sanitized)
        self.assertNotIn("management 127.", sanitized)
        self.assertNotIn("raw", audit["findings"][0])
        # Ensure inline <ca> block stays intact
        self.assertIn("script-security 2 inside cert block must not be modified", sanitized)

        re_audit = egress.audit_ovpn_text(sanitized)
        self.assertTrue(re_audit["no_flagged_options"])

    def test_cli_ovpn_audit_base64_and_sanitize_out(self) -> None:
        b64_payload = base64.b64encode(self.SAMPLE_UNSAFE.encode("utf-8")).decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "clean.ovpn"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "ovpn-audit", "-", "--base64", "--sanitize-out", str(out_file), "--json"],
                input=b64_payload,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["critical_count"], 3)
            self.assertTrue(out_file.exists())


class TestVpnGateModesAndSkillStructure(unittest.TestCase):
    def test_vpngate_4_modes(self) -> None:
        self.assertEqual(egress.recommend_vpngate_mode(True, False, False, False)["mode"], 3)
        self.assertEqual(egress.recommend_vpngate_mode(False, True, False, False)["mode"], 2)
        self.assertEqual(egress.recommend_vpngate_mode(False, False, True, False)["mode"], 1)
        self.assertEqual(egress.recommend_vpngate_mode(False, False, False, True)["mode"], 4)

    def test_skill_package_integrity(self) -> None:
        skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill_md.startswith("---\n"))
        self.assertIn("name: home-egress", skill_md)
        for rel in (
            "scripts/egress.py",
            "references/urnetwork-api.md",
            "references/vpngate-modes.md",
            "references/ip-verification.md",
            "evals/evals.json",
            "evals/triggers.json",
        ):
            self.assertTrue((SKILL_DIR / rel).exists(), f"Missing skill file: {rel}")

        evals = json.loads((SKILL_DIR / "evals" / "evals.json").read_text(encoding="utf-8"))
        triggers = json.loads((SKILL_DIR / "evals" / "triggers.json").read_text(encoding="utf-8"))
        mcp = json.loads((REPO_ROOT / ".mcp.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(evals["test_cases"]), 5)
        self.assertGreaterEqual(len(triggers["test_cases"]), 8)
        self.assertEqual(mcp["mcpServers"]["urnetwork"]["url"], "https://mcp.bringyour.com")

    def test_cli_doctor_and_vpngate_subprocess(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "doctor", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["cli_version"], egress.VERSION)
        self.assertTrue(doc["python"]["ok"])

        proc2 = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "vpngate", "decide", "--has-airport", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        rec = json.loads(proc2.stdout)
        self.assertEqual(rec["mode"], 1)


class TestEndToEndMockServers(unittest.TestCase):
    """Full subprocess E2E tests against local OpenAPI-faithful URnetwork & proxy stubs."""

    def test_subdomain_token_masked_and_error_scrubbed(self) -> None:
        secret = "tok_ultra_secret_subdomain_99999"
        url = f"https://{secret}.proxy.bringyour.com:443"
        masked = egress.mask_proxy_url(url)
        self.assertNotIn(secret, masked)
        self.assertTrue(masked.endswith(".proxy.bringyour.com:443"))

        self.assertNotIn("short", egress.mask_proxy_url("https://short.example.org"))

    def loopback(self, handler):
        try:
            return socketserver.TCPServer(("127.0.0.1", 0), handler)
        except PermissionError:
            if os.environ.get("REQUIRE_LOOPBACK_TESTS") == "1":
                raise
            self.skipTest("Sandbox forbids loopback listeners. Run socket integration tests in CI.")

    def test_urnetwork_full_cli_lifecycle(self) -> None:
        state = {"proxies": [], "created_payloads": []}

        class MockURHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def _send(self, code: int, obj: dict) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict:
                length = int(self.headers.get("Content-Length", "0"))
                return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            def do_GET(self) -> None:
                if self.path == "/network/proxies":
                    if self.headers.get("Authorization") != "Bearer urn_live_key_9876543210":
                        self._send(403, {"error": {"message": "bad auth"}})
                        return
                    self._send(
                        200,
                        {
                            "plan": {"pro": False, "pro_features_enforced": True},
                            "clients": state["proxies"],
                        },
                    )
                    return
                self._send(404, {"error": {"message": "not found"}})

            def do_POST(self) -> None:
                data = self._read_json()
                if self.path == "/auth/code-login":
                    if data.get("auth_code") != "CODE12345":
                        self._send(200, {"error": {"message": "Invalid auth code"}})
                        return
                    self._send(200, {"by_jwt": "jwt_account_token_abcdef123456"})
                    return

                if self.path == "/account/api-key":
                    self._send(200, {"id": "key-uuid-1", "api_key": "urn_live_key_9876543210", "name": data.get("name")})
                    return

                if self.path == "/network/find-provider-locations":
                    self._send(
                        200,
                        {
                            "locations": [
                                {
                                    "location_id": "loc-us-city",
                                    "location_type": "city",
                                    "name": "Los Angeles",
                                    "country_code": "us",
                                    "provider_count": 400,
                                    "stable": True,
                                },
                                {
                                    "location_id": "loc-us-country",
                                    "location_type": "country",
                                    "name": "United States",
                                    "country_code": "us",
                                    "provider_count": 20000,
                                    "stable": True,
                                },
                            ]
                        },
                    )
                    return

                if self.path == "/network/find-providers2":
                    self._send(
                        200,
                        {
                            "providers": [
                                {
                                    "client_id": "prov-tier-2",
                                    "tier": 2,
                                    "estimated_bytes_per_second": 500_000,
                                    "has_estimated_bytes_per_second": True,
                                },
                                {
                                    "client_id": "prov-tier-0",
                                    "tier": 0,
                                    "estimated_bytes_per_second": 1_500_000,
                                    "has_estimated_bytes_per_second": True,
                                },
                            ]
                        },
                    )
                    return

                if self.path == "/network/auth-client":
                    state["created_payloads"].append(data)
                    if len(state["proxies"]) >= 1:
                        # Free tier 1-proxy limit returned as HTTP 200 + error object
                        self._send(
                            200,
                            {
                                "error": {
                                    "client_limit_exceeded": True,
                                    "upgrade_required": True,
                                    "message": "Free tier allows 1 active hosted proxy",
                                }
                            },
                        )
                        return
                    pc = {
                        "client_id": "proxy-client-01",
                        "proxy_host": "proxy.bringyour.com",
                        "https_proxy_port": 443,
                        "http_proxy_port": 8080,
                        "socks_proxy_port": 1080,
                        "auth_token": "tok_e2e_secret_0011223344",
                        "https_proxy_url": "https://tok_e2e_secret_0011223344.proxy.bringyour.com:443",
                        "http_proxy_url": "http://proxy.bringyour.com:8080",
                        "socks_proxy_url": "",
                        "keepalive_seconds": 300,
                        "wg_config": None,
                    }
                    state["proxies"].append(
                        {
                            "client_id": "proxy-client-01",
                            "description": data.get("description", ""),
                            "create_time": "2026-12-11T05:00:00Z",
                            "proxy_client": pc,
                        }
                    )
                    self._send(200, {"client_id": "proxy-client-01", "proxy_config_result": pc})
                    return

                if self.path == "/network/proxy/rotate-exit":
                    self._send(
                        200,
                        {
                            "exit": {
                                "exit_id": "exit-2",
                                "country_code": "us",
                                "state": "assigned",
                                "replace_mode": "manual",
                            }
                        },
                    )
                    return

                if self.path == "/network/remove-client":
                    cid = data.get("client_id")
                    state["proxies"] = [p for p in state["proxies"] if p["client_id"] != cid]
                    self._send(200, {})
                    return

                self._send(404, {"error": {"message": "unknown"}})

        server = self.loopback(MockURHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                env = dict(os.environ)
                env["URNETWORK_API_BASE"] = f"http://127.0.0.1:{port}"
                env["RESIDENTIAL_EGRESS_CONFIG_DIR"] = tmpdir
                for k in (
                    "URNETWORK_API_KEY",
                    "URNETWORK_JWT",
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ):
                    env.pop(k, None)
                env["NO_PROXY"] = "127.0.0.1,localhost"
                env["no_proxy"] = "127.0.0.1,localhost"

                def run_cli(*cli_args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
                    return subprocess.run(
                        [sys.executable, str(SCRIPT_PATH), *cli_args],
                        input=stdin_text,
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )

                # 1. Login via stdin + mint API key + save with chmod 600
                r = run_cli("urnetwork", "login", "--code-stdin", "--mint-api-key", "--save", "--json", stdin_text="CODE12345")
                self.assertEqual(r.returncode, 0, r.stderr)
                login_out = json.loads(r.stdout)
                self.assertTrue(login_out["ok"])
                self.assertNotIn("urn_live_key_9876543210", login_out["api_key"])
                creds_file = Path(tmpdir) / "urnetwork.json"
                self.assertTrue(creds_file.exists())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(creds_file.stat().st_mode), 0o600)

                # 2. Locations filter country only
                r = run_cli("urnetwork", "locations", "--query", "United States", "--type", "country", "--json")
                self.assertEqual(r.returncode, 0, r.stderr)
                locs = json.loads(r.stdout)["locations"]
                self.assertEqual(len(locs), 1)
                self.assertEqual(locs[0]["location_id"], "loc-us-country")

                # 3. Providers sorted with tier 0 first
                r = run_cli("urnetwork", "providers", "--location-id", "loc-us-country", "--json")
                self.assertEqual(r.returncode, 0, r.stderr)
                provs = json.loads(r.stdout)["providers"]
                self.assertEqual(provs[0]["client_id"], "prov-tier-0")
                self.assertEqual(provs[0]["tier"], 0)

                # 4. Create pinned proxy -> verify exact OpenAPI nesting & masked output
                r = run_cli("urnetwork", "create", "--client-id", "prov-tier-0", "--description", "us-test", "--json")
                self.assertEqual(r.returncode, 0, r.stderr)
                created = json.loads(r.stdout)
                self.assertEqual(created["client_id"], "proxy-client-01")
                self.assertNotIn("tok_e2e_secret_0011223344", created["proxy_config_result"]["https_proxy_url"])
                sent = state["created_payloads"][0]
                self.assertEqual(
                    sent["proxy_config"]["initial_device_state"]["location"]["connect_location_id"]["client_id"],
                    "prov-tier-0",
                )

                # 5. Second create triggers HTTP 200 upgrade_required -> must exit non-zero!
                r2 = run_cli("urnetwork", "create", "--country", "US", "--json")
                self.assertNotEqual(r2.returncode, 0)
                err_out = json.loads(r2.stdout)
                self.assertFalse(err_out["ok"])
                self.assertTrue(err_out["details"]["api_error"]["upgrade_required"])

                # 6. List reads clients[] and masks credentials
                r = run_cli("urnetwork", "list", "--json")
                self.assertEqual(r.returncode, 0, r.stderr)
                listed = json.loads(r.stdout)
                self.assertEqual(listed["count"], 1)
                self.assertNotIn("tok_e2e_secret_0011223344", r.stdout)

                # 7. Export Clash HTTPS (tls: true) & HTTP (tls: false) with --reveal
                r_https = run_cli("urnetwork", "export", "--client-id", "proxy-client-01", "--format", "clash", "--protocol", "https", "--reveal", "--json")
                self.assertEqual(r_https.returncode, 0, r_https.stderr)
                self.assertIn("tls: true", json.loads(r_https.stdout)["snippet"])
                self.assertIn("tok_e2e_secret_0011223344", json.loads(r_https.stdout)["snippet"])

                r_http = run_cli("urnetwork", "export", "--client-id", "proxy-client-01", "--format", "clash", "--protocol", "http", "--json")
                self.assertEqual(r_http.returncode, 0, r_http.stderr)
                self.assertIn("tls: false", json.loads(r_http.stdout)["snippet"])
                self.assertNotIn("tok_e2e_secret_0011223344", r_http.stdout)

                # 8. Rotate & Remove
                r_rot = run_cli("urnetwork", "rotate", "--client-id", "proxy-client-01", "--json")
                self.assertEqual(r_rot.returncode, 0, r_rot.stderr)
                r_rm = run_cli("urnetwork", "remove", "--client-id", "proxy-client-01", "--json")
                self.assertEqual(r_rm.returncode, 0, r_rm.stderr)
                self.assertEqual(len(state["proxies"]), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_check_ip_proxy_stdin_auth_and_rotation_detection(self) -> None:
        observed_auth_headers: list[str] = []
        ips_cycle = ["203.0.113.10", "203.0.113.11"]

        class MockProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                observed_auth_headers.append(self.headers.get("Proxy-Authorization", ""))
                ip = ips_cycle[min(len(observed_auth_headers) - 1, len(ips_cycle) - 1)]
                body = json.dumps({"ip": ip}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = self.loopback(MockProxyHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "check-ip",
                    "--proxy",
                    f"http://127.0.0.1:{port}",
                    "--proxy-user",
                    "my_proxy_token_secret:",
                    "--probe-url",
                    "http://127.0.0.1:1/json",
                    "--no-metadata",
                    "--repeat",
                    "2",
                    "--interval",
                    "0",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["unique_ips"], ["203.0.113.10", "203.0.113.11"])
            self.assertFalse(out["assessment"]["stable"])
            self.assertEqual(out["assessment"]["verdict"], "UNSTABLE_ROTATING")
            expected_basic = "Basic " + base64.b64encode(b"my_proxy_token_secret:").decode("ascii")
            self.assertEqual(observed_auth_headers, [expected_basic, expected_basic])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
