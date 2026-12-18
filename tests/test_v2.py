"""Port-free regressions for the v2 CLI, file boundaries and installer."""

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_egress
from test_egress import REPO_ROOT, SCRIPT_PATH, egress

PC = test_egress.TestSecretMaskingAndExports.SAMPLE_PC
IP = "8.8.8.8"
META = dict(
    countryCode="US", isp="Example", hosting=False, proxy=False, mobile=False, reverse="sample.comcast.net"
)


def cli(*args, stdin=""):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), patch("sys.stdin", io.StringIO(stdin)):
        code = egress.main([*args, "--json"])
    return code, json.loads(stream.getvalue())


class Evidence(unittest.TestCase):
    def test_all_attempts_required(self):
        for success, total in [(0, 3), (1, 1), (2, 3), (3, 4), (2, 2)]:
            r = egress.classify_exit_ip([IP] * success, META, attempts=total)
            self.assertFalse(r["passes_checks"] or r["stable"])

    def test_partial_response_never_passes(self):
        for field in META:
            meta = META.copy()
            del meta[field]
            self.assertFalse(egress.classify_exit_ip([IP] * 3, meta)["passes_checks"], field)
        for field, value in (
            ("lookup_error", "timeout"),
            ("mobile", True),
            ("hosting", 0),
            ("proxy", "false"),
            ("reverse", "unknown.example"),
        ):
            self.assertFalse(egress.classify_exit_ip([IP] * 3, {**META, field: value})["passes_checks"])

    def test_lookup_is_not_a_probe(self):
        with patch.object(egress, "lookup_ip_metadata", return_value=META):
            code, r = cli("check-ip", "--ip", IP, "--strict")
        self.assertEqual(code, 3)
        self.assertFalse(r["ok"])
        self.assertEqual(r["probes"], [])
        self.assertEqual(r["assessment"]["verdict"], "LOOKUP_ONLY")

    def test_strict_country_ip_and_ledger(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(egress, "lookup_ip_metadata", return_value=META),
            patch.object(egress, "probe_exit_ip_once", return_value=(IP, 20, None)),
        ):
            log = Path(folder) / "audit.jsonl"

            def run(country, expected):
                return cli(
                    "check-ip",
                    "--proxy-stdin",
                    "--expect-country",
                    country,
                    "--expect-ip",
                    expected,
                    "--ledger",
                    str(log),
                    "--interval",
                    "0",
                    "--strict",
                    stdin="https://secret.test:443\n",
                )

            code, r = run("us", IP)
            self.assertEqual(code, 0)
            self.assertTrue(r["assessment"]["passes_checks"])
            self.assertNotIn("secret", json.dumps(r))
            for c, ip in (("jp", IP), ("us", "8.8.4.4")):
                code, r = run(c, ip)
                self.assertEqual(code, 3)
                self.assertEqual(r["assessment"]["verdict"], "TARGET_MISMATCH")
            self.assertNotIn("secret", log.read_text())
            self.assertEqual(len(log.read_text().splitlines()), 3)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)

    def test_failure_retained_in_report(self):
        samples = [(IP, 1, None), (None, None, "timeout"), (IP, 2, None)]
        with (
            patch.object(egress, "probe_exit_ip_once", side_effect=samples),
            patch.object(egress, "lookup_ip_metadata", return_value=META),
        ):
            code, r = cli("check-ip", "--strict", "--interval", "0")
        self.assertEqual(code, 3)
        self.assertEqual(r["assessment"]["successful_probes"], 2)
        self.assertFalse(r["assessment"]["stable"])

    def test_offline_ip_and_non_public_ip(self):
        with patch.object(egress.urllib.request, "build_opener", side_effect=AssertionError):
            for value in ("127.0.0.1", "::1", "192.0.2.10", "224.0.0.1"):
                self.assertIn("lookup_error", egress.lookup_ip_metadata(value))
            code, r = cli("check-ip", "--ip", "2001:4860:4860:0:0:0:0:8888", "--no-metadata")
            self.assertEqual(code, 0)
            self.assertEqual(r["exit_ip"], "2001:4860:4860::8888")

    def test_metadata_identity_and_risk_types(self):
        data = {
            "ip": IP,
            "isp": {"isp": "Example"},
            "location": {"country_code": "JP"},
            "risk": dict(is_datacenter=False, is_proxy=False, is_vpn=False, is_tor=False, is_mobile=False),
        }
        with (
            patch.object(egress.urllib.request, "build_opener") as client,
            patch.object(egress, "reverse_dns", return_value="foo.bbtec.net"),
        ):

            def lookup():
                client.return_value.open.return_value = io.BytesIO(json.dumps(data).encode())
                return egress.lookup_ip_metadata(IP)

            self.assertIs(lookup()["proxy"], False)
            data["risk"]["is_vpn"] = True
            self.assertIs(lookup()["proxy"], True)
            del data["risk"]["is_vpn"]
            self.assertIsNone(lookup()["proxy"])
            data["ip"] = "1.1.1.1"
            self.assertIn("lookup_error", lookup())

    def test_argv_and_curl_isolation(self):
        with (
            patch.object(egress.shutil, "which", return_value="/usr/bin/curl"),
            patch.object(egress.subprocess, "run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 7, "", "secret")
            code, r = cli(
                "check-ip",
                "--proxy",
                "http://localhost:8999",
                "--proxy-user-stdin",
                "--repeat",
                "1",
                stdin="secret:password\n",
            )
            self.assertEqual(code, 1)
            self.assertNotIn("secret", json.dumps(r))
            argv = run.call_args.args[0]
            self.assertEqual(argv[1:4], ["-q", "--noproxy", ""])
            self.assertNotIn("secret", str(argv))
            self.assertIn("secret:password", run.call_args.kwargs["input"])
            run.return_value = subprocess.CompletedProcess([], 0, '["secret"]', "")
            self.assertIsNone(egress.probe_exit_ip_once(None, None, 5)[0])
            self.assertIn('proxy = ""', run.call_args.kwargs["input"])

    def test_invalid_inputs_do_not_start_curl(self):
        with patch.object(egress.subprocess, "run", side_effect=AssertionError):
            for args in [
                ("--repeat", "0"),
                ("--interval", "nan"),
                ("--timeout", "0"),
                ("--repeat", "secret"),
                ("--ip", IP, "--proxy", "secret"),
                ("--probe-url", "https://example.org/\nsecret"),
                ("--proxy", "https://a\nsecret"),
                ("--proxy-stdin",),
                ("--proxy-user", "secret:"),
                ("--probe-url", "http://example.org"),
            ]:
                code, r = cli("check-ip", *args)
                self.assertEqual(code, 2, args)
                self.assertNotIn("secret", json.dumps(r))


class Profiles(unittest.TestCase):
    def test_connection_is_not_certificate_data(self):
        a = egress.audit_ovpn_text(
            '\ufeffclient\r\n<connection>\n"up" value\n--plugin value\n</connection>\nconfig other\n'
        )
        self.assertEqual(a["critical_count"], 3)
        self.assertNotIn("value", a["sanitized_text"])
        self.assertTrue(egress.audit_ovpn_text(a["sanitized_text"])["no_flagged_options"])

    def test_malformed_or_unknown_profile_never_published(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "filtered"
            for raw in (
                "",
                "<ca>\nup x",
                "<custom>\n</custom>",
                "</ca>",
                "abc\x00",
                "unknown-option value",
                "<ca>\n</ca> # suffix\nplugin xyz\n</ca>",
                "client\n<connection>",
            ):
                p = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPT_PATH),
                        "ovpn-audit",
                        "-",
                        "--sanitize-out",
                        str(out),
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    input=raw,
                )
                self.assertEqual(p.returncode, 2, raw)
                self.assertFalse(json.loads(p.stdout)["ok"])
                self.assertFalse(out.exists())

    def test_invalid_base64(self):
        p = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "ovpn-audit", "-", "--base64", "--json"],
            capture_output=True,
            text=True,
            input="Y2xpZW50!!",
        )
        self.assertEqual(p.returncode, 2)
        self.assertFalse(json.loads(p.stdout)["ok"])


class PrivateFiles(unittest.TestCase):
    def test_no_clobber_or_link_follow(self):
        with tempfile.TemporaryDirectory() as d:
            target, link = Path(d) / "target", Path(d) / "link"
            egress.private_write(target, "keep")
            with self.assertRaises(FileExistsError):
                egress.private_write(target, "overwrite")
            if os.name != "nt":
                link.symlink_to(target)
                with self.assertRaises(ValueError):
                    egress.private_write(link, "overwrite", replace=True)
                with self.assertRaises(OSError):
                    egress.append_ledger(link, {})
                target.chmod(0o644)
                with self.assertRaises(ValueError):
                    egress.append_ledger(target, {})
            self.assertEqual(target.read_text(), "keep")

    def test_account_switch_and_permissions(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, {}, clear=True),
            patch.object(egress, "DEFAULT_CONFIG_DIR", Path(d)),
            patch.object(egress, "DEFAULT_URNETWORK_CREDS", Path(d) / "auth.json"),
        ):
            f = egress.save_urnetwork_creds({"api_key": "old"})
            self.assertEqual(egress.load_urnetwork_token()[0], "old")
            egress.save_urnetwork_creds({"by_jwt": "new"})
            self.assertEqual(egress.load_urnetwork_token()[0], "new")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
                f.chmod(0o644)
                self.assertIsNone(egress.load_urnetwork_token()[0])


class Operator(unittest.TestCase):
    def test_create_preview_no_auth_no_mutation(self):
        with (
            patch.object(egress, "urnetwork_request", side_effect=AssertionError),
            patch.object(egress, "load_urnetwork_token", side_effect=AssertionError),
        ):
            code, result = cli("urnetwork", "create", "--country", "jp", "--dry-run")
            self.assertEqual(code, 0)
            self.assertEqual(result["payload"]["proxy_config"]["initial_device_state"]["country_code"], "JP")
            for extra in [("--wg-preshared-key",), ("--replace-mode", "auto")]:
                self.assertEqual(cli("urnetwork", "create", "--country", "us", *extra)[0], 2)

    def test_untrusted_response(self):
        for data in (
            {"error": {"message": "secret"}},
            {"error": {}},
            {"ok": False},
            {"success": False},
            {"error": "secret"},
        ):
            diag = egress.diagnose_urnetwork_error(200, data)
            self.assertIsNotNone(diag)
            self.assertNotIn("secret", json.dumps(diag))
        self.assertIsNotNone(egress.diagnose_urnetwork_error(302, {}))
        self.assertIsNone(egress.NoRedirect().redirect_request(None))

    def test_anonymous_inventory(self):
        with (
            patch.dict(os.environ, URNETWORK_API_KEY="secret"),
            patch.object(egress, "urnetwork_request", return_value=(200, {"locations": []})) as request,
        ):
            self.assertEqual(cli("urnetwork", "locations")[0], 0)
            self.assertIsNone(request.call_args.kwargs["token"])

    def test_malformed_network_errors(self):
        with patch.object(egress.urllib.request, "build_opener") as client:
            client.return_value.open.side_effect = OSError("secret")
            code, r = cli("urnetwork", "locations")
            self.assertEqual(code, 1)
            self.assertNotIn("secret", json.dumps(r))

    def test_export_to_private_file(self):
        response = {"clients": [{"client_id": "id", "proxy_client": PC}]}
        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, URNETWORK_API_KEY="private"),
            patch.object(egress, "urnetwork_request", return_value=(200, response)),
        ):
            dest = Path(d) / "config"
            args = ["urnetwork", "export", "--client-id", "id", "--format", "clash", "--out", str(dest)]
            code, r = cli(*args)
            self.assertEqual(code, 0)
            self.assertNotIn(PC["auth_token"], json.dumps(r))
            self.assertIn(PC["auth_token"], dest.read_text())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            self.assertEqual(cli(*args)[0], 1)

    def test_export_escaping_and_redaction(self):
        result = egress.format_proxy_export(PC, "clash", name='a"b')
        self.assertIn(json.dumps('a"b'), result["snippet"])
        with self.assertRaises(ValueError):
            egress.format_proxy_export(PC, "shadowrocket", name="bad,new")
        masked = egress.sanitize_proxy_client({**PC, "unexpected": "secret", "wg_config": "secret"}, False)
        self.assertNotIn("secret", json.dumps(masked))
        self.assertNotIn("curl ", egress.format_proxy_export(PC, "curl")["snippet"])

    def test_missing_asset(self):
        code, response = cli("vpngate", "decide")
        self.assertEqual(code, 2)
        self.assertIsNone(response["mode"])


class Installer(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "install.sh is a POSIX bash script")
    def test_install_upgrade_and_uninstall(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / ".agents/skills/home-egress"

            def run(*args):
                return subprocess.run(
                    ["bash", str(REPO_ROOT / "install.sh"), "--target", "agents", *args],
                    env={**os.environ, "HOME": d},
                    capture_output=True,
                    text=True,
                )

            self.assertEqual(run("--dry-run").returncode, 0)
            self.assertFalse(dest.exists())
            dest.mkdir(parents=True)
            (dest / "custom").write_text("keep")
            self.assertNotEqual(run().returncode, 0)
            self.assertNotEqual(run("--uninstall").returncode, 0)
            self.assertEqual(run("--backup", "--copy").returncode, 0)
            self.assertEqual(
                next(dest.parent.glob(".home-egress-backup.*/home-egress/custom")).read_text(), "keep"
            )
            self.assertTrue((dest / "SKILL.md").exists())
            self.assertEqual(run("--uninstall").returncode, 0)
            self.assertFalse(dest.exists())
            self.assertEqual(run().returncode, 0)
            self.assertTrue(dest.is_symlink())
            self.assertEqual(run().returncode, 0)
            self.assertEqual(run("--uninstall").returncode, 0)
            self.assertFalse(dest.is_symlink())


class ProtocolLifecycle(unittest.TestCase):
    """Exercise real CLI dispatch and urllib request construction without opening sockets."""

    def test_account_flow(self):
        class Reply(io.BytesIO):
            def getcode(self):
                return 200

        queue = [
            ("POST", "/auth/code-login", None, {"by_jwt": "demo-jwt"}),
            ("POST", "/account/api-key", "demo-jwt", {"api_key": "demo-key"}),
            ("POST", "/network/find-providers2", "demo-key", {"providers": [{"client_id": "p", "tier": 0}]}),
            ("POST", "/network/auth-client", "demo-key", {"client_id": "id", "proxy_config_result": PC}),
            (
                "POST",
                "/network/auth-client",
                "demo-key",
                {"error": {"upgrade_required": True, "message": "demo-key"}},
            ),
            ("GET", "/network/proxies", "demo-key", {"clients": [{"client_id": "id", "proxy_client": PC}]}),
            (
                "POST",
                "/network/proxy/rotate-exit",
                "demo-key",
                {"exit": {"exit_id": "exit-2", "country_code": "us", "state": "assigned", "replace_mode": "manual"}},
            ),
            ("POST", "/network/remove-client", "demo-key", {}),
        ]

        def respond(request, timeout):
            verb, path, token, body = queue.pop(0)
            self.assertEqual(request.get_method(), verb)
            self.assertEqual(request.selector, path)
            self.assertEqual(request.get_header("Authorization"), "Bearer " + token if token else None)
            if path == "/auth/code-login":
                self.assertEqual(json.loads(request.data)["auth_code"], "demo-code")
            if path == "/network/auth-client":
                location = json.loads(request.data)["proxy_config"]["initial_device_state"]["location"]
                self.assertEqual(location["connect_location_id"]["client_id"], "p")
            return Reply(json.dumps(body).encode())

        with (
            tempfile.TemporaryDirectory() as d,
            patch.dict(os.environ, {}, clear=True),
            patch.object(egress, "DEFAULT_CONFIG_DIR", Path(d)),
            patch.object(egress, "DEFAULT_URNETWORK_CREDS", Path(d) / "account.json"),
            patch.object(egress.urllib.request.OpenerDirector, "open", side_effect=respond),
        ):
            for command, expected in [
                ("login --code-stdin --mint-api-key --save", 0),
                ("providers --location-id l", 0),
                ("create --client-id p", 0),
                ("create --client-id p", 1),
                ("list", 0),
                ("rotate --client-id id", 0),
                ("remove --client-id id", 0),
            ]:
                code, result = cli("urnetwork", *command.split(), stdin="demo-code")
                self.assertEqual(code, expected, result)
                for secret in ("demo-code", "demo-jwt", "demo-key", PC["auth_token"]):
                    self.assertNotIn(secret, json.dumps(result))
            self.assertEqual(queue, [])

    def test_pinned_unique_rejected(self):
        code, _ = cli("urnetwork", "create", "--client-id", "p", "--unique-exit", "--dry-run")
        self.assertEqual(code, 2)

    def test_invalid_response_does_not_confirm_changes(self):
        with (
            patch.dict(os.environ, URNETWORK_API_KEY="demo"),
            patch.object(egress, "urnetwork_request", return_value=(200, {})),
        ):
            for cmd in (
                ["list"],
                ["create", "--country", "US"],
                ["login", "--code-stdin"],
                ["rotate", "--client-id", "x"],
            ):
                self.assertEqual(cli("urnetwork", *cmd, stdin="demo")[0], 1)
            # OpenAPI RemoveNetworkClientResult returns HTTP 200 `{}` on success.
            self.assertEqual(cli("urnetwork", "remove", "--client-id", "x")[0], 0)
        with (
            patch.dict(os.environ, URNETWORK_API_KEY="demo"),
            patch.object(egress, "urnetwork_request", return_value=(200, {"unexpected": True})),
        ):
            self.assertEqual(cli("urnetwork", "remove", "--client-id", "x")[0], 1)

    def test_real_broadband_ptr_patterns(self):
        for ptr, cc in (
            ("82-68-1-1.dsl.in-addr.zen.co.uk", "GB"),
            ("host-208-1.ilcuoct.champaign.il.us.clients.pavlovmedia.net", "US"),
            ("p1001-ipngn.tokyo.iij.ad.jp", "JP"),
        ):
            res = egress.classify_exit_ip(
                [IP] * 3,
                dict(countryCode=cc, isp="Real ISP", hosting=False, proxy=False, mobile=False, reverse=ptr),
                expected_country=cc,
            )
            self.assertEqual(res["verdict"], "RESIDENTIAL_CANDIDATE", ptr)
            self.assertTrue(res["passes_checks"], ptr)

    def test_api_base_and_redirect_rejection(self):
        with (
            patch.object(egress, "URNETWORK_API_BASE", "http://example.org"),
            patch.object(egress.urllib.request.OpenerDirector, "open", side_effect=AssertionError),
        ):
            self.assertEqual(cli("urnetwork", "locations")[0], 2)

    def test_versions_match(self):
        root = SCRIPT_PATH.parents[1]
        for f in (root / "evals").glob("*.json"):
            self.assertEqual(json.loads(f.read_text())["version"], egress.VERSION)
        self.assertIn(f'version: "{egress.VERSION}"', (root / "SKILL.md").read_text())

    def test_check_hosted_proxy_by_id(self):
        payload = {"clients": [{"client_id": "id", "proxy_client": PC}]}
        with (
            patch.dict(os.environ, URNETWORK_API_KEY="demo"),
            patch.object(egress, "urnetwork_request", return_value=(200, payload)) as request,
            patch.object(egress, "probe_exit_ip_once", return_value=(IP, 20, None)) as probe,
        ):
            code, r = cli("check-ip", "--urnetwork-client-id", "id", "--no-metadata", "--interval", "0")
            self.assertEqual(code, 0)
            request.assert_called_once_with("GET", "/network/proxies", token="demo")
            self.assertEqual(probe.call_args.args[0], PC["https_proxy_url"])
            self.assertEqual(probe.call_count, 3)
            self.assertNotIn(PC["auth_token"], json.dumps(r))
            self.assertTrue(r["assessment"]["stable"])
            self.assertFalse(r["assessment"]["passes_checks"])

    def test_no_direct_fallback_from_missing_hosted_client(self):
        with (
            patch.dict(os.environ, URNETWORK_API_KEY="demo"),
            patch.object(egress, "urnetwork_request", return_value=(200, {"clients": []})),
            patch.object(egress, "probe_exit_ip_once", side_effect=AssertionError),
        ):
            self.assertEqual(cli("check-ip", "--urnetwork-client-id", "unknown")[0], 1)
