"""Comprehensive unit tests for GEO-Radar auditor, CLI, CI gate & MCP 2025-03-26 stdio."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest

import auditor
import geo_radar


def _fake_public_resolver(host: str, port: int, *args, **kwargs):
    """Deterministic DNS stub returning a public documentation IP (93.184.216.34)."""
    if host.endswith(".private.test") or host == "private.example":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", port))]
    if host == "loopback.example":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
    if host == "metadata.example":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
    if host == "nxdomain.example":
        raise socket.gaierror("Name or service not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _make_stub_record(
    host: str,
    *,
    score: int = 92,
    has_llms: bool = True,
    has_llms_full: bool = True,
    blocked_bots: list[str] | None = None,
    pqc_ready: bool = True,
    cert_days: float = 60.0,
    js_shell: bool = False,
    markdown_homepage: bool = False,
    http_status: int = 200,
) -> dict:
    blocked = set(blocked_bots or [])
    policy = {
        bot: ("blocked" if bot in blocked else "allowed")
        for bot in auditor.AI_CRAWLERS
    }
    return {
        "url": f"https://{host}",
        "final_url": f"https://{host}",
        "domain": host,
        "requested_host": host,
        "audited_at": "2026-12-25T12:00:00+00:00",
        "ai_readiness_score": score,
        "grade": auditor.score_to_grade(score),
        "score_breakdown": {
            "llms_txt": 25 if has_llms else 0,
            "ai_crawlers": 20 - len(blocked) * 2,
            "structured_data": 18,
            "content_rag": 14 if js_shell else 19,
            "security_tls": 15 if pqc_ready else 9,
        },
        "has_llms_txt": has_llms,
        "has_llms_full_txt": has_llms_full,
        "ai_bots_allowed_count": len(auditor.AI_CRAWLERS) - len(blocked),
        "ai_bots_blocked_count": len(blocked),
        "schema_types": ["Organization", "WebSite"],
        "pqc_tls_ready": pqc_ready,
        "cert_days_remaining": cert_days,
        "http_status": http_status,
        "response_ms": 142,
        "js_shell_warning": js_shell,
        "homepage": {
            "status_code": http_status,
            "response_ms": 142,
            "final_url": f"https://{host}",
            "content_type": "text/markdown; charset=utf-8" if markdown_homepage else "text/html; charset=utf-8",
            "word_count": 30 if js_shell else 420,
            "script_tags": 12 if js_shell else 2,
            "js_shell_warning": js_shell,
        },
        "structured_data": {
            "schema_types": ["Organization", "WebSite"],
            "jsonld_block_count": 1,
            "invalid_jsonld_blocks": 0,
        },
        "llms_txt": {
            "url": f"https://{host}/llms.txt",
            "present": has_llms,
            "status_code": 200 if has_llms else 404,
            "rejection_reason": None if has_llms else "http_404",
        },
        "llms_full_txt": {
            "url": f"https://{host}/llms-full.txt",
            "present": has_llms_full,
            "status_code": 200 if has_llms_full else 404,
            "rejection_reason": None if has_llms_full else "http_404",
        },
        "robots_txt": {
            "url": f"https://{host}/robots.txt",
            "present": True,
            "status_code": 200,
            "ai_crawler_policy": policy,
            "ai_bots_allowed_count": len(auditor.AI_CRAWLERS) - len(blocked),
            "ai_bots_blocked_count": len(blocked),
            "sitemap_urls": [f"https://{host}/sitemap.xml"],
        },
        "security_tls": {
            "audited": True,
            "https_enabled": True,
            "hsts_present": True,
            "tls_protocol": "TLSv1.3",
            "pqc_tls_ready": pqc_ready,
            "pqc_selected_group": "X25519MLKEM768" if pqc_ready else "X25519",
            "pqc_posture": "PQC_HYBRID_READY" if pqc_ready else "TLS13_CLASSICAL_ONLY",
            "cert_verified": True,
            "cert_days_remaining": cert_days,
        },
        "recommendations": [],
        "errors": [],
    }


class TestSSRFAndCoreParsing(unittest.TestCase):
    def test_ssrf_blocks_private_and_local_hosts(self) -> None:
        bad_inputs = [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "localhost",
            "api.localhost",
            "db.internal",
            "printer.local",
            "https://user:pass@example.com",
            "https://example.com:8443",
            "private.example",
            "loopback.example",
            "metadata.example",
            "nxdomain.example",
        ]
        for target in bad_inputs:
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    auditor.validate_public_hostname(target, resolver=_fake_public_resolver)

    def test_ssrf_allows_public_and_opt_in_private(self) -> None:
        self.assertEqual(
            auditor.validate_public_hostname("https://Stripe.com/docs", resolver=_fake_public_resolver),
            "stripe.com",
        )
        self.assertEqual(
            auditor.validate_target_hostname("10.0.0.42", allow_private=True, resolver=_fake_public_resolver),
            "10.0.0.42",
        )
        self.assertEqual(
            auditor.validate_target_hostname("private.example", allow_private=True, resolver=_fake_public_resolver),
            "private.example",
        )

    def test_llms_txt_rejects_html_soft_404(self) -> None:
        res_html = auditor.analyze_llms_response(
            url="https://example.com/llms.txt",
            status_code=200,
            content_type="text/plain",
            body="<!doctype html><html><body>Not found</body></html>",
        )
        self.assertFalse(res_html["present"])
        self.assertEqual(res_html["rejection_reason"], "soft_404_html_body")

        res_ok = auditor.analyze_llms_response(
            url="https://example.com/llms.txt",
            status_code=200,
            content_type="text/markdown; charset=utf-8",
            body=(
                "# Example Corp\n\n"
                "> Fast machine-readable developer platform.\n\n"
                "## Docs\n"
                "- [API](https://example.com/api)\n"
                "- [SDK](https://example.com/sdk)\n"
                "- [FAQ](https://example.com/faq)\n"
            ),
        )
        self.assertTrue(res_ok["present"])
        self.assertEqual(res_ok["h1_title"], "Example Corp")
        self.assertTrue(res_ok["has_blockquote_summary"])
        self.assertEqual(res_ok["markdown_link_count"], 3)

    def test_robots_txt_10_bot_matrix(self) -> None:
        robots_body = (
            "User-agent: GPTBot\nDisallow: /\n\n"
            "User-agent: ClaudeBot\nDisallow: /\n\n"
            "User-agent: *\nAllow: /\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        parsed = auditor.parse_robots_txt(robots_body, url="https://example.com/robots.txt")
        self.assertTrue(parsed["present"])
        self.assertEqual(parsed["ai_bots_blocked_count"], 2)
        self.assertEqual(parsed["ai_bots_allowed_count"], 8)
        self.assertEqual(parsed["ai_crawler_policy"]["GPTBot"], "blocked")
        self.assertEqual(parsed["ai_crawler_policy"]["ClaudeBot"], "blocked")
        self.assertEqual(parsed["ai_crawler_policy"]["PerplexityBot"], "default_allowed")
        self.assertEqual(parsed["sitemap_urls"], ["https://example.com/sitemap.xml"])


class TestBundledCensus(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = geo_radar.GeoRadarRuntime(
            census_path=geo_radar.DEFAULT_CENSUS_PATH,
            resolver=_fake_public_resolver,
        )

    def test_top50_census_metrics_and_filters(self) -> None:
        all_data = self.runtime.query_census(flt="all")
        self.assertEqual(all_data["matched_count"], 50)
        self.assertEqual(all_data["summary"]["llms_txt_count"], 37)
        self.assertEqual(all_data["summary"]["markdown_negotiated_count"], 6)
        self.assertEqual(all_data["summary"]["markdown_negotiated_pct"], 12.0)

        md_data = self.runtime.query_census(flt="markdown_negotiated")
        self.assertEqual(md_data["matched_count"], 6)

        spotify = self.runtime.query_census(host="spotify.com")
        self.assertEqual(spotify["matched_count"], 1)
        self.assertEqual(spotify["domains"][0]["ai_bots_blocked_count"], 7)

        openai = self.runtime.query_census(host="openai.com")
        self.assertEqual(openai["matched_count"], 1)
        self.assertEqual(openai["domains"][0]["score"], 60)
        self.assertEqual(openai["domains"][0]["grade"], "D")

        anthropic = self.runtime.query_census(host="anthropic.com")
        self.assertEqual(anthropic["matched_count"], 1)
        self.assertEqual(anthropic["domains"][0]["score"], 73)
        self.assertEqual(anthropic["domains"][0]["grade"], "C")

        no_pqc = self.runtime.query_census(flt="no_pqc")
        self.assertEqual(no_pqc["matched_count"], 2)


class TestCLICIGate(unittest.TestCase):
    def _stub_auditor(self, host: str, **kwargs) -> dict:
        if host == "pass.example":
            return _make_stub_record(host, score=96, has_llms=True, blocked_bots=[], pqc_ready=True, cert_days=75.0)
        if host == "fail.example":
            return _make_stub_record(
                host,
                score=52,
                has_llms=False,
                blocked_bots=["GPTBot", "ClaudeBot"],
                pqc_ready=False,
                cert_days=5.0,
                js_shell=True,
            )
        return _make_stub_record(host, score=85)

    def test_ci_gate_pass_and_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            summary_file = Path(tmpdir) / "summary.md"
            old_env = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary_file)
            try:
                out = io.StringIO()
                err = io.StringIO()
                rc = geo_radar.main(
                    [
                        "--hosts",
                        "pass.example",
                        "--min-score",
                        "70",
                        "--require-llms-txt",
                        "--require-ai-bots-allowed",
                        "--require-pqc-tls",
                        "--min-cert-days",
                        "14",
                        "--github-summary",
                    ],
                    auditor_fn=self._stub_auditor,
                    resolver=_fake_public_resolver,
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 0, msg=err.getvalue())
                md_text = summary_file.read_text(encoding="utf-8")
                self.assertIn("GEO-Radar AI Search Readiness Gate — PASS", md_text)
                self.assertIn("`pass.example`", md_text)
                self.assertIn("96/100 (A+)", md_text)
            finally:
                if old_env is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = old_env

    def test_ci_gate_fail_returns_nonzero_and_lists_all_violations(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        rc = geo_radar.main(
            [
                "--hosts",
                "pass.example,fail.example",
                "--min-score",
                "70",
                "--require-llms-txt",
                "--require-ai-bots-allowed",
                "--require-pqc-tls",
                "--min-cert-days",
                "14",
                "--fail-on-js-shell",
                "--json",
            ],
            auditor_fn=self._stub_auditor,
            resolver=_fake_public_resolver,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["passed"])
        self.assertEqual(payload["summary"]["passed_hosts"], 1)
        self.assertEqual(payload["summary"]["failed_hosts"], 1)
        joined = "\n".join(payload["failures"])
        self.assertIn("SCORE_BELOW_MIN", joined)
        self.assertIn("MISSING_LLMS_TXT", joined)
        self.assertIn("AI_BOTS_BLOCKED", joined)
        self.assertIn("PQC_TLS_MISSING", joined)
        self.assertIn("CERT_EXPIRING", joined)
        self.assertIn("JS_SHELL_WARNING", joined)
        self.assertIn("R7lab/geo-radar@v1", payload["github_action_yaml"])

    def test_cli_direct_audit_and_census(self) -> None:
        out_audit = io.StringIO()
        rc1 = geo_radar.main(
            ["audit", "pass.example"],
            auditor_fn=self._stub_auditor,
            resolver=_fake_public_resolver,
            stdout=out_audit,
        )
        self.assertEqual(rc1, 0)
        rec = json.loads(out_audit.getvalue())
        self.assertEqual(rec["host"], "pass.example")
        self.assertEqual(rec["ai_readiness_score"], 96)

        out_census = io.StringIO()
        rc2 = geo_radar.main(
            ["census", "--filter", "holdout"],
            resolver=_fake_public_resolver,
            stdout=out_census,
        )
        self.assertEqual(rc2, 0)
        census_res = json.loads(out_census.getvalue())
        self.assertGreater(census_res["matched_count"], 0)
        self.assertTrue(all(d["score"] < 70 for d in census_res["domains"]))


class TestMCPStdioServer(unittest.TestCase):
    def _stub_auditor(self, host: str, **kwargs) -> dict:
        return _make_stub_record(host, score=94, has_llms=True, blocked_bots=[], pqc_ready=True)

    def _run_ndjson(self, lines: list[str], *, allow_private: bool = False) -> list[dict]:
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()
        rc = geo_radar.run_stdio_mcp(
            stdin=stdin,
            stdout=stdout,
            census_path=geo_radar.DEFAULT_CENSUS_PATH,
            auditor_fn=self._stub_auditor,
            resolver=_fake_public_resolver,
            allow_private=allow_private,
        )
        self.assertEqual(rc, 0)
        raw_lines = [ln for ln in stdout.getvalue().splitlines() if ln.strip()]
        return [json.loads(ln) for ln in raw_lines]

    def test_mcp_initialize_list_and_all_three_tools(self) -> None:
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "audit_site_geo_aeo", "arguments": {"host": "stripe.com"}},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "get_top50_geo_census", "arguments": {"filter": "markdown_negotiated"}},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "evaluate_geo_ci_policy",
                    "arguments": {
                        "hosts": ["stripe.com", "cloudflare.com"],
                        "min_score": 80,
                        "require_llms_txt": True,
                        "require_ai_bots_allowed": True,
                    },
                },
            }),
        ]
        responses = self._run_ndjson(messages)
        # notifications/initialized emits no response -> 6 responses total
        self.assertEqual(len(responses), 6)

        init_res = responses[0]["result"]
        self.assertEqual(init_res["protocolVersion"], "2025-03-26")
        self.assertEqual(init_res["serverInfo"]["name"], "geo-radar")
        self.assertEqual(init_res["serverInfo"]["version"], "1.0.0")

        self.assertEqual(responses[1]["result"], {})

        tools = responses[2]["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            ["audit_site_geo_aeo", "get_top50_geo_census", "evaluate_geo_ci_policy"],
        )
        for tool in tools:
            self.assertIn("annotations", tool)
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])
            self.assertIn("inputSchema", tool)
            self.assertIn("outputSchema", tool)

        # Tool 1: audit_site_geo_aeo
        r_audit = responses[3]["result"]
        self.assertFalse(r_audit["isError"])
        self.assertIn("structuredContent", r_audit)
        self.assertEqual(r_audit["structuredContent"]["tool"], "audit_site_geo_aeo")
        self.assertEqual(r_audit["structuredContent"]["data"]["host"], "stripe.com")
        self.assertEqual(r_audit["structuredContent"]["data"]["ai_readiness_score"], 94)

        # Tool 2: get_top50_geo_census
        r_census = responses[4]["result"]
        self.assertFalse(r_census["isError"])
        self.assertEqual(r_census["structuredContent"]["data"]["matched_count"], 6)

        # Tool 3: evaluate_geo_ci_policy
        r_ci = responses[5]["result"]
        self.assertFalse(r_ci["isError"])
        self.assertTrue(r_ci["structuredContent"]["data"]["passed"])
        self.assertEqual(r_ci["structuredContent"]["data"]["summary"]["total_hosts"], 2)
        self.assertIn("R7lab/geo-radar@v1", r_ci["structuredContent"]["data"]["github_action_yaml"])

    def test_mcp_error_handling_and_ssrf_guard(self) -> None:
        messages = [
            "{not valid json",
            json.dumps({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "audit_site_geo_aeo", "arguments": {"host": "127.0.0.1"}},
            }),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "unknown_tool", "arguments": {}},
            }),
            json.dumps([
                {"jsonrpc": "2.0", "id": 12, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ]),
        ]
        responses = self._run_ndjson(messages)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertTrue(responses[1]["result"]["isError"])
        self.assertIn("invalid_arguments", responses[1]["result"]["content"][0]["text"])
        self.assertEqual(responses[2]["error"]["code"], -32602)
        self.assertIsInstance(responses[3], list)
        self.assertEqual(len(responses[3]), 1)
        self.assertEqual(responses[3][0]["id"], 12)


if __name__ == "__main__":
    unittest.main()
