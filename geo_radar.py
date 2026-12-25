#!/usr/bin/env python3
"""GEO-Radar — AI Search Readiness (GEO/AEO), /llms.txt, AI Crawler & PQC TLS Auditor.

Provides:
  1. CLI single/multi-host AI Search Readiness auditor (`geo-radar openai.com stripe.com`)
  2. CI/CD policy regression gate (`geo-radar --hosts "..." --min-score 70 --require-llms-txt --require-ai-bots-allowed`)
     with GitHub Actions Step Summary Markdown output (`$GITHUB_STEP_SUMMARY`)
  3. Bundled 50-company AI Search Readiness Census query (`geo-radar census --filter holdout`)
  4. Local MCP 2025-03-26 NDJSON stdio server (`geo-radar --stdio` / `geo-radar-mcp`)
     exposing 3 TDQS 4.5+ tools with full `annotations`, `outputSchema`, and `structuredContent`:
       - `audit_site_geo_aeo`
       - `get_top50_geo_census`
       - `evaluate_geo_ci_policy`
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any, Callable
from urllib.parse import quote

import auditor

ROOT = Path(__file__).resolve().parent
DEFAULT_CENSUS_PATH = ROOT / "data" / "geo_top50_census_latest.json"

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SERVER_NAME = "geo-radar"
MCP_SERVER_VERSION = "1.0.0"
MCP_MAX_BATCH_SIZE = 20
MCP_CI_MAX_HOSTS = 10
MCP_CENSUS_FILTERS = frozenset(
    {
        "all",
        "top",
        "holdout",
        "missing_llms",
        "blocking_ai",
        "markdown_negotiated",
        "no_pqc",
    }
)

WEB_UI_URL = "https://r7ai.xyz/geo"
GITHUB_REPO_URL = "https://github.com/R7lab/geo-radar"
REMOTE_MCP_URL = "https://r7ai.xyz/geo/api/mcp"

_MCP_META_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "server": {"type": "string"},
        "tool": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
        "web_ui": {"type": "string"},
        "github": {"type": "string"},
        "transport": {"type": "string"},
    },
    "required": ["server", "tool", "elapsed_ms"],
}

MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_site_geo_aeo",
        "description": (
            "Run a live pure-HTTP & TLS AI Search Readiness (GEO/AEO) audit on a single public domain or URL, "
            "scoring 0-100 (A-F) across 5 weighted pillars: /llms.txt & /llms-full.txt compliance (25 pts, "
            "rejecting HTML soft-404s), 10-bot AI crawler matrix in /robots.txt (20 pts: GPTBot, OAI-SearchBot, "
            "ChatGPT-User, ClaudeBot, anthropic-ai, PerplexityBot, Google-Extended, CCBot, Applebot-Extended, "
            "Bytespider), Schema.org JSON-LD / OpenGraph / canonical metadata (20 pts), HTML & RAG extractability "
            "with JS-shell & Accept: text/markdown detection (20 pts), and HTTPS/HSTS + RFC 8446 §4.2.8 "
            "Post-Quantum TLS 1.3 ML-KEM & leaf certificate expiry (15 pts). Use this for deep single-site "
            "inspection (use evaluate_geo_ci_policy for 1-10 host pass/fail CI gating, or get_top50_geo_census "
            "for zero-network cached benchmarks). Pass a domain or URL in `host`; private/loopback IPs are "
            "rejected by SSRF protection unless self-hosted in --stdio --allow-private mode. Set "
            "`include_pqc_tls=false` to skip TLS/ML-KEM probing for faster HTTP-only checks. Returns JSON "
            "`{tool, data: {host, final_url, audited_at, report_url, badge_url, ai_readiness_score, grade, "
            "score_breakdown, has_llms_txt, has_llms_full_txt, markdown_negotiated, ai_bots_allowed_count, "
            "ai_bots_blocked_count, blocked_bots, schema_types, pqc_tls_ready, cert_days_remaining, http_status, "
            "response_ms, js_shell_warning, homepage, structured_data, llms_txt, llms_full_txt, robots_txt, "
            "security_tls, recommendations, errors}, _meta}` (invalid or blocked hosts return `isError: true`). "
            "Read-only HTTP/TLS probe with zero state mutation, no API key required, ~1-3s latency."
        ),
        "annotations": {
            "title": "Audit Single Site AI Search Readiness (GEO/AEO)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Public domain name or HTTPS URL to audit (e.g. 'openai.com', 'stripe.com', 'cloudflare.com'). Rejects private/loopback IPs.",
                    "minLength": 3,
                    "maxLength": 255,
                },
                "include_pqc_tls": {
                    "type": "boolean",
                    "description": "Include live RFC 8446 Post-Quantum TLS 1.3 ML-KEM & leaf certificate expiry probe (default true).",
                    "default": True,
                },
            },
            "required": ["host"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string"},
                        "final_url": {"type": "string"},
                        "audited_at": {"type": "string"},
                        "report_url": {"type": "string"},
                        "badge_url": {"type": "string"},
                        "ai_readiness_score": {"type": "integer"},
                        "grade": {"type": "string"},
                        "score_breakdown": {"type": "object"},
                        "has_llms_txt": {"type": "boolean"},
                        "has_llms_full_txt": {"type": "boolean"},
                        "markdown_negotiated": {"type": "boolean"},
                        "ai_bots_allowed_count": {"type": "integer"},
                        "ai_bots_blocked_count": {"type": "integer"},
                        "blocked_bots": {"type": "array", "items": {"type": "string"}},
                        "schema_types": {"type": "array", "items": {"type": "string"}},
                        "pqc_tls_ready": {"type": ["boolean", "null"]},
                        "cert_days_remaining": {"type": ["number", "null"]},
                        "http_status": {"type": ["integer", "null"]},
                        "response_ms": {"type": ["integer", "null"]},
                        "js_shell_warning": {"type": "boolean"},
                        "homepage": {"type": "object"},
                        "structured_data": {"type": "object"},
                        "llms_txt": {"type": "object"},
                        "llms_full_txt": {"type": "object"},
                        "robots_txt": {"type": "object"},
                        "security_tls": {"type": "object"},
                        "recommendations": {"type": "array", "items": {"type": "object"}},
                        "errors": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": [
                        "host",
                        "ai_readiness_score",
                        "grade",
                        "score_breakdown",
                        "has_llms_txt",
                        "ai_bots_allowed_count",
                        "ai_bots_blocked_count",
                        "recommendations",
                    ],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "get_top50_geo_census",
        "description": (
            "Query R7Lab's empirical Top-50 AI & Tech AI Search Readiness (GEO/AEO) census with aggregate "
            "adoption benchmarks (74% /llms.txt, 30% /llms-full.txt, 12% raw Accept: text/markdown on /, "
            "60% Schema.org JSON-LD, 96% Post-Quantum TLS 1.3) and filtered domain rows. Use this for instant "
            "zero-network benchmark lookups (use audit_site_geo_aeo for fresh live auditing of any arbitrary "
            "domain). Optional `filter`, `host` (case-insensitive exact or substring match, e.g. 'openai.com' "
            "or 'anthropic'), `min_score`, and `max_score` combine with logical AND; omitting all parameters "
            "returns all 50 domains. Returns JSON `{tool, data: {census_name, captured_at, filter, host, "
            "min_score, max_score, summary, matched_count, domains[]}, _meta}` (unmatched queries return "
            "`matched_count: 0` and `domains: []`). Local read-only lookup with zero outbound network traffic, "
            "no API key required, <5ms latency."
        ),
        "annotations": {
            "title": "Query Cached Top-50 AI Search Readiness Census",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "enum": [
                        "all",
                        "top",
                        "holdout",
                        "missing_llms",
                        "blocking_ai",
                        "markdown_negotiated",
                        "no_pqc",
                    ],
                    "description": (
                        "Subset filter: 'all', 'top' (score >= 90), 'holdout' (score < 70), "
                        "'missing_llms' (no valid /llms.txt), 'blocking_ai' (>=1 AI crawler blocked), "
                        "'markdown_negotiated' (serves raw text/markdown on /), or 'no_pqc' (no ML-KEM TLS 1.3)."
                    ),
                    "default": "all",
                },
                "host": {
                    "type": "string",
                    "description": "Optional case-insensitive hostname substring or exact domain (e.g. 'openai.com', 'spotify').",
                    "maxLength": 255,
                },
                "min_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Optional inclusive minimum AI Readiness score (0-100).",
                },
                "max_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Optional inclusive maximum AI Readiness score (0-100).",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "census_name": {"type": ["string", "null"]},
                        "captured_at": {"type": ["string", "null"]},
                        "filter": {"type": "string"},
                        "host": {"type": ["string", "null"]},
                        "min_score": {"type": ["integer", "null"]},
                        "max_score": {"type": ["integer", "null"]},
                        "summary": {"type": "object"},
                        "matched_count": {"type": "integer"},
                        "domains": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["filter", "summary", "matched_count", "domains"],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "evaluate_geo_ci_policy",
        "description": (
            "Concurrently audit 1-10 public hostnames against an AI Search Readiness (GEO/AEO), /llms.txt, "
            "AI crawler openness, JS-shell, Post-Quantum TLS 1.3, and leaf-certificate-expiry CI gate policy, "
            "returning a pass/fail verdict, per-host scores, actionable failures, and ready-to-paste "
            "R7lab/geo-radar@v1 GitHub Action YAML. Use this for batch compliance gating in CI/CD (use "
            "audit_site_geo_aeo for full single-site HTML/JSON-LD/llms.txt inspection). `hosts` accepts 1-10 "
            "public domains or URLs (deduplicated; rejects private/loopback IPs unless --allow-private in "
            "local stdio mode); set `min_score=0` to disable score gating, `require_llms_txt=true` to require "
            "a valid plain/Markdown /llms.txt, `require_ai_bots_allowed=true` to fail on any blocked AI bot "
            "(or cap via `max_blocked_bots`), and `require_pqc_tls=true` to enforce ML-KEM TLS 1.3. Returns "
            "JSON `{tool, data: {passed, policy, summary, hosts[], failures[], github_action_yaml}, _meta}`; "
            "unreachable hosts record failures without aborting the batch. Read-only HTTP/TLS audit with zero "
            "state mutation, no API key required, ~2-6s latency."
        ),
        "annotations": {
            "title": "Evaluate Multi-Host GEO/AEO CI Gate Policy",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "hosts": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 3, "maxLength": 255},
                    "minItems": 1,
                    "maxItems": MCP_CI_MAX_HOSTS,
                    "description": "1 to 10 public hostnames or URLs to evaluate (e.g. ['cloudflare.com', 'stripe.com']). Deduplicated automatically.",
                },
                "min_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Minimum composite AI Search Readiness score required (0 disables, default 70).",
                    "default": 70,
                },
                "require_llms_txt": {
                    "type": "boolean",
                    "description": "Fail hosts that lack a valid plain/Markdown /llms.txt (rejects HTML soft-404s; default false).",
                    "default": False,
                },
                "require_ai_bots_allowed": {
                    "type": "boolean",
                    "description": "Fail hosts blocking any of the 10 tracked AI crawlers in /robots.txt (default false).",
                    "default": False,
                },
                "max_blocked_bots": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 10,
                    "description": "Optional explicit maximum blocked AI bots allowed (0-10; overrides require_ai_bots_allowed when set).",
                },
                "require_pqc_tls": {
                    "type": "boolean",
                    "description": "Fail hosts that do not negotiate Post-Quantum TLS 1.3 ML-KEM / RFC 10024 (default false).",
                    "default": False,
                },
                "min_cert_days": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 3650,
                    "description": "Minimum leaf TLS certificate days remaining (0 disables, default 0).",
                    "default": 0,
                },
                "fail_on_js_shell": {
                    "type": "boolean",
                    "description": "Fail hosts triggering a JS-shell warning (<80 visible words with >=5 <script> tags; default false).",
                    "default": False,
                },
            },
            "required": ["hosts"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "passed": {"type": "boolean"},
                        "policy": {"type": "object"},
                        "summary": {"type": "object"},
                        "hosts": {"type": "array", "items": {"type": "object"}},
                        "failures": {"type": "array", "items": {"type": "string"}},
                        "github_action_yaml": {"type": "string"},
                    },
                    "required": [
                        "passed",
                        "policy",
                        "summary",
                        "hosts",
                        "failures",
                        "github_action_yaml",
                    ],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
]
MCP_TOOL_NAMES = frozenset(t["name"] for t in MCP_TOOL_DEFINITIONS)


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mcp_jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _mcp_jsonrpc_error(
    req_id: Any, code: int, message: str, data: Any = None
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _coerce_bool(value: Any, *, default: bool, field: str) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise ValueError(f"`{field}` must be a boolean.")


def _coerce_int(
    value: Any, *, default: int | None, minimum: int, maximum: int, field: str
) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    if value < minimum or value > maximum:
        raise ValueError(f"`{field}` must be between {minimum} and {maximum}.")
    return value


def _is_markdown_negotiated(record: dict[str, Any]) -> bool:
    homepage = record.get("homepage") or {}
    ct = str(homepage.get("content_type") or "").lower()
    return "text/markdown" in ct


def _extract_blocked_bots(record: dict[str, Any]) -> list[str]:
    robots = record.get("robots_txt") or {}
    policy = robots.get("ai_crawler_policy") or {}
    return [bot for bot, status in policy.items() if status == "blocked"]


def _display_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    return auditor.score_to_grade(score)


def parse_host_list(raw_inputs: list[str] | str) -> list[str]:
    """Split whitespace-, comma-, or newline-separated host tokens and deduplicate."""
    if isinstance(raw_inputs, str):
        items = [raw_inputs]
    else:
        items = list(raw_inputs)
    hosts: list[str] = []
    seen: set[str] = set()
    for item in items:
        for token in re.split(r"[\s,]+", str(item).strip()):
            tok = token.strip()
            if not tok:
                continue
            key = tok.lower()
            if key not in seen:
                seen.add(key)
                hosts.append(tok)
    return hosts


def build_github_action_yaml(
    hosts: list[str],
    *,
    min_score: int = 70,
    require_llms_txt: bool = False,
    require_ai_bots_allowed: bool = False,
    max_blocked_bots: int | None = None,
    require_pqc_tls: bool = False,
    min_cert_days: int = 0,
    fail_on_js_shell: bool = False,
) -> str:
    """Generate a ready-to-paste R7lab/geo-radar@v1 GitHub Action snippet."""
    lines = [
        "- uses: R7lab/geo-radar@v1",
        "  with:",
        f'    hosts: "{" ".join(hosts)}"',
        f'    min-score: "{min_score}"',
    ]
    if require_llms_txt:
        lines.append('    require-llms-txt: "true"')
    if max_blocked_bots is not None:
        lines.append(f'    max-blocked-bots: "{max_blocked_bots}"')
    elif require_ai_bots_allowed:
        lines.append('    require-ai-bots-allowed: "true"')
    if require_pqc_tls:
        lines.append('    require-pqc-tls: "true"')
    if min_cert_days > 0:
        lines.append(f'    min-cert-days: "{min_cert_days}"')
    if fail_on_js_shell:
        lines.append('    fail-on-js-shell: "true"')
    return "\n".join(lines)


def _format_audit_payload(clean_host: str, record: dict[str, Any]) -> dict[str, Any]:
    """Enrich an auditor record with report/badge URLs and derived flags."""
    score = int(record.get("ai_readiness_score") or 0)
    grade = str(record.get("grade") or auditor.score_to_grade(score))
    blocked_bots = _extract_blocked_bots(record)
    host_slug = quote(clean_host, safe="")
    return {
        "host": clean_host,
        "final_url": str(record.get("final_url") or record.get("url") or f"https://{clean_host}"),
        "audited_at": str(record.get("audited_at") or utc_iso()),
        "report_url": f"{WEB_UI_URL}/site/{host_slug}",
        "badge_url": f"{WEB_UI_URL}/badge/{host_slug}.svg",
        "ai_readiness_score": score,
        "grade": grade,
        "display_grade": _display_grade(score),
        "score_breakdown": record.get("score_breakdown") or {},
        "has_llms_txt": bool(record.get("has_llms_txt")),
        "has_llms_full_txt": bool(record.get("has_llms_full_txt")),
        "markdown_negotiated": _is_markdown_negotiated(record),
        "ai_bots_allowed_count": int(record.get("ai_bots_allowed_count") or 0),
        "ai_bots_blocked_count": int(record.get("ai_bots_blocked_count") or 0),
        "blocked_bots": blocked_bots,
        "schema_types": list(record.get("schema_types") or []),
        "pqc_tls_ready": record.get("pqc_tls_ready"),
        "cert_days_remaining": record.get("cert_days_remaining"),
        "http_status": record.get("http_status"),
        "response_ms": record.get("response_ms"),
        "js_shell_warning": bool(record.get("js_shell_warning")),
        "homepage": record.get("homepage") or {},
        "structured_data": record.get("structured_data") or {},
        "llms_txt": record.get("llms_txt") or {},
        "llms_full_txt": record.get("llms_full_txt") or {},
        "robots_txt": record.get("robots_txt") or {},
        "security_tls": record.get("security_tls") or {},
        "recommendations": list(record.get("recommendations") or []),
        "errors": list(record.get("errors") or []),
    }


def evaluate_host_against_policy(
    clean_host: str,
    record: dict[str, Any],
    *,
    min_score: int = 70,
    require_llms_txt: bool = False,
    effective_max_blocked_bots: int = 10,
    require_pqc_tls: bool = False,
    min_cert_days: int = 0,
    fail_on_js_shell: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Evaluate a single audit record against CI policy rules."""
    score = int(record.get("ai_readiness_score") or 0)
    grade = _display_grade(score)
    has_llms = bool(record.get("has_llms_txt"))
    has_llms_full = bool(record.get("has_llms_full_txt"))
    allowed_bots = int(record.get("ai_bots_allowed_count") or 0)
    blocked_bots_cnt = int(record.get("ai_bots_blocked_count") or 0)
    blocked_bots = _extract_blocked_bots(record)
    pqc_ready = record.get("pqc_tls_ready")
    cert_days = record.get("cert_days_remaining")
    js_shell = bool(record.get("js_shell_warning"))
    http_status = record.get("http_status")
    schema_types = list(record.get("schema_types") or [])
    errors = list(record.get("errors") or [])

    failures: list[str] = []
    if http_status is None and errors:
        failures.append(f"{clean_host}: FETCH_ERROR ({errors[0]})")
    if min_score > 0 and score < min_score:
        failures.append(f"{clean_host}: SCORE_BELOW_MIN ({score}/100 < {min_score})")
    if require_llms_txt and not has_llms:
        reason = (record.get("llms_txt") or {}).get("rejection_reason") or "missing"
        failures.append(f"{clean_host}: MISSING_LLMS_TXT ({reason})")
    if blocked_bots_cnt > effective_max_blocked_bots:
        bot_list = ", ".join(blocked_bots) if blocked_bots else f"{blocked_bots_cnt} bots"
        failures.append(
            f"{clean_host}: AI_BOTS_BLOCKED ({blocked_bots_cnt} > {effective_max_blocked_bots}: {bot_list})"
        )
    if require_pqc_tls and pqc_ready is not True:
        posture = (record.get("security_tls") or {}).get("pqc_posture") or "UNKNOWN"
        failures.append(f"{clean_host}: PQC_TLS_MISSING (posture={posture})")
    if min_cert_days > 0:
        if cert_days is None:
            failures.append(f"{clean_host}: CERT_EXPIRY_UNKNOWN (min={min_cert_days}d)")
        elif float(cert_days) < float(min_cert_days):
            failures.append(f"{clean_host}: CERT_EXPIRING ({cert_days}d < {min_cert_days}d)")
    if fail_on_js_shell and js_shell:
        wc = (record.get("homepage") or {}).get("word_count", 0)
        scripts = (record.get("homepage") or {}).get("script_tags", 0)
        failures.append(f"{clean_host}: JS_SHELL_WARNING ({wc} words, {scripts} scripts)")

    row = {
        "host": clean_host,
        "passed": len(failures) == 0,
        "ai_readiness_score": score,
        "grade": grade,
        "http_status": http_status,
        "has_llms_txt": has_llms,
        "has_llms_full_txt": has_llms_full,
        "markdown_negotiated": _is_markdown_negotiated(record),
        "ai_bots_allowed_count": allowed_bots,
        "ai_bots_blocked_count": blocked_bots_cnt,
        "blocked_bots": blocked_bots,
        "schema_count": len(schema_types),
        "pqc_tls_ready": pqc_ready,
        "cert_days_remaining": cert_days,
        "js_shell_warning": js_shell,
        "report_url": f"{WEB_UI_URL}/site/{quote(clean_host, safe='')}",
        "failures": failures,
    }
    return row, failures


def render_ci_markdown(ci_result: dict[str, Any]) -> str:
    """Render a crisp GitHub Actions Step Summary Markdown report."""
    passed = bool(ci_result.get("passed"))
    policy = ci_result.get("policy") or {}
    summary = ci_result.get("summary") or {}
    rows = ci_result.get("hosts") or []
    failures = ci_result.get("failures") or []

    status_badge = "PASS" if passed else "FAIL"
    status_icon = "✅" if passed else "❌"
    policy_bits = [f"min-score={policy.get('min_score', 0)}"]
    if policy.get("require_llms_txt"):
        policy_bits.append("require-llms-txt=true")
    if policy.get("max_blocked_bots", 10) < 10:
        policy_bits.append(f"max-blocked-bots={policy['max_blocked_bots']}")
    if policy.get("require_pqc_tls"):
        policy_bits.append("require-pqc-tls=true")
    if policy.get("min_cert_days", 0) > 0:
        policy_bits.append(f"min-cert-days={policy['min_cert_days']}")
    if policy.get("fail_on_js_shell"):
        policy_bits.append("fail-on-js-shell=true")

    lines = [
        f"## {status_icon} GEO-Radar AI Search Readiness Gate — {status_badge}",
        "",
        (
            f"**Result:** `{summary.get('passed_hosts', 0)}/{summary.get('total_hosts', 0)}` hosts passed "
            f"(avg score `{summary.get('avg_score', 0.0)}/100`) · "
            f"**Policy:** `{', '.join(policy_bits)}`"
        ),
        "",
        "| Host | Score | `/llms.txt` | AI Bots Allowed | Schema.org | PQC TLS | Gate |",
        "|---|---:|:---:|:---:|---:|:---:|:---:|",
    ]
    for r in rows:
        llms_cell = "✅" if r.get("has_llms_txt") else "❌"
        if r.get("has_llms_full_txt"):
            llms_cell += " (+full)"
        bots_cell = f"{r.get('ai_bots_allowed_count', 0)}/10"
        if r.get("ai_bots_blocked_count", 0) > 0:
            bots_cell += f" ({r['ai_bots_blocked_count']} blocked)"
        pqc_val = r.get("pqc_tls_ready")
        pqc_cell = "✅ ML-KEM" if pqc_val is True else ("❌ Classical" if pqc_val is False else "—")
        gate_cell = "✅ PASS" if r.get("passed") else "❌ FAIL"
        lines.append(
            f"| `{r['host']}` | **{r['ai_readiness_score']}/100 ({r['grade']})** | "
            f"{llms_cell} | {bots_cell} | {r.get('schema_count', 0)} | {pqc_cell} | {gate_cell} |"
        )

    if failures:
        lines.extend(["", "### Policy Failures", ""])
        for fail in failures:
            lines.append(f"- `{fail}`")

    lines.extend(
        [
            "",
            f"_Powered by [R7Lab GEO-Radar]({GITHUB_REPO_URL}) · Live Dashboard: {WEB_UI_URL}_",
            "",
        ]
    )
    return "\n".join(lines)


class GeoRadarRuntime:
    """Core runtime backing CLI, CI gate, and local stdio MCP 2025-03-26 server."""

    def __init__(
        self,
        *,
        census_path: Path = DEFAULT_CENSUS_PATH,
        auditor_fn: Callable[..., dict[str, Any]] | None = None,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        allow_private: bool = False,
        timeout_seconds: float = 15.0,
        transport: str = "stdio",
    ) -> None:
        self.census_path = Path(census_path)
        self.resolver = resolver
        self.allow_private = allow_private
        self.timeout_seconds = float(timeout_seconds)
        self.transport = transport
        self._auditor_fn = auditor_fn
        self._census_data: dict[str, Any] = self._load_census()

    def _load_census(self) -> dict[str, Any]:
        if not self.census_path.is_file():
            return {"census_name": None, "captured_at": None, "summary": {}, "results": []}
        try:
            data = json.loads(self.census_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"census_name": None, "captured_at": None, "summary": {}, "results": []}

    def _run_single_audit(
        self,
        raw_host: str,
        *,
        include_pqc_tls: bool = True,
    ) -> tuple[str, dict[str, Any]]:
        clean_host = auditor.validate_target_hostname(
            raw_host,
            allow_private=self.allow_private,
            resolver=self.resolver,
        )
        if self._auditor_fn is not None:
            rec = self._auditor_fn(
                clean_host,
                include_pqc_tls=include_pqc_tls,
                timeout_seconds=self.timeout_seconds,
            )
            return clean_host, rec

        rec = asyncio.run(
            auditor.audit_host_async(
                raw_host,
                include_pqc_tls=include_pqc_tls,
                timeout_seconds=self.timeout_seconds,
                allow_private=self.allow_private,
                resolver=self.resolver,
            )
        )
        return clean_host, rec

    def _run_batch_audits(
        self,
        raw_hosts: list[str],
        *,
        include_pqc_tls: bool = True,
        concurrency: int = 5,
    ) -> list[tuple[str, dict[str, Any]]]:
        validated: list[tuple[str, str]] = []
        seen: set[str] = set()
        for raw in raw_hosts:
            clean = auditor.validate_target_hostname(
                raw,
                allow_private=self.allow_private,
                resolver=self.resolver,
            )
            if clean not in seen:
                seen.add(clean)
                target_url = (
                    raw.strip()
                    if re.match(r"^https?://", raw.strip(), re.IGNORECASE)
                    else f"https://{clean}"
                )
                validated.append((clean, target_url))

        if self._auditor_fn is not None:
            return [
                (
                    clean,
                    self._auditor_fn(
                        clean,
                        include_pqc_tls=include_pqc_tls,
                        timeout_seconds=self.timeout_seconds,
                    ),
                )
                for clean, _ in validated
            ]

        records = asyncio.run(
            auditor.audit_urls(
                urls=[url for _, url in validated],
                include_pqc_tls=include_pqc_tls,
                concurrency=min(max(1, concurrency), max(1, len(validated))),
                timeout_seconds=self.timeout_seconds,
                allow_private=self.allow_private,
                resolver=self.resolver,
            )
        )
        return [(clean, rec) for (clean, _), rec in zip(validated, records)]

    def audit_site(
        self,
        raw_host: str,
        *,
        include_pqc_tls: bool = True,
    ) -> dict[str, Any]:
        clean_host, rec = self._run_single_audit(
            raw_host, include_pqc_tls=include_pqc_tls
        )
        return _format_audit_payload(clean_host, rec)

    def query_census(
        self,
        *,
        flt: str = "all",
        host: str | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
    ) -> dict[str, Any]:
        flt_clean = flt.strip().lower()
        if flt_clean not in MCP_CENSUS_FILTERS:
            raise ValueError(
                f"`filter` must be one of: {', '.join(sorted(MCP_CENSUS_FILTERS))}."
            )
        host_clean = host.strip().lower() if host else ""
        if len(host_clean) > 255:
            raise ValueError("`host` must be <= 255 characters.")
        if min_score is not None and max_score is not None and min_score > max_score:
            raise ValueError("`min_score` cannot exceed `max_score`.")

        results = self._census_data.get("results") or []
        md_hosts: list[str] = []
        matched: list[dict[str, Any]] = []

        for r in results:
            h = str(r.get("requested_host") or r.get("domain") or "").lower()
            score = int(r.get("ai_readiness_score") or 0)
            has_llms = bool(r.get("has_llms_txt"))
            has_llms_full = bool(r.get("has_llms_full_txt"))
            blocked_cnt = int(r.get("ai_bots_blocked_count") or 0)
            allowed_cnt = int(r.get("ai_bots_allowed_count") or 0)
            blocked_bots = _extract_blocked_bots(r)
            pqc_ready = r.get("pqc_tls_ready")
            md_neg = _is_markdown_negotiated(r)
            if md_neg:
                md_hosts.append(h)

            if host_clean and host_clean not in h:
                continue
            if min_score is not None and score < min_score:
                continue
            if max_score is not None and score > max_score:
                continue
            if flt_clean == "top" and score < 90:
                continue
            if flt_clean == "holdout" and score >= 70:
                continue
            if flt_clean == "missing_llms" and has_llms:
                continue
            if flt_clean == "blocking_ai" and blocked_cnt == 0:
                continue
            if flt_clean == "markdown_negotiated" and not md_neg:
                continue
            if flt_clean == "no_pqc" and pqc_ready is True:
                continue

            matched.append(
                {
                    "host": h,
                    "score": score,
                    "grade": _display_grade(score),
                    "http_status": r.get("http_status"),
                    "has_llms_txt": has_llms,
                    "has_llms_full_txt": has_llms_full,
                    "markdown_negotiated": md_neg,
                    "ai_bots_allowed_count": allowed_cnt,
                    "ai_bots_blocked_count": blocked_cnt,
                    "blocked_bots": blocked_bots,
                    "schema_count": len(r.get("schema_types") or []),
                    "pqc_tls_ready": pqc_ready,
                    "js_shell_warning": bool(r.get("js_shell_warning")),
                    "report_url": f"{WEB_UI_URL}/site/{quote(h, safe='')}",
                }
            )

        raw_summary = dict(self._census_data.get("summary") or {})
        total_domains = int(raw_summary.get("total_domains") or len(results))
        raw_summary["markdown_negotiated_count"] = len(md_hosts)
        raw_summary["markdown_negotiated_pct"] = (
            round(len(md_hosts) / total_domains * 100.0, 1) if total_domains else 0.0
        )
        raw_summary["markdown_negotiated_hosts"] = md_hosts

        return {
            "census_name": self._census_data.get("census_name"),
            "captured_at": self._census_data.get("captured_at"),
            "filter": flt_clean,
            "host": host_clean or None,
            "min_score": min_score,
            "max_score": max_score,
            "summary": raw_summary,
            "matched_count": len(matched),
            "domains": matched,
        }

    def evaluate_ci_policy(
        self,
        hosts: list[str],
        *,
        min_score: int = 70,
        require_llms_txt: bool = False,
        require_ai_bots_allowed: bool = False,
        max_blocked_bots: int | None = None,
        require_pqc_tls: bool = False,
        min_cert_days: int = 0,
        fail_on_js_shell: bool = False,
        max_hosts: int | None = None,
        concurrency: int = 5,
    ) -> dict[str, Any]:
        if not hosts:
            raise ValueError("`hosts` must contain at least one hostname.")
        if max_hosts is not None and len(hosts) > max_hosts:
            raise ValueError(f"`hosts` accepts at most {max_hosts} hostnames.")

        if max_blocked_bots is not None:
            effective_max_blocked = max_blocked_bots
        elif require_ai_bots_allowed:
            effective_max_blocked = 0
        else:
            effective_max_blocked = len(auditor.AI_CRAWLERS)

        audited_pairs = self._run_batch_audits(
            hosts,
            include_pqc_tls=True,
            concurrency=concurrency,
        )

        host_rows: list[dict[str, Any]] = []
        all_failures: list[str] = []
        scores: list[int] = []

        for clean_host, rec in audited_pairs:
            row, host_failures = evaluate_host_against_policy(
                clean_host,
                rec,
                min_score=min_score,
                require_llms_txt=require_llms_txt,
                effective_max_blocked_bots=effective_max_blocked,
                require_pqc_tls=require_pqc_tls,
                min_cert_days=min_cert_days,
                fail_on_js_shell=fail_on_js_shell,
            )
            host_rows.append(row)
            all_failures.extend(host_failures)
            scores.append(row["ai_readiness_score"])

        passed_hosts = sum(1 for r in host_rows if r["passed"])
        clean_hosts = [r["host"] for r in host_rows]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0

        ci_yaml = build_github_action_yaml(
            clean_hosts,
            min_score=min_score,
            require_llms_txt=require_llms_txt,
            require_ai_bots_allowed=require_ai_bots_allowed,
            max_blocked_bots=max_blocked_bots,
            require_pqc_tls=require_pqc_tls,
            min_cert_days=min_cert_days,
            fail_on_js_shell=fail_on_js_shell,
        )

        return {
            "passed": len(all_failures) == 0,
            "policy": {
                "min_score": min_score,
                "require_llms_txt": require_llms_txt,
                "require_ai_bots_allowed": require_ai_bots_allowed,
                "max_blocked_bots": effective_max_blocked,
                "require_pqc_tls": require_pqc_tls,
                "min_cert_days": min_cert_days,
                "fail_on_js_shell": fail_on_js_shell,
            },
            "summary": {
                "total_hosts": len(host_rows),
                "passed_hosts": passed_hosts,
                "failed_hosts": len(host_rows) - passed_hosts,
                "avg_score": avg_score,
            },
            "hosts": host_rows,
            "failures": all_failures,
            "github_action_yaml": ci_yaml,
        }

    def exec_mcp_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "audit_site_geo_aeo":
            raw_host = arguments.get("host")
            if not isinstance(raw_host, str) or not raw_host.strip():
                raise ValueError("`host` is required and must be a domain name or URL.")
            include_pqc_tls = _coerce_bool(
                arguments.get("include_pqc_tls"),
                default=True,
                field="include_pqc_tls",
            )
            return self.audit_site(raw_host, include_pqc_tls=include_pqc_tls)

        if tool_name == "get_top50_geo_census":
            raw_filter = arguments.get("filter")
            flt = "all" if raw_filter is None else str(raw_filter).strip().lower()
            raw_host = arguments.get("host")
            if raw_host is not None and not isinstance(raw_host, str):
                raise ValueError("`host` must be a string.")
            min_score = _coerce_int(
                arguments.get("min_score"),
                default=None,
                minimum=0,
                maximum=100,
                field="min_score",
            )
            max_score = _coerce_int(
                arguments.get("max_score"),
                default=None,
                minimum=0,
                maximum=100,
                field="max_score",
            )
            return self.query_census(
                flt=flt,
                host=raw_host,
                min_score=min_score,
                max_score=max_score,
            )

        if tool_name == "evaluate_geo_ci_policy":
            raw_hosts = arguments.get("hosts")
            if not isinstance(raw_hosts, list) or not raw_hosts:
                raise ValueError("`hosts` must be a non-empty list of 1-10 hostnames.")
            if any(not isinstance(h, str) or not h.strip() for h in raw_hosts):
                raise ValueError("Every item in `hosts` must be a non-empty string.")
            if len(raw_hosts) > MCP_CI_MAX_HOSTS:
                raise ValueError(f"`hosts` accepts at most {MCP_CI_MAX_HOSTS} hostnames.")
            min_score = _coerce_int(
                arguments.get("min_score"),
                default=70,
                minimum=0,
                maximum=100,
                field="min_score",
            )
            assert min_score is not None
            require_llms_txt = _coerce_bool(
                arguments.get("require_llms_txt"),
                default=False,
                field="require_llms_txt",
            )
            require_ai_bots_allowed = _coerce_bool(
                arguments.get("require_ai_bots_allowed"),
                default=False,
                field="require_ai_bots_allowed",
            )
            max_blocked_bots = _coerce_int(
                arguments.get("max_blocked_bots"),
                default=None,
                minimum=0,
                maximum=10,
                field="max_blocked_bots",
            )
            require_pqc_tls = _coerce_bool(
                arguments.get("require_pqc_tls"),
                default=False,
                field="require_pqc_tls",
            )
            min_cert_days = _coerce_int(
                arguments.get("min_cert_days"),
                default=0,
                minimum=0,
                maximum=3650,
                field="min_cert_days",
            )
            assert min_cert_days is not None
            fail_on_js_shell = _coerce_bool(
                arguments.get("fail_on_js_shell"),
                default=False,
                field="fail_on_js_shell",
            )
            return self.evaluate_ci_policy(
                hosts=raw_hosts,
                min_score=min_score,
                require_llms_txt=require_llms_txt,
                require_ai_bots_allowed=require_ai_bots_allowed,
                max_blocked_bots=max_blocked_bots,
                require_pqc_tls=require_pqc_tls,
                min_cert_days=min_cert_days,
                fail_on_js_shell=fail_on_js_shell,
                max_hosts=MCP_CI_MAX_HOSTS,
            )

        raise KeyError(f"Unknown tool: {tool_name}")

    def handle_mcp_rpc_message(self, msg: Any) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP 2025-03-26 message. Returns None for notifications."""
        if not isinstance(msg, dict):
            return _mcp_jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = msg.get("id")
        has_id = "id" in msg and req_id is not None
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32600,
                "Invalid Request: missing jsonrpc='2.0' or method.",
            )

        method = msg["method"].strip()
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32602,
                "Invalid params: expected JSON object.",
            )

        if method == "notifications/initialized" or (
            method.startswith("notifications/") and not has_id
        ):
            return None

        if method == "initialize":
            mode_note = (
                " (private/internal VPC targets enabled via --allow-private)"
                if self.allow_private
                else " (public targets only; pass --allow-private for internal VPC origins)"
            )
            instructions = (
                f"GEO-Radar Local Stdio MCP Server{mode_note}: AI Search Readiness (GEO/AEO), "
                "/llms.txt compliance, 10-bot AI crawler matrix, Schema.org JSON-LD & Post-Quantum "
                "TLS 1.3 auditing. Tools: audit_site_geo_aeo, get_top50_geo_census, "
                f"evaluate_geo_ci_policy. Web UI: {WEB_UI_URL} | Remote MCP: {REMOTE_MCP_URL} | "
                f"Repo: {GITHUB_REPO_URL}"
            )
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION,
                    },
                    "instructions": instructions,
                },
            )

        if method == "ping":
            return _mcp_jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _mcp_jsonrpc_result(req_id, {"tools": MCP_TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `name` must be a non-empty string."
                )
            tool_name = tool_name.strip()
            if tool_name not in MCP_TOOL_NAMES:
                return _mcp_jsonrpc_error(
                    req_id, -32602, f"Unknown tool: {tool_name!r}"
                )
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `arguments` must be a JSON object."
                )

            t0 = time.monotonic()
            try:
                data = self.exec_mcp_tool(tool_name, arguments)
            except ValueError as exc:
                err_payload = {
                    "error": "invalid_arguments",
                    "tool": tool_name,
                    "message": str(exc),
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                err_payload = {
                    "error": "tool_execution_error",
                    "tool": tool_name,
                    "message": f"{type(exc).__name__}: {exc}",
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )

            elapsed_ms = int(round((time.monotonic() - t0) * 1000))
            meta_footer = {
                "server": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
                "tool": tool_name,
                "elapsed_ms": elapsed_ms,
                "web_ui": WEB_UI_URL,
                "github": GITHUB_REPO_URL,
                "transport": self.transport,
            }
            envelope = {
                "tool": tool_name,
                "data": data,
                "_meta": meta_footer,
            }
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(envelope, ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": envelope,
                    "isError": False,
                    "_meta": meta_footer,
                },
            )

        return _mcp_jsonrpc_error(
            req_id if has_id else None, -32601, f"Method not found: {method}"
        )


def run_stdio_mcp(
    stdin: Any = None,
    stdout: Any = None,
    *,
    census_path: Path = DEFAULT_CENSUS_PATH,
    auditor_fn: Callable[..., dict[str, Any]] | None = None,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    allow_private: bool = False,
    timeout_seconds: float = 15.0,
) -> int:
    """Run GEO-Radar as an MCP 2025-03-26 NDJSON stdio server.

    Reads one JSON-RPC 2.0 message (or batch) per line from `stdin` and writes
    one compact JSON line per response to `stdout`. Notifications emit no output.
    """
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    runtime = GeoRadarRuntime(
        census_path=census_path,
        auditor_fn=auditor_fn,
        resolver=resolver,
        allow_private=allow_private,
        timeout_seconds=timeout_seconds,
        transport="stdio",
    )

    def _emit(obj: Any) -> None:
        out_stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out_stream.flush()

    try:
        for raw_line in in_stream:
            if isinstance(raw_line, bytes):
                line = raw_line.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw_line).strip()
            if not line:
                continue

            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit(_mcp_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            if isinstance(payload, list):
                if not payload:
                    _emit(_mcp_jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    continue
                if len(payload) > MCP_MAX_BATCH_SIZE:
                    _emit(
                        _mcp_jsonrpc_error(
                            None,
                            -32600,
                            f"Invalid Request: batch exceeds {MCP_MAX_BATCH_SIZE} messages.",
                        )
                    )
                    continue
                responses: list[dict[str, Any]] = []
                for item in payload:
                    resp_obj = runtime.handle_mcp_rpc_message(item)
                    if resp_obj is not None:
                        responses.append(resp_obj)
                if responses:
                    _emit(responses)
                continue

            resp_obj = runtime.handle_mcp_rpc_message(payload)
            if resp_obj is not None:
                _emit(resp_obj)
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="geo-radar",
        description=(
            "AI Search Readiness (GEO/AEO), /llms.txt, 10-bot AI crawler & "
            "Post-Quantum TLS 1.3 auditor — CLI, CI Gate & MCP 2025-03-26 Stdio Server."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Optional mode ('audit', 'ci-gate', 'census') followed by domains/URLs to audit.",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run as an MCP 2025-03-26 NDJSON stdio server.",
    )
    parser.add_argument(
        "--hosts",
        action="append",
        default=[],
        help="CI Gate mode: whitespace-, comma-, or newline-separated hostnames/URLs.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=70,
        help="CI Gate: minimum AI Readiness score (0-100, 0 disables, default: 70).",
    )
    parser.add_argument(
        "--require-llms-txt",
        action="store_true",
        help="CI Gate: fail if any target host lacks a valid plain/Markdown /llms.txt.",
    )
    parser.add_argument(
        "--require-ai-bots-allowed",
        action="store_true",
        help="CI Gate: fail if any target host blocks any of the 10 tracked AI crawlers.",
    )
    parser.add_argument(
        "--max-blocked-bots",
        type=int,
        default=None,
        help="CI Gate: explicit max blocked AI crawlers (0-10; overrides --require-ai-bots-allowed).",
    )
    parser.add_argument(
        "--require-pqc-tls",
        action="store_true",
        help="CI Gate: fail if any target host does not negotiate Post-Quantum TLS 1.3 ML-KEM.",
    )
    parser.add_argument(
        "--min-cert-days",
        type=int,
        default=0,
        help="CI Gate: minimum leaf TLS certificate days remaining (0 disables, default: 0).",
    )
    parser.add_argument(
        "--fail-on-js-shell",
        action="store_true",
        help="CI Gate: fail if any host triggers a JS-shell warning.",
    )
    parser.add_argument(
        "--github-summary",
        action="store_true",
        help="CI Gate: append Markdown summary to $GITHUB_STEP_SUMMARY when set.",
    )
    parser.add_argument(
        "--filter",
        dest="census_filter",
        default="all",
        help="Census mode filter: all, top, holdout, missing_llms, blocking_ai, markdown_negotiated, no_pqc.",
    )
    parser.add_argument(
        "--host",
        dest="census_host",
        default=None,
        help="Census mode: optional case-insensitive domain substring filter.",
    )
    parser.add_argument(
        "--max-score",
        type=int,
        default=None,
        help="Census mode: optional inclusive maximum score filter.",
    )
    parser.add_argument(
        "--no-pqc-tls",
        action="store_true",
        help="Audit mode: skip TLS 1.3 Post-Quantum ML-KEM & leaf certificate probing.",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/RFC1918/internal VPC hostnames and IPs for local auditing.",
    )
    parser.add_argument(
        "--census-path",
        type=Path,
        default=DEFAULT_CENSUS_PATH,
        help="Path to Top-50 GEO census JSON file.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Max concurrent audits (1-20, default: 5).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request HTTP/TLS timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON output in CI gate mode instead of Markdown summary.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit single-line compact JSON.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    auditor_fn: Callable[..., dict[str, Any]] | None = None,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    if args.stdio:
        return run_stdio_mcp(
            census_path=args.census_path,
            auditor_fn=auditor_fn,
            resolver=resolver,
            allow_private=args.allow_private,
            timeout_seconds=args.timeout,
        )

    runtime = GeoRadarRuntime(
        census_path=args.census_path,
        auditor_fn=auditor_fn,
        resolver=resolver,
        allow_private=args.allow_private,
        timeout_seconds=args.timeout,
        transport="cli",
    )

    targets = list(args.targets or [])
    mode = ""
    if targets and targets[0] in {"audit", "ci-gate", "census"}:
        mode = targets.pop(0)

    # 1. Census query mode
    if mode == "census":
        try:
            min_sc = args.min_score if ("--min-score" in (argv if argv is not None else sys.argv[1:])) else None
            payload = runtime.query_census(
                flt=args.census_filter,
                host=args.census_host,
                min_score=min_sc,
                max_score=args.max_score,
            )
        except ValueError as exc:
            err.write(f"Error: {exc}\n")
            return 2
        indent = None if args.compact else 2
        out.write(json.dumps(payload, indent=indent, ensure_ascii=False) + "\n")
        return 0

    # 2. CI Gate mode (--hosts or `ci-gate`)
    if mode == "ci-gate" or args.hosts:
        ci_hosts = parse_host_list(args.hosts + targets)
        if not ci_hosts:
            err.write("Error: CI gate requires at least one hostname via --hosts.\n")
            return 2
        if args.min_score < 0 or args.min_score > 100:
            err.write("Error: --min-score must be between 0 and 100.\n")
            return 2
        if args.max_blocked_bots is not None and (
            args.max_blocked_bots < 0 or args.max_blocked_bots > 10
        ):
            err.write("Error: --max-blocked-bots must be between 0 and 10.\n")
            return 2
        if args.min_cert_days < 0:
            err.write("Error: --min-cert-days must be >= 0.\n")
            return 2

        try:
            ci_result = runtime.evaluate_ci_policy(
                hosts=ci_hosts,
                min_score=args.min_score,
                require_llms_txt=args.require_llms_txt,
                require_ai_bots_allowed=args.require_ai_bots_allowed,
                max_blocked_bots=args.max_blocked_bots,
                require_pqc_tls=args.require_pqc_tls,
                min_cert_days=args.min_cert_days,
                fail_on_js_shell=args.fail_on_js_shell,
                concurrency=args.concurrency,
            )
        except ValueError as exc:
            err.write(f"Error: {exc}\n")
            return 2

        summary_md = render_ci_markdown(ci_result)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_path and (args.github_summary or True):
            try:
                with open(summary_path, "a", encoding="utf-8") as fh:
                    fh.write(summary_md + "\n")
            except OSError as exc:
                err.write(f"Warning: failed writing GITHUB_STEP_SUMMARY: {exc}\n")

        if args.json_output:
            indent = None if args.compact else 2
            out.write(json.dumps(ci_result, indent=indent, ensure_ascii=False) + "\n")
        else:
            out.write(summary_md + "\n")

        return 0 if ci_result["passed"] else 1

    # 3. Single or multi-host direct audit mode
    audit_targets = parse_host_list(targets)
    if not audit_targets:
        parser.print_help(err)
        return 2

    try:
        if len(audit_targets) == 1:
            payload: Any = runtime.audit_site(
                audit_targets[0],
                include_pqc_tls=not args.no_pqc_tls,
            )
        else:
            pairs = runtime._run_batch_audits(
                audit_targets,
                include_pqc_tls=not args.no_pqc_tls,
                concurrency=args.concurrency,
            )
            payload = [_format_audit_payload(h, rec) for h, rec in pairs]
    except ValueError as exc:
        err.write(f"Error: {exc}\n")
        return 2

    indent = None if args.compact else 2
    out.write(json.dumps(payload, indent=indent, ensure_ascii=False) + "\n")
    return 0


def main_stdio(argv: list[str] | None = None) -> int:
    """Entrypoint for `geo-radar-mcp` console script."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--stdio" not in raw_args:
        raw_args = ["--stdio", *raw_args]
    return main(raw_args)


if __name__ == "__main__":
    sys.exit(main())
