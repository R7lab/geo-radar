# GEO-Radar

[![MIT License](https://img.shields.io/badge/license-MIT-emerald.svg)](LICENSE)
[![Live Dashboard](https://img.shields.io/badge/live-r7ai.xyz%2Fgeo-10b981)](https://r7ai.xyz/geo)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-0ea5e9)](https://r7ai.xyz/geo/api/mcp)
[![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-334155)](https://github.com/R7lab/geo-radar/pkgs/container/geo-radar)

[![Glama MCP Server](https://glama.ai/mcp/servers/R7lab/geo-radar/badges/score.svg)](https://glama.ai/mcp/servers/R7lab/geo-radar)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-geo-radar-5bb5dd97/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-geo-radar-5bb5dd97)

**AI Search Readiness (GEO/AEO), `/llms.txt` compliance, 10-bot AI crawler matrix, Schema.org JSON-LD & Post-Quantum TLS 1.3 (`ML-KEM`) auditor — pure Python (`httpx` + `beautifulsoup4`), zero browser, CLI, GitHub Action & MCP Server.**

- **Live Web Dashboard & 100-Brand Census**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo) *(expanded **100-brand live GEO census** & SVG status badges)*
- **Remote Streamable-HTTP MCP**: `https://r7ai.xyz/geo/api/mcp` *(Official MCP Registry: `io.github.R7lab/geo-radar`)*
- **Docker Stdio MCP**: `docker run -i --rm ghcr.io/r7lab/geo-radar:latest`
- **GitHub Action CI Gate**: `R7lab/geo-radar@v1`
- **Pay-Per-Call x402 v2 REST (`$0.01` Base/Polygon USDC)**: `POST https://r7ai.xyz/mcp/v1/geo-audit` ([x402scan listing](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902))
- **LIVE Apify Store Actor (PPE, `$1.50/1K` domains)**: [apify.com/r7lab/geo-aeo-llms-auditor](https://apify.com/r7lab/geo-aeo-llms-auditor) · 1-Click Tasks: [`llms-txt-ai-crawler-validator`](https://apify.com/r7lab/geo-aeo-llms-auditor/llms-txt-ai-crawler-validator) · [`chatgpt-perplexity-geo-auditor`](https://apify.com/r7lab/geo-aeo-llms-auditor/chatgpt-perplexity-geo-auditor) · [`schema-jsonld-seo-bulk-checker`](https://apify.com/r7lab/geo-aeo-llms-auditor/schema-jsonld-seo-bulk-checker)

---

## Empirical 50-Company AI Search Readiness Census (`2026-12-25`)

We audited 50 major AI, cloud, developer-infra, and consumer tech homepages in **9.19 seconds** using pure-Python async HTTP + RFC 8446 §4.2.8 empty-`key_share` TLS 1.3 probing ([`data/geo_top50_census_latest.json`](data/geo_top50_census_latest.json)). For the expanded **100-brand live GEO census** and real-time domain scoring, see [https://r7ai.xyz/geo](https://r7ai.xyz/geo):

| Metric | Empirical Result | Notable Findings |
|---|---:|---|
| **Valid `/llms.txt`** (HTML soft-404 rejected) | **`74%` (`37 / 50`)** | `30%` (`15/50`) also publish `/llms-full.txt`; `openai.com` (`60/100 D`) & `anthropic.com` (`73/100 C`) still lack `/llms.txt` at apex |
| **Raw `text/markdown` on `/`** | **`12%` (`6 / 50`)** | `neon.com`, `resend.com`, `sentry.io`, `elevenlabs.io`, `fireworks.ai`, `netlify.com` content-negotiate raw Markdown on `Accept: text/markdown` (`0` `<script>` tags, `95–99%` text ratio) |
| **10-Bot AI Crawler Openness** | **`94%` (`47 / 50`)** allow GPT/Claude/Perplexity | **`spotify.com`** (`47/100 F`) blocks **`7 / 10`** AI bots (`GPTBot`, `ClaudeBot`, `anthropic-ai`, `Google-Extended`, `CCBot`, `Applebot-Extended`, `Bytespider`); `figma.com` blocks `5/10`; `netflix.com` blocks `4/10` |
| **Schema.org JSON-LD** | **`60%` (`30 / 50`)** | Entity grounding via `Organization`, `WebSite`, `FAQPage`, `Product`, `SoftwareApplication` |
| **Post-Quantum TLS 1.3 (`ML-KEM`)** | **`96%` (`48 / 50`)** | Only `github.com` (`82/100 B`) and `netflix.com` (`45/100 F`) remain classical-only in the GEO 50 |
| **Composite Score (0–100)** | **Avg `80.7` · Median `89.5`** | Perfect `100/100 A+`: `pqc.r7ai.xyz`, `qdrant.tech`; `99/100`: `deepmind.google`, `supabase.com` |

### Selected Benchmarks

| Domain | Score | Grade | `/llms.txt` | Blocked AI Bots | PQC TLS 1.3 |
|---|---:|:---:|:---:|:---:|:---:|
| `pqc.r7ai.xyz` | **100** | `A+` | Yes (+full) | `0 / 10` | Yes |
| `qdrant.tech` | **100** | `A+` | Yes (+full) | `0 / 10` | Yes |
| `deepmind.google` | **99** | `A+` | Yes (+full) | `0 / 10` | Yes |
| `supabase.com` | **99** | `A+` | Yes (+full) | `0 / 10` | Yes |
| `cloudflare.com` | **96** | `A+` | Yes (+full) | `0 / 10` | Yes |
| `stripe.com` | **94** | `A` | Yes | `0 / 10` | Yes |
| `github.com` | **82** | `B` | Yes (+full) | `1 / 10` (`Bytespider`) | No |
| `anthropic.com` | **73** | `C` | No | `0 / 10` | Yes |
| `openai.com` | **60** | `D` | No | `0 / 10` | Yes |
| `spotify.com` | **47** | `F` | No | **`7 / 10`** | Yes |

---

## Live Status Badge

[![AI Ready | cloudflare.com](https://r7ai.xyz/geo/badge/cloudflare.com.svg)](https://r7ai.xyz/geo/site/cloudflare.com)
[![AI Ready | openai.com](https://r7ai.xyz/geo/badge/openai.com.svg)](https://r7ai.xyz/geo/site/openai.com)
[![AI Ready | spotify.com](https://r7ai.xyz/geo/badge/spotify.com.svg)](https://r7ai.xyz/geo/site/spotify.com)

```markdown
[![AI Search Readiness](https://r7ai.xyz/geo/badge/yourdomain.com.svg)](https://r7ai.xyz/geo/site/yourdomain.com)
```

---

## Connect via MCP (Claude Code / Claude Desktop / Cursor)

GEO-Radar implements **MCP `2025-03-26`** with full `annotations`, `outputSchema`, and `structuredContent` across both **Remote Streamable-HTTP** and **Local Docker / Python Stdio** transports.

### Option A — Remote Zero-Key MCP (`https://r7ai.xyz/geo/api/mcp`)

```json
{
  "mcpServers": {
    "geo-radar": {
      "url": "https://r7ai.xyz/geo/api/mcp",
      "transport": "streamable-http"
    }
  }
}
```

### Option B — Local Multi-Arch Docker Stdio (`ghcr.io/r7lab/geo-radar:latest`)

Runs as non-root (`10001:10001`) on `linux/amd64` and `linux/arm64` with strict public-IP SSRF protection enabled by default. Pass `--allow-private` **only in local stdio mode** to audit staging/internal VPC hosts:

```bash
docker run -i --rm ghcr.io/r7lab/geo-radar:latest
# Internal / staging VPC origins:
docker run -i --rm ghcr.io/r7lab/geo-radar:latest --allow-private
```

Claude Desktop / Cursor MCP config:

```json
{
  "mcpServers": {
    "geo-radar-local": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/geo-radar:latest"]
    }
  }
}
```

### Try Online on Glama

View the GEO-Radar MCP server listing on [Glama (`R7lab/geo-radar`)](https://glama.ai/mcp/servers/R7lab/geo-radar) to:
- Browse all 3 MCP tools, schemas, and the live quality score badge.
- Test the server online before installing using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

### MCP Tools

1. **`audit_site_geo_aeo`** — Live 5-pillar GEO/AEO audit (`/llms.txt`, 10-bot AI crawler matrix, Schema.org JSON-LD + OpenGraph + canonical, HTML/RAG extractability + `Accept: text/markdown` + JS-shell warning, HTTPS/HSTS + Post-Quantum TLS 1.3 ML-KEM + cert expiry).
2. **`get_top50_geo_census`** — Zero-network lookup against the bundled 50-company census with filters (`all`, `top`, `holdout`, `missing_llms`, `blocking_ai`, `markdown_negotiated`, `no_pqc`), `host` substring, and `min_score` / `max_score`.
3. **`evaluate_geo_ci_policy`** — Concurrent 1–10 host CI policy evaluation (`min_score`, `require_llms_txt`, `require_ai_bots_allowed`, `max_blocked_bots`, `require_pqc_tls`, `min_cert_days`, `fail_on_js_shell`) returning a pass/fail verdict and copy-paste `R7lab/geo-radar@v1` YAML.

---

## CI/CD Regression Gate (GitHub Action)

Prevent accidental `/llms.txt` regressions, unintended `robots.txt` AI crawler blocks, JS-shell drops, or TLS regressions on every deploy or weekly schedule:

```yaml
- uses: R7lab/geo-radar@v1
  with:
    hosts: "yourdomain.com docs.yourdomain.com"
    min-score: "70"
    require-llms-txt: "true"
    require-ai-bots-allowed: "true"
    require-pqc-tls: "false"
```

Writes a formatted Markdown summary table directly to `$GITHUB_STEP_SUMMARY` and exits non-zero on any policy failure.

---

## CLI Usage

```bash
pip install -r requirements.txt
# Or install console entrypoints (`geo-radar` and `geo-radar-mcp`):
pip install .

# Audit one or more domains (strict SSRF guard enabled by default)
python3 geo_radar.py openai.com stripe.com

# Run CI gate with Markdown summary & non-zero exit code on failure
python3 geo_radar.py --hosts "cloudflare.com stripe.com" \
  --min-score 70 --require-llms-txt --require-ai-bots-allowed

# Query the bundled 50-company census offline
python3 geo_radar.py census --filter markdown_negotiated
python3 geo_radar.py census --filter blocking_ai

# Run local MCP 2025-03-26 stdio server
python3 geo_radar.py --stdio
```

## Bulk & Pay-Per-Call APIs

- **LIVE Apify Store Actor (256MB pure-Python PPE, `$1.50/1K` domains)**: [https://apify.com/r7lab/geo-aeo-llms-auditor](https://apify.com/r7lab/geo-aeo-llms-auditor)
  - **1-Click Public Apify Tasks**: [`llms-txt-ai-crawler-validator`](https://apify.com/r7lab/geo-aeo-llms-auditor/llms-txt-ai-crawler-validator) · [`chatgpt-perplexity-geo-auditor`](https://apify.com/r7lab/geo-aeo-llms-auditor/chatgpt-perplexity-geo-auditor) · [`schema-jsonld-seo-bulk-checker`](https://apify.com/r7lab/geo-aeo-llms-auditor/schema-jsonld-seo-bulk-checker)
- **x402 v2 Micropayment REST (`$0.01` Base/Polygon USDC, zero signup)**: `POST https://r7ai.xyz/mcp/v1/geo-audit` ([x402scan listing](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902))
- **Live 100-Brand GEO Census & Status Badges**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo)

## Scoring Rubric (0–100)

- **`/llms.txt` & `/llms-full.txt` (`25 pts`)**: Valid plain/Markdown `/llms.txt` rejecting HTML soft-404s (`12`), `# H1` (`3`), `> blockquote` summary (`3`), curated Markdown links (`4`), plus `/llms-full.txt` (`3`).
- **AI Crawler Policy (`20 pts`)**: RFC 9309 `/robots.txt` evaluation across 10 major AI crawlers (`18`) + `Sitemap` directive (`2`).
- **Structured Data (`20 pts`)**: Schema.org JSON-LD `@type` grounding (`10`), `<link rel="canonical">` (`4`), OpenGraph (`4`), Twitter Card (`2`).
- **Content & RAG Extractability (`20 pts`)**: HTTP 200 (`4`), `<title>` (`3`), meta description (`3`), single `<h1>` (`3`), `<h2>` hierarchy (`2`), non-JS static word volume (`3`), text-to-HTML ratio (`2`).
- **HTTPS, HSTS & Post-Quantum TLS (`15 pts`)**: HTTPS (`4`), TLS 1.3 (`2`), RFC 10024 ML-KEM (`4`), verified leaf cert >14d (`2`), HSTS (`3`).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — © 2026 R7Lab

## Standalone Batch Pro Suite ($9 · Zero API Keys)

Need concurrent 100-domain **AI Search (`/llms.txt` / 10 bots) + PQC TLS 1.3 + Chrome CRX3** client reports exported to Markdown, CSV, and JSON — with zero API keys?

- **[Website Security, PQC TLS and AI Search Pro Suite ($9 one-time)](https://agensi.io/skills/website-security-pqc-tls-and-ai-search-pro-suite)** — standalone pure Python 3 CLI bundle on Agensi
- [Browse all 8 R7Lab Agent Skills (6 free + 2 Pro)](https://agensi.io/creators/r7lab)
