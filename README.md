# Kestrel PR Shield — Zero-Echo AI Code, MCP & Secret Security Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-v1.0.0-blue?logo=github)](https://github.com/marketplace/actions/kestrel-pr-shield-ai-code-mcp-secret-scanner)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#)
[![Zero-Echo Privacy](https://img.shields.io/badge/privacy-Zero--Echo-blue)](https://kestreldevtools.site/pr-shield.html)
[![License: MIT](https://img.shields.io/badge/license-MIT-slate)](./LICENSE)

**Stop leaked API keys, PII, hidden Unicode AI prompt-injection attacks, unsafe MCP configs, and GitHub Actions workflow injection before they merge.**

Built with **0 runtime dependencies** and a strict **Zero-Echo Privacy Invariant**: raw secrets and PII are **never** printed in PR comments, Check Run annotations, or audit logs—only masked previews and 12-char SHA-256 fingerprints.

---

## 1. Quickstart (GitHub Action — 3 Lines, Free & Open Source)

Install directly from **[GitHub Marketplace: Kestrel PR Shield — AI Code, MCP & Secret Scanner](https://github.com/marketplace/actions/kestrel-pr-shield-ai-code-mcp-secret-scanner)** or add `.github/workflows/kestrel-pr-shield.yml` to any repository:

```yaml
name: Kestrel PR Shield
on: [pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: augustfu-droid/kestrel-pr-shield@v1.0.0
        with:
          fail-on: critical
```

### SARIF 2.1.0 Export & GitHub Code Scanning (Security Tab)

Emit a Zero-Echo **SARIF 2.1.0** report (`sarif-file`, introduced in staged `v1.0.1`; `v1.0.0` is the current GitHub Marketplace release) and upload it to GitHub Code Scanning (`if: always()` ensures alerts still appear even when `fail-on` blocks the PR):

```yaml
name: Kestrel PR Shield (SARIF)
on: [pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: augustfu-droid/kestrel-pr-shield@v1.0.1
        id: shield
        with:
          fail-on: critical
          sarif-file: reports/kestrel-pr-shield.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.shield.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.shield.outputs.sarif-file }}
```

### Action Inputs & Outputs

| Input / Output | Default | Description |
| :--- | :--- | :--- |
| `fail-on` (input) | `critical` | Minimum severity to fail workflow: `critical \| high \| medium \| none` |
| `supply-chain` (input) | `true` | Enable AI Unicode, MCP supply-chain, and GitHub Actions rules (`true \| false`) |
| `post-comment` (input) | `true` | Upsert a Zero-Echo summary comment on the Pull Request (`true \| false`) |
| `sarif-file` (input) | `''` | Workspace-relative path for BOM-free Zero-Echo SARIF 2.1.0 output |
| `score` / `status` / `finding-count` / `audit-digest` / `sarif-file` (outputs) | — | Security score (`0–100`), status, finding count, 24-char SHA-256 digest, and written SARIF path |

---

## 2. What It Catches (Added PR Lines Only — Zero Legacy Noise)

| Category | Rules | Severity |
| :--- | :--- | :---: |
| **Secrets & Credentials DLP** | AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Anthropic (`sk-ant-`), OpenAI (`sk-`/`sk-proj-`), Stripe (`sk_live_`), Slack (`xox*`), Google API keys, PEM Private Keys, JWTs, Database URIs with credentials | `CRITICAL` / `HIGH` |
| **Regulated PII DLP** | Luhn-verified Credit Cards, Mod-97 verified IBANs, US SSNs | `CRITICAL` / `HIGH` |
| **AI Agent & MCP Supply Chain** | Invisible Unicode / Bidi (Trojan Source) & Unicode Tag (`U+E0000–U+E007F`) prompt-injection chars, `curl\|sh` / encoded PowerShell in `.cursorrules`/`CLAUDE.md`/`AGENTS.md`/`SKILL.md`, unpinned `npx -y` in `.mcp.json` | `CRITICAL` / `HIGH` / `MEDIUM` |
| **GitHub Actions & AI Code Footguns** | Untrusted `${{ github.event.*.title/body }}` expression injection in `.github/workflows/*.yml`, `permissions: write-all`, `NODE_TLS_REJECT_UNAUTHORIZED=0` / `rejectUnauthorized: false`, template-interpolated `exec()` / `eval()` / SQL interpolation | `CRITICAL` / `HIGH` |

---

## 3. Managed GitHub App (Zero-Config Org-Wide Protection — Paid via GitHub Marketplace)

Don't want to copy workflow YAML into 50 repositories? Install the managed **Kestrel PR Shield GitHub App** (runs on Cloudflare Workers edge — zero servers, zero data retention):

- **Free (`$0/mo`)**: Unlimited public repos + up to 50 private PR scans/month (Secrets & PII DLP).
- **Pro (`$19/mo`)**: Unlimited private repos + AI/MCP Supply-Chain & GitHub Actions rules + merge-blocking `failure` Check Runs.
- **Team / Org (`$49/mo`)**: Unlimited organization repos + SHA-256 SOC 2 compliance audit digest on every PR.
- **One-Click Manifest Staging (Self-Host / Org Setup)**: Pre-configured GitHub App manifest served at [`https://kestrel-pr-shield.kestrel-devtools.workers.dev/app-manifest.json`](https://kestrel-pr-shield.kestrel-devtools.workers.dev/app-manifest.json).

- **GitHub Marketplace Listing**: [https://github.com/marketplace/actions/kestrel-pr-shield-ai-code-mcp-secret-scanner](https://github.com/marketplace/actions/kestrel-pr-shield-ai-code-mcp-secret-scanner)
- **Live Sandbox & Documentation**: [https://kestreldevtools.site/pr-shield.html](https://kestreldevtools.site/pr-shield.html)
- **Privacy Policy**: [https://kestreldevtools.site/privacy.html](https://kestreldevtools.site/privacy.html)
- **Terms of Use**: [https://kestreldevtools.site/terms.html](https://kestreldevtools.site/terms.html)
