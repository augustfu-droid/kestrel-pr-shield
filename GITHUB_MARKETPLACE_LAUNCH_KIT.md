# GitHub Marketplace Launch Kit — `Kestrel PR Shield`

> **Zero-Server Edge Backend**: `https://kestrel-pr-shield.kestrel-devtools.workers.dev` (Cloudflare Workers + KV `PR_SHIELD_PLANS`, `$0/mo` free tier)  
> **Public Repository & GitHub Action**: `https://github.com/augustfu-droid/kestrel-pr-shield` (`v1.0.0` live on Marketplace; `v1.0.1` staged for SARIF 2.1.0)  
> **Live Docs & Interactive Zero-Echo Tester**: `https://kestreldevtools.site/pr-shield.html`

---

## Channel 1 — Immediate `$0` GitHub Marketplace Action (Zero Org Verification Required)
1. Open `https://github.com/augustfu-droid/kestrel-pr-shield/releases/edit/v1.0.0`.
2. Check **"Publish this Action to the GitHub Marketplace"**.
3. Pick Primary Category: **`Security`**, Secondary Category: **`Code quality`**.
4. Click **Update release** — `Kestrel PR Shield` goes live on GitHub Marketplace immediately!

### Enterprise SARIF 2.1.0 Code Scanning Snippet (Staged `v1.0.1` Release Highlight)
Include this snippet in the `v1.0.1` release notes / Marketplace overview once `v1.0.1` is tagged & published so enterprise security teams can pipe Zero-Echo alerts directly into the GitHub **Security -> Code scanning** tab:
```yaml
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

---

## Channel 2 — Paid GitHub App (`Free $0` / `Pro $19/mo` / `Team $49/mo` USD)
GitHub Marketplace requires paid apps to be owned by a **Verified Organization** (free to create):

### Step 1: Create Free GitHub Org & Verify `kestreldevtools.site`
1. Create free organization **`kestrel-devtools`** at `https://github.com/account/organizations/new?plan=free`.
2. In Org **Settings -> Verified & approved domains**, add `kestreldevtools.site` and paste the provided `_github-challenge-kestrel-devtools` TXT record in Spaceship DNS.
3. In Org **Settings -> Authentication security**, enable **Require two-factor authentication for everyone in the organization**.
4. Request **Verified Publisher** status in Org **Settings -> Marketplace**.

### Step 2: Register the GitHub App (One-Click `/app-manifest.json` or Manual Pre-Configured Endpoints)
- **One-Click Manifest Staging**: Fetch `https://kestrel-pr-shield.kestrel-devtools.workers.dev/app-manifest.json` (served live by `src/worker.js`) to pre-fill the GitHub App manifest form (`name`, `url`, `hook_attributes.url`, `redirect_url`, `setup_url`, `default_permissions`, `default_events`) under your `kestrel-devtools` organization, or register manually below:
- Under `kestrel-devtools` -> **Settings -> Developer settings -> GitHub Apps -> New GitHub App**:
- **GitHub App name**: `Kestrel PR Shield`
- **Homepage URL**: `https://kestreldevtools.site/pr-shield.html`
- **Setup URL**: `https://kestreldevtools.site/pr-shield.html#setup`
- **Webhook URL**: `https://kestrel-pr-shield.kestrel-devtools.workers.dev/webhook`
- **Webhook secret**: generate a 32-byte random hex string
- **Repository permissions**:
  - `Checks`: **Read and write**
  - `Pull requests`: **Read and write**
  - `Contents`: **Read-only**
  - `Metadata`: **Read-only**
- **Subscribe to events**: `Pull request` (plus enable `Marketplace purchase` webhook in the Marketplace listing settings)
- Generate & download the **Private Key (`.pem`)** — our Worker natively handles both GitHub PKCS#1 (`BEGIN RSA PRIVATE KEY`) and PKCS#8 keys with zero OpenSSL conversion!

### Step 3: Bind Secrets to Live Cloudflare Worker
Run inside `kestrel-pr-shield/` (PowerShell):
```powershell
$env:NODE_USE_ENV_PROXY='1'
npx --yes wrangler secret put GITHUB_APP_ID
npx --yes wrangler secret put GITHUB_WEBHOOK_SECRET
Get-Content -Raw "<path-to-downloaded-private-key.pem>" | npx --yes wrangler secret put GITHUB_PRIVATE_KEY_PEM
```
Verify `GET https://kestrel-pr-shield.kestrel-devtools.workers.dev/health` returns `"configured":{"appId":true,"privateKey":true,"webhookSecret":true,"kv":true}`.

### Step 4: GitHub Marketplace Listing Copy & Pricing Tiers
- **Listing Name**: `Kestrel PR Shield — AI Code, MCP & Secret Gate`
- **Short Description**: `Zero-Echo PR security gate blocking leaked secrets, PII, hidden Unicode prompt injection, unsafe MCP configs & GitHub Actions bugs.`
- **Categories**: `Security`, `Code quality`
- **Pricing Plans (Paid via GitHub Marketplace)**:
  1. **Free (`$0/mo`)**: Unlimited public repos + 50 private PR scans/month (Secrets & PII DLP).
  2. **Pro (`$19/mo`, 14-day free trial)**: Unlimited private repos + AI/MCP Supply-Chain & GitHub Actions Security Gate + merge-blocking Check Runs.
  3. **Team (`$49/mo`, 14-day free trial)**: Unlimited organization repos + SHA-256 SOC 2 compliance audit digest on every PR.
- **Required URLs (All Live `HTTP 200`)**:
  - **Privacy Policy**: `https://kestreldevtools.site/privacy.html`
  - **Terms of Service**: `https://kestreldevtools.site/terms.html`
  - **Support URL**: `https://github.com/augustfu-droid/kestrel-pr-shield/issues`
  - **Documentation URL**: `https://kestreldevtools.site/pr-shield.html`
