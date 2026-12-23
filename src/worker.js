import {
  COMMENT_MARKER,
  formatCheckRunPayload,
  formatPrCommentMarkdown,
  scanDiffFiles,
} from './scanner.mjs';
import {
  createInstallationToken,
  verifyWebhookSignature,
} from './github-auth.mjs';
import {
  handleMarketplacePurchaseEvent,
  resolveAccountEntitlement,
} from './marketplace-billing.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

const MAX_SCAN_BODY_BYTES = 64 * 1024;

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function ghHeaders(token) {
  return {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'kestrel-pr-shield/1.1.0',
    'Content-Type': 'application/json',
  };
}

async function fetchPrFiles(owner, repo, pullNumber, token, fetchImpl) {
  const res = await fetchImpl(
    `https://api.github.com/repos/${owner}/${repo}/pulls/${pullNumber}/files?per_page=100`,
    { headers: ghHeaders(token) }
  );
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`GitHub GET PR files failed (${res.status}): ${text.slice(0, 180)}`);
  }
  const files = await res.json();
  return Array.isArray(files) ? files : [];
}

async function postCheckRun(owner, repo, payload, token, fetchImpl) {
  const res = await fetchImpl(`https://api.github.com/repos/${owner}/${repo}/check-runs`, {
    method: 'POST',
    headers: ghHeaders(token),
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`GitHub POST check-runs failed (${res.status}): ${text.slice(0, 180)}`);
  }
  return res.json();
}

async function upsertPrComment(owner, repo, pullNumber, bodyMarkdown, hasFindings, token, fetchImpl) {
  const listRes = await fetchImpl(
    `https://api.github.com/repos/${owner}/${repo}/issues/${pullNumber}/comments?per_page=50`,
    { headers: ghHeaders(token) }
  );
  let existing = null;
  if (listRes.ok) {
    const comments = await listRes.json();
    if (Array.isArray(comments)) {
      existing = comments.find((c) => typeof c?.body === 'string' && c.body.includes(COMMENT_MARKER));
    }
  }

  if (existing?.id) {
    const patchRes = await fetchImpl(
      `https://api.github.com/repos/${owner}/${repo}/issues/comments/${existing.id}`,
      {
        method: 'PATCH',
        headers: ghHeaders(token),
        body: JSON.stringify({ body: bodyMarkdown }),
      }
    );
    return { action: 'updated', ok: patchRes.ok, commentId: existing.id };
  }

  if (!hasFindings) {
    return { action: 'skipped_clean', ok: true };
  }

  const createRes = await fetchImpl(
    `https://api.github.com/repos/${owner}/${repo}/issues/${pullNumber}/comments`,
    {
      method: 'POST',
      headers: ghHeaders(token),
      body: JSON.stringify({ body: bodyMarkdown }),
    }
  );
  const created = createRes.ok ? await createRes.json() : null;
  return { action: 'created', ok: createRes.ok, commentId: created?.id || null };
}

async function processPullRequestEvent(payload, env, fetchImpl) {
  const action = String(payload?.action || '').toLowerCase();
  if (!['opened', 'synchronize', 'reopened'].includes(action)) {
    return { skipped: true, reason: `IGNORED_ACTION_${action}` };
  }

  const installationId = payload?.installation?.id;
  const repo = payload?.repository || {};
  const owner = repo?.owner?.login;
  const repoName = repo?.name;
  const accountId = repo?.owner?.id;
  const repoPrivate = Boolean(repo?.private);
  const pr = payload?.pull_request || {};
  const pullNumber = pr?.number;
  const headSha = pr?.head?.sha;

  if (!installationId || !owner || !repoName || !pullNumber || !headSha) {
    return { skipped: true, reason: 'INCOMPLETE_PR_PAYLOAD' };
  }

  if (!env.GITHUB_APP_ID || !env.GITHUB_PRIVATE_KEY_PEM) {
    return { skipped: true, reason: 'GITHUB_APP_CREDENTIALS_NOT_CONFIGURED' };
  }

  const docsUrl = env.DOCS_URL || 'https://kestreldevtools.site/pr-shield.html';
  const entitlement = await resolveAccountEntitlement(accountId, repoPrivate, env.PR_SHIELD_PLANS, {
    freePrivateLimit: Number(env.FREE_PRIVATE_SCANS_PER_MONTH || 50),
  });

  const token = await createInstallationToken(
    installationId,
    env.GITHUB_APP_ID,
    env.GITHUB_PRIVATE_KEY_PEM,
    fetchImpl
  );

  if (!entitlement.allowed) {
    const quotaCheck = {
      name: 'Kestrel PR Shield',
      head_sha: headSha,
      status: 'completed',
      conclusion: 'neutral',
      output: {
        title: `Free Private-Repo Quota Reached (${entitlement.monthlyUsed}/${entitlement.monthlyLimit})`,
        summary: `This account has reached its monthly free private-repository scan quota (**${entitlement.monthlyUsed}/${entitlement.monthlyLimit}**).\n\nUpgrade to **Kestrel PR Shield Pro ($19/mo)** or **Team ($49/mo)** on GitHub Marketplace for unlimited private PR scans, AI/MCP Supply-Chain rules, and merge-blocking enforcement.\n\n[Pricing & Docs](${docsUrl})`,
      },
    };
    await postCheckRun(owner, repoName, quotaCheck, token, fetchImpl);
    return { ok: true, quotaExceeded: true, planTier: entitlement.planTier };
  }

  const files = await fetchPrFiles(owner, repoName, pullNumber, token, fetchImpl);
  const scan = await scanDiffFiles(files, {
    tier: entitlement.planTier,
    includeSupplyChain: entitlement.includeSupplyChain,
  });

  const checkPayload = formatCheckRunPayload({
    headSha,
    findings: scan.findings,
    planTier: entitlement.planTier,
    repoPrivate,
    auditDigest: scan.auditDigest,
    docsUrl,
  });

  await postCheckRun(owner, repoName, checkPayload, token, fetchImpl);

  const commentBody = formatPrCommentMarkdown({
    findings: scan.findings,
    planTier: entitlement.planTier,
    auditDigest: scan.auditDigest,
    docsUrl,
  });

  const commentRes = await upsertPrComment(
    owner,
    repoName,
    pullNumber,
    commentBody,
    scan.findingCount > 0,
    token,
    fetchImpl
  );

  return {
    ok: true,
    planTier: entitlement.planTier,
    score: scan.score,
    status: scan.status,
    findingCount: scan.findingCount,
    auditDigest: scan.auditDigest,
    commentAction: commentRes.action,
  };
}

function buildAppManifest(origin) {
  return {
    name: 'Kestrel PR Shield',
    url: 'https://kestreldevtools.site/pr-shield.html',
    hook_attributes: {
      url: `${origin}/webhook`,
      active: true,
    },
    redirect_url: 'https://kestreldevtools.site/pr-shield.html',
    setup_url: 'https://kestreldevtools.site/pr-shield.html#setup',
    public: true,
    default_permissions: {
      checks: 'write',
      pull_requests: 'write',
      contents: 'read',
      metadata: 'read',
    },
    default_events: ['pull_request'],
  };
}

export async function handleRequest(request, env = {}, ctx = {}, fetchImpl = fetch) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (method === 'GET' && url.pathname === '/health') {
    return jsonResponse({
      ok: true,
      service: env.SERVICE_NAME || 'kestrel-pr-shield',
      version: '1.1.0',
      zeroEcho: true,
      configured: {
        appId: Boolean(env.GITHUB_APP_ID),
        privateKey: Boolean(env.GITHUB_PRIVATE_KEY_PEM),
        webhookSecret: Boolean(env.GITHUB_WEBHOOK_SECRET),
        marketplaceWebhookSecret: Boolean(env.GITHUB_MARKETPLACE_WEBHOOK_SECRET),
        kv: Boolean(env.PR_SHIELD_PLANS),
      },
    });
  }

  if (method === 'GET' && url.pathname === '/app-manifest.json') {
    return jsonResponse(buildAppManifest(url.origin));
  }

  if (method === 'GET' && url.pathname === '/setup-manifest') {
    const manifestJson = JSON.stringify(buildAppManifest(url.origin));
    const escapedManifest = manifestJson
      .replace(/&/g, '&amp;')
      .replace(/"/g, '&quot;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
    const orgParam = (url.searchParams.get('org') || '').trim();
    const safeOrg = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(orgParam) ? orgParam : '';
    const actionUrl = safeOrg
      ? `https://github.com/organizations/${safeOrg}/settings/apps/new`
      : 'https://github.com/settings/apps/new';
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Register Kestrel PR Shield GitHub App</title><style>body{font-family:system-ui,sans-serif;background:#0b0f19;color:#f1f5f9;max-width:680px;margin:48px auto;padding:0 20px;line-height:1.6}code{background:#1e293b;padding:2px 6px;border-radius:4px}button{background:#2563eb;color:#fff;border:0;padding:12px 20px;border-radius:8px;font-size:16px;font-weight:600;cursor:pointer}button:hover{background:#1d4ed8}a{color:#38bdf8}.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:20px;margin-top:16px}</style></head><body><h1>Register Kestrel PR Shield on GitHub</h1><div class="card"><p>Pre-fills webhook URL (<code>${url.origin}/webhook</code>), 4 minimal permissions, and <code>pull_request</code> subscription via GitHub App Manifest. No secrets are processed by this page.</p><form method="post" action="${actionUrl}"><input type="hidden" name="manifest" value="${escapedManifest}"><button type="submit">Create GitHub App${safeOrg ? ` under @${safeOrg}` : ' (Personal Account)'}</button></form><p style="margin-top:14px;font-size:14px;color:#94a3b8">Tip: pass <code>?org=kestrel-devtools</code> to register under a GitHub Organization.</p></div></body></html>`;
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action https://github.com;",
      },
    });
  }

  if (method === 'GET' && url.pathname === '/') {
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kestrel PR Shield Worker</title><style>body{font-family:system-ui,sans-serif;background:#0b0f19;color:#f1f5f9;max-width:720px;margin:48px auto;padding:0 20px;line-height:1.6}a{color:#38bdf8}code{background:#1e293b;padding:2px 6px;border-radius:4px}</style></head><body><h1>Kestrel PR Shield — Zero-Echo GitHub App Worker</h1><p>Status: <strong>Online</strong> &middot; Zero-Echo Privacy Invariant Active.</p><ul><li>Health check: <a href="/health"><code>GET /health</code></a></li><li>GitHub App Manifest: <a href="/app-manifest.json"><code>GET /app-manifest.json</code></a></li><li>Live Sandbox API: <code>POST /api/scan-diff</code></li><li>GitHub Webhook: <code>POST /webhook</code></li><li>Product Docs &amp; Interactive Tester: <a href="https://kestreldevtools.site/pr-shield.html">kestreldevtools.site/pr-shield.html</a></li></ul></body></html>`;
    return new Response(html, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  }

  if (method === 'POST' && url.pathname === '/api/scan-diff') {
    const rawBody = await request.text();
    if (rawBody.length > MAX_SCAN_BODY_BYTES) {
      return jsonResponse({ ok: false, error: 'Payload exceeds 64 KB sandbox limit.' }, 413);
    }

    let body;
    try {
      body = JSON.parse(rawBody || '{}');
    } catch {
      return jsonResponse({ ok: false, error: 'Invalid JSON body.' }, 400);
    }

    let files = [];
    if (Array.isArray(body.files)) {
      files = body.files.slice(0, 20);
    } else if (typeof body.patch === 'string' || typeof body.text === 'string') {
      files = [
        {
          filename: String(body.filename || 'snippet.txt'),
          patch: typeof body.patch === 'string' ? body.patch : undefined,
          text: typeof body.text === 'string' ? body.text : undefined,
        },
      ];
    } else {
      return jsonResponse(
        { ok: false, error: 'Provide { filename, text }, { filename, patch }, or { files: [...] }.' },
        400
      );
    }

    const result = await scanDiffFiles(files, { tier: 'pro', includeSupplyChain: true });
    return jsonResponse({ ok: true, zeroEcho: true, ...result });
  }

  if (method === 'POST' && url.pathname === '/webhook') {
    const eventName = String(request.headers.get('X-GitHub-Event') || '').toLowerCase();
    const isMarketplaceCapable = eventName === 'marketplace_purchase' || eventName === 'ping';
    const candidateSecrets = [
      ...(isMarketplaceCapable && env.GITHUB_MARKETPLACE_WEBHOOK_SECRET ? [env.GITHUB_MARKETPLACE_WEBHOOK_SECRET] : []),
      ...(env.GITHUB_WEBHOOK_SECRET ? [env.GITHUB_WEBHOOK_SECRET] : []),
    ];

    if (candidateSecrets.length === 0) {
      return jsonResponse({ ok: false, error: 'GITHUB_WEBHOOK_SECRET is not configured.' }, 503);
    }

    const signature = request.headers.get('X-Hub-Signature-256');
    const rawBody = await request.text();
    let valid = false;
    for (const secret of candidateSecrets) {
      if (await verifyWebhookSignature(rawBody, signature, secret)) {
        valid = true;
        break;
      }
    }
    if (!valid) {
      return jsonResponse({ ok: false, error: 'Invalid X-Hub-Signature-256 signature.' }, 401);
    }

    let payload;
    try {
      payload = JSON.parse(rawBody || '{}');
    } catch {
      return jsonResponse({ ok: false, error: 'Invalid webhook JSON.' }, 400);
    }

    if (eventName === 'ping') {
      return jsonResponse({ ok: true, event: 'ping', zen: payload?.zen || 'ok' });
    }

    if (eventName === 'marketplace_purchase') {
      const res = await handleMarketplacePurchaseEvent(payload, env.PR_SHIELD_PLANS);
      return jsonResponse(res, res.ok ? 200 : 400);
    }

    if (eventName === 'installation' || eventName === 'installation_repositories') {
      return jsonResponse({ ok: true, event: eventName, action: payload?.action || 'unknown' });
    }

    if (eventName === 'pull_request') {
      const work = processPullRequestEvent(payload, env, fetchImpl);
      if (typeof ctx?.waitUntil === 'function' && env.INLINE_WEBHOOK_TESTS !== 'true') {
        ctx.waitUntil(work);
        return jsonResponse({ ok: true, queued: true, event: 'pull_request' }, 202);
      }
      const result = await work;
      return jsonResponse({ ok: true, event: 'pull_request', result }, 200);
    }

    return jsonResponse({ ok: true, ignored: true, event: eventName }, 200);
  }

  return jsonResponse({ ok: false, error: 'Not found' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx, fetch);
  },
};
