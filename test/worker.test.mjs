import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { handleRequest } from '../src/worker.js';
import { COMMENT_MARKER } from '../src/scanner.mjs';

function createMemoryKv() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    _map: map,
  };
}

function signBody(body, secret) {
  return `sha256=${crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex')}`;
}

const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';

test('GET /health, GET /app-manifest.json, and POST /api/scan-diff enforce Zero-Echo', async () => {
  const kv = createMemoryKv();
  const env = { PR_SHIELD_PLANS: kv };

  const healthRes = await handleRequest(new Request('https://example.workers.dev/health'), env);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.zeroEcho, true);
  assert.equal(health.configured.kv, true);

  const manifestRes = await handleRequest(new Request('https://example.workers.dev/app-manifest.json'), env);
  assert.equal(manifestRes.status, 200);
  const manifest = await manifestRes.json();
  assert.equal(manifest.hook_attributes.url, 'https://example.workers.dev/webhook');

  const setupRes = await handleRequest(new Request('https://example.workers.dev/setup-manifest?org=kestrel-devtools'), env);
  assert.equal(setupRes.status, 200);
  const setupHtml = await setupRes.text();
  assert.match(setupHtml, /https:\/\/github\.com\/organizations\/kestrel-devtools\/settings\/apps\/new/);
  assert.match(setupHtml, /name="manifest"/);
  assert.equal(setupHtml.includes('PRIVATE KEY'), false);

  const scanRes = await handleRequest(
    new Request('https://example.workers.dev/api/scan-diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: '.github/workflows/deploy.yml',
        text: `env:\n  KEY: ${FAKE_AWS}\nrun: echo "\${{ github.event.pull_request.title }}"`,
      }),
    }),
    env
  );
  assert.equal(scanRes.status, 200);
  const scanText = await scanRes.text();
  assert.equal(scanText.includes(FAKE_AWS), false, 'Zero-Echo violated on /api/scan-diff');
  const scan = JSON.parse(scanText);
  assert.equal(scan.ok, true);
  assert.ok(scan.findingCount >= 2);
});

test('POST /webhook enforces HMAC-SHA256, handles marketplace_purchase KV plans, and runs end-to-end PR Check Run + idempotent comment', async () => {
  const kv = createMemoryKv();
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs1Pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const secret = 'webhook-super-secret';
  const env = {
    GITHUB_APP_ID: '12345',
    GITHUB_PRIVATE_KEY_PEM: pkcs1Pem,
    GITHUB_WEBHOOK_SECRET: secret,
    PR_SHIELD_PLANS: kv,
    INLINE_WEBHOOK_TESTS: 'true',
  };

  // 1. Reject bad signature
  const badRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'ping', 'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64) },
      body: '{"zen":"no"}',
    }),
    env
  );
  assert.equal(badRes.status, 401);

  // 2. Marketplace purchase upgrades account 4242 to Pro
  const purchaseBody = JSON.stringify({
    action: 'purchased',
    effective_date: '2026-12-14T00:00:00Z',
    marketplace_purchase: {
      account: { id: 4242, type: 'Organization' },
      plan: { id: 901, name: 'Pro', monthly_price_in_cents: 1900 },
    },
  });
  const purchaseRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: {
        'X-GitHub-Event': 'marketplace_purchase',
        'X-Hub-Signature-256': signBody(purchaseBody, secret),
      },
      body: purchaseBody,
    }),
    env
  );
  assert.equal(purchaseRes.status, 200);
  const storedPlan = JSON.parse(await kv.get('plan:account:4242'));
  assert.equal(storedPlan.planTier, 'pro');

  // 3. Pull request opened on private repo -> posts Check Run + creates PR comment
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.includes('/access_tokens')) {
      return new Response(JSON.stringify({ token: 'ghs_mock_token' }), { status: 201 });
    }
    if (url.includes('/pulls/7/files')) {
      return new Response(
        JSON.stringify([
          {
            filename: 'src/app.js',
            status: 'modified',
            patch: `@@ -1,1 +1,2 @@\n const x = 1;\n+const aws = "${FAKE_AWS}";`,
          },
        ]),
        { status: 200 }
      );
    }
    if (url.includes('/check-runs')) {
      return new Response(JSON.stringify({ id: 500 }), { status: 201 });
    }
    if (url.includes('/issues/7/comments') && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify([]), { status: 200 });
    }
    if (url.includes('/issues/7/comments') && init.method === 'POST') {
      return new Response(JSON.stringify({ id: 777 }), { status: 201 });
    }
    return new Response('{}', { status: 200 });
  };

  const prBody = JSON.stringify({
    action: 'opened',
    installation: { id: 99 },
    repository: { name: 'demo-repo', private: true, owner: { id: 4242, login: 'acme-org' } },
    pull_request: { number: 7, head: { sha: 'deadbeef1234' } },
  });

  const prRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: {
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signBody(prBody, secret),
      },
      body: prBody,
    }),
    env,
    {},
    mockFetch
  );
  assert.equal(prRes.status, 200);
  const prJson = await prRes.json();
  assert.equal(prJson.result.planTier, 'pro');
  assert.equal(prJson.result.findingCount, 1);
  assert.equal(prJson.result.commentAction, 'created');

  const checkCall = calls.find((c) => c.url.includes('/check-runs'));
  assert.ok(checkCall, 'Expected Check Run POST');
  assert.equal(checkCall.body.conclusion, 'failure');
  assert.equal(checkCall.body.output.annotations[0].start_line, 2);
  assert.equal(JSON.stringify(checkCall.body).includes(FAKE_AWS), false);

  const commentCall = calls.find((c) => c.url.includes('/issues/7/comments') && c.method === 'POST');
  assert.ok(commentCall.body.body.includes(COMMENT_MARKER));
  assert.equal(commentCall.body.body.includes(FAKE_AWS), false);

  // 4. Cancellation downgrades account 4242 back to Free
  const cancelBody = JSON.stringify({
    action: 'cancelled',
    effective_date: '2027-01-14T00:00:00Z',
    marketplace_purchase: {
      account: { id: 4242, type: 'Organization' },
      plan: { id: 901, name: 'Pro', monthly_price_in_cents: 1900 },
    },
  });
  const cancelRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: {
        'X-GitHub-Event': 'marketplace_purchase',
        'X-Hub-Signature-256': signBody(cancelBody, secret),
      },
      body: cancelBody,
    }),
    env
  );
  assert.equal(cancelRes.status, 200);
  assert.equal(JSON.parse(await kv.get('plan:account:4242')).planTier, 'free');

  // 5. Dedicated GITHUB_MARKETPLACE_WEBHOOK_SECRET verifies marketplace_purchase & ping independently
  const mktSecret = 'marketplace-only-secret';
  const mktEnv = { ...env, GITHUB_MARKETPLACE_WEBHOOK_SECRET: mktSecret };
  const mktPingRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: {
        'X-GitHub-Event': 'ping',
        'X-Hub-Signature-256': signBody('{"zen":"ok"}', mktSecret),
      },
      body: '{"zen":"ok"}',
    }),
    mktEnv
  );
  assert.equal(mktPingRes.status, 200);

  // Pull request events must NOT accept marketplace-only secret
  const prWrongSecretRes = await handleRequest(
    new Request('https://example.workers.dev/webhook', {
      method: 'POST',
      headers: {
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signBody(prBody, mktSecret),
      },
      body: prBody,
    }),
    mktEnv
  );
  assert.equal(prWrongSecretRes.status, 401);
});
