import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  createGitHubAppJwt,
  verifyWebhookSignature,
} from '../src/github-auth.mjs';

function base64UrlToBuffer(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

test('verifyWebhookSignature validates genuine HMAC-SHA256 signatures and rejects tampered payloads', async () => {
  const secret = 'test-webhook-secret-12345';
  const body = JSON.stringify({ zen: 'Design for failure.' });
  const hex = crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex');

  assert.equal(await verifyWebhookSignature(body, `sha256=${hex}`, secret), true);
  assert.equal(await verifyWebhookSignature(body + ' ', `sha256=${hex}`, secret), false);
  assert.equal(await verifyWebhookSignature(body, `sha256=${hex}`, 'wrong-secret'), false);
  assert.equal(await verifyWebhookSignature(body, 'invalid', secret), false);
});

test('createGitHubAppJwt signs verifiable RS256 JWTs for BOTH PKCS#1 (GitHub default) and PKCS#8 RSA keys', async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs1Pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pubSpkiDer = publicKey.export({ type: 'spki', format: 'der' });

  assert.ok(pkcs1Pem.includes('BEGIN RSA PRIVATE KEY'));
  assert.ok(pkcs8Pem.includes('BEGIN PRIVATE KEY'));

  const webPublicKey = await globalThis.crypto.subtle.importKey(
    'spki',
    pubSpkiDer,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  for (const [label, pem] of [['PKCS#1', pkcs1Pem], ['PKCS#8', pkcs8Pem]]) {
    const jwt = await createGitHubAppJwt('987654', pem, 1_700_000_000);
    const parts = jwt.split('.');
    assert.equal(parts.length, 3, `${label} JWT must have 3 segments`);

    const header = JSON.parse(base64UrlToBuffer(parts[0]).toString('utf8'));
    const payload = JSON.parse(base64UrlToBuffer(parts[1]).toString('utf8'));
    assert.equal(header.alg, 'RS256');
    assert.equal(payload.iss, '987654');
    assert.equal(payload.iat, 1_699_999_940);
    assert.equal(payload.exp, 1_700_000_540);

    const verified = await globalThis.crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      webPublicKey,
      base64UrlToBuffer(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );
    assert.equal(verified, true, `${label} RS256 signature verification failed`);
  }
});
