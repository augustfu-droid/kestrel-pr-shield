/**
 * Pure Web Crypto GitHub App Authentication & Webhook Signature Verification.
 * Zero external dependencies. Supports BOTH GitHub PKCS#1 (BEGIN RSA PRIVATE KEY)
 * and PKCS#8 (BEGIN PRIVATE KEY) RSA keys natively inside Cloudflare Workers.
 */

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function stringToBase64Url(str) {
  return bytesToBase64Url(new TextEncoder().encode(str));
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function encodeDerLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  if (len < 0x10000) return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
  return new Uint8Array([0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
}

function concatBytes(...chunks) {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/**
 * Wraps raw PKCS#1 RSAPrivateKey DER bytes inside a PKCS#8 PrivateKeyInfo ASN.1 envelope:
 * SEQUENCE {
 *   INTEGER 0,
 *   SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
 *   OCTET STRING <pkcs1Bytes>
 * }
 */
export function pkcs1ToPkcs8(pkcs1Bytes) {
  const version = new Uint8Array([0x02, 0x01, 0x00]);
  const algoId = new Uint8Array([
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
  ]);
  const octetHeader = concatBytes(new Uint8Array([0x04]), encodeDerLength(pkcs1Bytes.length));
  const inner = concatBytes(version, algoId, octetHeader, pkcs1Bytes);
  return concatBytes(new Uint8Array([0x30]), encodeDerLength(inner.length), inner);
}

export async function importRsaPrivateKey(pem) {
  const normalized = String(pem || '').replace(/\\n/g, '\n').trim();
  const isPkcs1 = normalized.includes('-----BEGIN RSA PRIVATE KEY-----');
  const b64 = normalized
    .replace(/-----BEGIN (?:RSA )?PRIVATE KEY-----/g, '')
    .replace(/-----END (?:RSA )?PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');

  if (!b64) {
    throw new Error('Empty or invalid GitHub App private key PEM.');
  }

  const rawDer = base64ToBytes(b64);
  const pkcs8Der = isPkcs1 ? pkcs1ToPkcs8(rawDer) : rawDer;

  return globalThis.crypto.subtle.importKey(
    'pkcs8',
    pkcs8Der,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

export async function createGitHubAppJwt(appId, privateKeyPem, nowSec = Math.floor(Date.now() / 1000)) {
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    iat: nowSec - 60,
    exp: nowSec + 540,
    iss: String(appId),
  };

  const unsigned = `${stringToBase64Url(JSON.stringify(header))}.${stringToBase64Url(JSON.stringify(payload))}`;
  const key = await importRsaPrivateKey(privateKeyPem);
  const sig = await globalThis.crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(unsigned)
  );

  return `${unsigned}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

export async function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  if (!secret || !signatureHeader || typeof signatureHeader !== 'string') return false;
  if (!signatureHeader.startsWith('sha256=')) return false;

  const hex = signatureHeader.slice(7).trim();
  if (!/^[0-9a-f]{64}$/i.test(hex)) return false;

  const sigBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    sigBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );

  return globalThis.crypto.subtle.verify(
    'HMAC',
    key,
    sigBytes,
    new TextEncoder().encode(String(rawBody || ''))
  );
}

export async function createInstallationToken(installationId, appId, privateKeyPem, fetchImpl = fetch) {
  const jwt = await createGitHubAppJwt(appId, privateKeyPem);
  const res = await fetchImpl(
    `https://api.github.com/app/installations/${installationId}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'kestrel-pr-shield/1.0.0',
      },
    }
  );

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`GitHub installation token exchange failed (${res.status}): ${text.slice(0, 180)}`);
  }

  const data = await res.json();
  return data.token;
}
