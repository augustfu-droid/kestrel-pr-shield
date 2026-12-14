/**
 * GitHub Marketplace Billing & Monthly Private-Repo Quota Enforcement (Cloudflare KV).
 * Zero-PII: stores ONLY numeric GitHub account IDs, plan tiers, and monthly counters.
 */

export function classifyPlanTier(plan = {}) {
  const price = Number(plan?.monthly_price_in_cents ?? plan?.price_in_cents ?? 0);
  const name = String(plan?.name || '').toLowerCase();

  if (price === 0 && !/pro|team|enterprise|business/.test(name)) {
    return 'free';
  }
  if (/team|enterprise|org|business/.test(name) || price >= 4000) {
    return 'team';
  }
  return 'pro';
}

export async function handleMarketplacePurchaseEvent(payload = {}, kv) {
  const action = String(payload?.action || '').toLowerCase();
  const purchase = payload?.marketplace_purchase || {};
  const accountId = String(purchase?.account?.id || '').trim();
  const accountType = String(purchase?.account?.type || 'User');

  if (!accountId) {
    return { ok: false, error: 'Missing marketplace_purchase.account.id' };
  }

  const key = `plan:account:${accountId}`;
  const existingRaw = kv ? await kv.get(key) : null;
  const existing = existingRaw ? JSON.parse(existingRaw) : null;

  let nextTier = classifyPlanTier(purchase?.plan);
  let status = 'active';

  if (action === 'cancelled') {
    nextTier = 'free';
    status = 'cancelled';
  } else if (action === 'pending_change') {
    nextTier = existing?.planTier || nextTier;
    status = 'pending_change';
  } else if (action === 'pending_change_cancelled') {
    nextTier = existing?.planTier || nextTier;
    status = 'active';
  }

  const record = {
    accountId,
    accountType,
    planTier: nextTier,
    planId: Number(purchase?.plan?.id || 0),
    status,
    effectiveDate: String(payload?.effective_date || new Date().toISOString()),
    updatedAt: new Date().toISOString(),
  };

  if (kv) {
    await kv.put(key, JSON.stringify(record));
  }

  return { ok: true, action, record };
}

export async function resolveAccountEntitlement(accountId, repoPrivate, kv, options = {}) {
  const freePrivateLimit = Number(options.freePrivateLimit || 50);
  const now = options.now instanceof Date ? options.now : new Date();
  const monthKey = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
  const id = String(accountId || '').trim();

  let planTier = 'free';
  if (kv && id) {
    const raw = await kv.get(`plan:account:${id}`);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed?.status !== 'cancelled' && ['free', 'pro', 'team'].includes(parsed?.planTier)) {
          planTier = parsed.planTier;
        }
      } catch {
        planTier = 'free';
      }
    }
  }

  const isPaid = planTier === 'pro' || planTier === 'team';
  if (isPaid || !repoPrivate) {
    return {
      allowed: true,
      planTier,
      includeSupplyChain: isPaid || !repoPrivate,
      monthlyUsed: 0,
      monthlyLimit: null,
    };
  }

  // Free plan on a private repo: enforce monthly quota
  const usageKey = `usage:${id || 'anon'}:${monthKey}`;
  let currentUsed = 0;
  if (kv) {
    const rawCount = await kv.get(usageKey);
    currentUsed = Number(rawCount || 0);
  }

  if (currentUsed >= freePrivateLimit) {
    return {
      allowed: false,
      planTier: 'free',
      includeSupplyChain: false,
      monthlyUsed: currentUsed,
      monthlyLimit: freePrivateLimit,
    };
  }

  const nextUsed = currentUsed + 1;
  if (kv) {
    await kv.put(usageKey, String(nextUsed), { expirationTtl: 60 * 60 * 24 * 45 });
  }

  return {
    allowed: true,
    planTier: 'free',
    includeSupplyChain: false,
    monthlyUsed: nextUsed,
    monthlyLimit: freePrivateLimit,
  };
}
