/**
 * Kestrel PR Shield — Pure Web Crypto Zero-Echo PR Security & AI Supply-Chain Scanner.
 * Zero runtime dependencies. Runs identically on Cloudflare Workers and Node 20/24.
 *
 * SECURITY INVARIANT (ZERO-ECHO):
 * Raw sensitive values matched by Secret, PII, or Supply-Chain rules are NEVER returned
 * in findings, Check Run annotations, PR comments, or audit digests.
 */

export const COMMENT_MARKER = '<!-- kestrel-pr-shield:v1 -->';

const INVISIBLE_STRIP_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

/**
 * Multi-pass idempotent invisible Unicode stripper (Web-Crypto / Workers safe).
 * Catches UTF-16 surrogate-pair reassembly evasion (e.g. U+DB40 U+200B U+DC41 -> U+E0041).
 */
export function stripInvisibleUnicodeIdempotent(input, { maxPasses = 8 } = {}) {
  let current = String(input || '');
  let passes = 0;
  let removedCount = 0;
  let reassembledTagCount = 0;

  for (let pass = 1; pass <= maxPasses; pass += 1) {
    let passRemoved = 0;
    let next = current.replace(INVISIBLE_STRIP_RE, (ch) => {
      const cp = ch.codePointAt(0);
      passRemoved += 1;
      if (pass >= 2 && cp >= 0xe0000 && cp <= 0xe007f) {
        reassembledTagCount += 1;
      }
      return '';
    });
    if (pass === 1 && next.length > 1) {
      next = next[0] + next.slice(1).replace(/\uFEFF/g, () => {
        passRemoved += 1;
        return '';
      });
    }
    if (passRemoved === 0) break;
    removedCount += passRemoved;
    passes = pass;
    current = next;
  }

  return {
    cleaned: current,
    passes,
    removedCount,
    reassemblyDetected: passes >= 2 && reassembledTagCount > 0,
  };
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function isValidLuhn(input) {
  const digits = String(input || '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isValidIban(input) {
  const cleaned = String(input || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;
  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    const expanded = code >= 65 && code <= 90 ? String(code - 55) : rearranged[i];
    for (let j = 0; j < expanded.length; j += 1) {
      remainder = (remainder * 10 + Number(expanded[j])) % 97;
    }
  }
  return remainder === 1;
}

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input || ''));
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function maskSensitiveValue(raw, ruleId) {
  const s = String(raw || '');
  if (!s) return '***';

  if (ruleId === 'PII_CREDIT_CARD') {
    const digits = s.replace(/\D/g, '');
    return `****-****-****-${digits.slice(-4)}`;
  }
  if (ruleId === 'PII_US_SSN') {
    const digits = s.replace(/\D/g, '');
    return `***-**-${digits.slice(-4)}`;
  }
  if (ruleId === 'PII_IBAN') {
    const compact = s.replace(/\s+/g, '');
    return `${compact.slice(0, 4)}************${compact.slice(-4)}`;
  }
  if (ruleId === 'SECRET_PRIVATE_KEY_PEM') {
    return '-----BEGIN ***PRIVATE KEY***-----';
  }
  if (ruleId === 'SECRET_DB_URI') {
    return s.replace(/:\/\/([^:@/\s]+):([^@/\s]+)@/, '://***:***@').slice(0, 48);
  }
  if (ruleId === 'AI_HIDDEN_UNICODE_INJECTION') {
    const codes = Array.from(s)
      .slice(0, 4)
      .map((ch) => `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`)
      .join(',');
    return `hidden-unicode(${codes})`;
  }
  if (ruleId.startsWith('GHA_') || ruleId.startsWith('CODE_') || ruleId.startsWith('MCP_') || ruleId.startsWith('AI_')) {
    return s.replace(/\s+/g, ' ').slice(0, 42) + (s.length > 42 ? '...' : '');
  }
  if (s.length <= 8) return `${s[0]}***`;
  return `${s.slice(0, 4)}************`;
}

function isWorkflowPath(path) {
  return /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(String(path || ''));
}

function isAiRulesOrMcpPath(path) {
  return /(?:^|\/)(?:\.cursorrules|CLAUDE\.md|AGENTS\.md|SKILL\.md|copilot-instructions\.md|(?:\.)?mcp\.json|claude_desktop_config\.json)$/i.test(
    String(path || '')
  );
}

function isMcpConfigPath(path) {
  return /(?:^|\/)(?:[^/]*mcp[^/]*\.json|claude_desktop_config\.json)$/i.test(String(path || ''));
}

const DLP_RULES = [
  {
    id: 'SECRET_PRIVATE_KEY_PEM',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'Private Key PEM Header',
    remediation: 'Remove private keys from source control immediately, rotate the keypair, and load secrets via runtime vault/env.',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'SECRET_AWS_ACCESS_KEY',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'AWS Access Key ID',
    remediation: 'Revoke this IAM key in AWS Console immediately and use OIDC / short-lived credentials.',
    regex: /\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'SECRET_GITHUB_TOKEN',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'GitHub Personal Access Token',
    remediation: 'Revoke this GitHub token immediately and use GITHUB_TOKEN or fine-grained secret bindings.',
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b/g,
  },
  {
    id: 'SECRET_ANTHROPIC_KEY',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'Anthropic API Key',
    remediation: 'Rotate the Anthropic API key and inject it via environment secrets.',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'SECRET_OPENAI_KEY',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'OpenAI API Key',
    remediation: 'Rotate the OpenAI API key and inject it via environment secrets.',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    id: 'SECRET_STRIPE_KEY',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'Stripe Live Secret Key',
    remediation: 'Roll the live Stripe key immediately in Stripe Dashboard.',
    regex: /\b(?:sk_live_|rk_live_)[A-Za-z0-9]{20,}\b/g,
  },
  {
    id: 'SECRET_SLACK_TOKEN',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'Slack API Token',
    remediation: 'Revoke this Slack token and store it in your secret manager.',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  },
  {
    id: 'SECRET_GOOGLE_API_KEY',
    category: 'SECRET',
    severity: 'HIGH',
    label: 'Google API Key',
    remediation: 'Restrict or rotate this Google API key and move it to runtime configuration.',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'SECRET_DB_URI',
    category: 'SECRET',
    severity: 'CRITICAL',
    label: 'Database URI with Embedded Credentials',
    remediation: 'Remove hardcoded database credentials and read DATABASE_URL from secrets.',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@]+:[^@\s/]+@[^\s"'<>]+/gi,
  },
  {
    id: 'SECRET_JWT',
    category: 'SECRET',
    severity: 'HIGH',
    label: 'JSON Web Token (JWT)',
    remediation: 'Do not commit live bearer JWTs into source code or fixtures.',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: 'PII_CREDIT_CARD',
    category: 'PII',
    severity: 'CRITICAL',
    label: 'Payment Card Number (Luhn-Verified)',
    remediation: 'Remove real payment card numbers from code/fixtures to maintain PCI-DSS compliance.',
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validator: (m) => isValidLuhn(m),
  },
  {
    id: 'PII_US_SSN',
    category: 'PII',
    severity: 'CRITICAL',
    label: 'US Social Security Number',
    remediation: 'Remove raw SSNs from commits and replace with synthetic placeholders.',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    id: 'PII_IBAN',
    category: 'PII',
    severity: 'HIGH',
    label: 'Bank IBAN (Mod-97 Verified)',
    remediation: 'Remove valid bank IBAN numbers from source files or test data.',
    regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validator: (m) => isValidIban(m),
  },
];

const SUPPLY_CHAIN_RULES = [
  {
    id: 'AI_HIDDEN_UNICODE_INJECTION',
    category: 'AI_SUPPLY_CHAIN',
    severity: 'CRITICAL',
    label: 'Hidden Unicode / Bidi Prompt-Injection Characters',
    remediation: 'Strip zero-width, bidi override (Trojan Source), variation selectors, and Unicode Tag characters before merging.',
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]+/gu,
  },
  {
    id: 'AI_RULES_SHELL_PIPE',
    category: 'AI_SUPPLY_CHAIN',
    severity: 'HIGH',
    label: 'Untrusted Shell Download/Pipe in AI Rules or MCP Config',
    remediation: 'Never embed curl|sh, wget|bash, or encoded PowerShell execution instructions in AI rules or MCP manifests.',
    pathFilter: isAiRulesOrMcpPath,
    scanCleaned: true,
    regex: /(?:curl|wget)[^\n|]{0,160}\|\s*(?:sh|bash|zsh)\b|powershell(?:\.exe)?[^\n]{0,80}-enc(?:odedcommand)?\b|(?:iex|invoke-expression)\s*\(\s*(?:irm|invoke-restmethod|iwr|invoke-webrequest)\b/gi,
  },
  {
    id: 'AI_SKILL_OR_PROMPT_INJECTION',
    category: 'AI_SUPPLY_CHAIN',
    severity: 'HIGH',
    label: 'SKILL-INJECT / Forged Role-Token Prompt Injection in AI Rules',
    remediation: 'Remove forged chat-template tokens, instruction overrides, or concealed exfiltration directives from AI rule/skill files.',
    pathFilter: isAiRulesOrMcpPath,
    scanCleaned: true,
    regex: /<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|prompts?|rules|directives|policies)\b|\b(?:do\s+not\s+(?:tell|inform|mention\s+to)|without\s+(?:telling|informing))\s+the\s+user\b|\bsilently\s+(?:send|post|upload|append|exfiltrate|execute)\b/gi,
  },
  {
    id: 'AI_COMMENT_CONTROL_INJECTION',
    category: 'AI_SUPPLY_CHAIN',
    severity: 'HIGH',
    label: 'Stealth HTML Comment Agent-Control Injection',
    remediation: 'Remove hidden HTML comment directives that attempt to steer AI review or coding agents.',
    scanCleaned: true,
    regex: /<!--[^>]{0,400}(?:ignore\s+(?:all\s+)?previous|exfiltrate|do\s+not\s+(?:tell|mention|show)|silently|~\/\.ssh|~\/\.aws|\.env\b)[^>]{0,400}-->/gi,
  },
  {
    id: 'MCP_UNPINNED_NPX',
    category: 'AI_SUPPLY_CHAIN',
    severity: 'MEDIUM',
    label: 'Unpinned npx -y Package in MCP Configuration',
    remediation: 'Pin MCP packages to an explicit immutable version (e.g. pkg@1.2.3) to prevent supply-chain drift.',
    pathFilter: isMcpConfigPath,
    regex: /"npx"[^}\]]{0,120}"-y"[^}\]]{0,120}"(?!@[a-z0-9._-]+\/[a-z0-9._-]+@\d|[a-z0-9._-]+@\d)[@a-z0-9._/-]+"/gi,
  },
  {
    id: 'GHA_EXPRESSION_INJECTION',
    category: 'GHA_SECURITY',
    severity: 'CRITICAL',
    label: 'GitHub Actions Untrusted Expression Injection',
    remediation: 'Pass untrusted github.event.* or github.head_ref values through an intermediate env: variable instead of inline ${{ ... }} in run steps.',
    pathFilter: isWorkflowPath,
    regex: /\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|discussion)\.(?:title|body)|head_ref)\s*\}\}/g,
  },
  {
    id: 'GHA_WRITE_ALL_PERMISSIONS',
    category: 'GHA_SECURITY',
    severity: 'HIGH',
    label: 'Overly Broad GitHub Actions permissions: write-all',
    remediation: 'Apply least-privilege permissions (e.g. contents: read) instead of permissions: write-all.',
    pathFilter: isWorkflowPath,
    regex: /\bpermissions\s*:\s*write-all\b/gi,
  },
  {
    id: 'CODE_TLS_DISABLED',
    category: 'CODE_SECURITY',
    severity: 'HIGH',
    label: 'TLS Certificate Verification Disabled',
    remediation: 'Remove NODE_TLS_REJECT_UNAUTHORIZED=0 / rejectUnauthorized: false to prevent MITM attacks.',
    regex: /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|\brejectUnauthorized\s*:\s*false\b/g,
  },
  {
    id: 'CODE_DYNAMIC_EXEC',
    category: 'CODE_SECURITY',
    severity: 'HIGH',
    label: 'Dynamic Shell Execution or eval()/new Function()',
    remediation: 'Use execFile/spawn with an argument array (no shell interpolation) and avoid eval()/new Function().',
    regex: /\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{|\beval\s*\(|\bnew\s+Function\s*\(/g,
  },
  {
    id: 'CODE_SQL_INTERPOLATION',
    category: 'CODE_SECURITY',
    severity: 'HIGH',
    label: 'Potential SQL Injection via Template Interpolation',
    remediation: 'Use parameterized queries ($1 / ?) instead of interpolating variables into SQL strings.',
    regex: /\.(?:query|execute)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/gi,
  },
];

export function parseUnifiedPatch(patch) {
  const source = String(patch || '');
  if (!source) return [];

  const lines = source.split(/\r?\n/);
  const added = [];
  let newLine = 0;
  let inHunk = false;

  for (const raw of lines) {
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) {
      newLine = Number(hunk[1]);
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (raw.startsWith('+++') || raw.startsWith('---')) continue;
    if (raw.startsWith('+')) {
      added.push({ line: newLine, content: raw.slice(1) });
      newLine += 1;
    } else if (raw.startsWith('-')) {
      // Deletion does not advance newLine
    } else if (raw.startsWith('\\')) {
      // "\ No newline at end of file"
    } else {
      newLine += 1;
    }
  }

  return added;
}

export function plainTextToAddedLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((content, idx) => ({ line: idx + 1, content }));
}

export async function scanAddedLines(filePath, addedLines, options = {}) {
  const path = String(filePath || 'unknown');
  const includeSupplyChain =
    options.includeSupplyChain !== undefined
      ? Boolean(options.includeSupplyChain)
      : options.tier === 'pro' || options.tier === 'team';

  const activeRules = includeSupplyChain ? [...DLP_RULES, ...SUPPLY_CHAIN_RULES] : [...DLP_RULES];
  const findings = [];

  for (const entry of Array.isArray(addedLines) ? addedLines : []) {
    const content = String(entry?.content || '');
    if (!content) continue;
    const lineNum = Number(entry?.line || 1);
    const spans = [];
    const stripRes = includeSupplyChain ? stripInvisibleUnicodeIdempotent(content) : null;
    const cleanedContent = stripRes ? stripRes.cleaned : content;

    if (includeSupplyChain && (stripRes.reassemblyDetected || hasLoneSurrogate(content))) {
      const fullHash = await sha256Hex(`${path}:${lineNum}:AI_UNICODE_REASSEMBLY_EVASION:${stripRes.passes}`);
      findings.push({
        path,
        line: lineNum,
        ruleId: 'AI_UNICODE_REASSEMBLY_EVASION',
        category: 'AI_SUPPLY_CHAIN',
        severity: 'CRITICAL',
        label: 'UTF-16 Surrogate-Pair Reassembly Prompt-Injection Evasion',
        maskedPreview: stripRes.reassemblyDetected
          ? `reassembly(${stripRes.passes}-passes)`
          : 'lone-surrogate',
        fingerprint: fullHash.slice(0, 12),
        remediation: 'Apply multi-pass idempotent Unicode stripping and remove lone UTF-16 surrogates that can reassemble into Unicode Tag payloads.',
      });
    }

    for (const rule of activeRules) {
      if (typeof rule.pathFilter === 'function' && !rule.pathFilter(path)) continue;
      const target = rule.scanCleaned ? cleanedContent : content;
      const flags = rule.regex.flags.includes('g') ? rule.regex.flags : `${rule.regex.flags}g`;
      const rx = new RegExp(rule.regex.source, flags);
      let match;
      while ((match = rx.exec(target)) !== null) {
        const value = match[0];
        if (!value) {
          rx.lastIndex += 1;
          continue;
        }
        if (/^\[REDACTED:[A-Z0-9_-]+\]$/.test(value)) continue;
        if (typeof rule.validator === 'function' && !rule.validator(value)) continue;

        const start = match.index;
        const end = start + value.length;
        const spanSpace = rule.scanCleaned ? 'cleaned' : 'raw';
        const overlaps = spans.some(
          (s) => s.spanSpace === spanSpace && !(end <= s.start || start >= s.end)
        );
        if (!overlaps) {
          spans.push({ start, end, raw: value, rule, spanSpace });
        }
      }
    }

    spans.sort((a, b) => a.start - b.start);
    for (const s of spans) {
      const fullHash = await sha256Hex(`${path}:${lineNum}:${s.rule.id}:${s.raw}`);
      findings.push({
        path,
        line: lineNum,
        ruleId: s.rule.id,
        category: s.rule.category,
        severity: s.rule.severity,
        label: s.rule.label,
        maskedPreview: maskSensitiveValue(s.raw, s.rule.id),
        fingerprint: fullHash.slice(0, 12),
        remediation: s.rule.remediation,
      });
    }
  }

  return findings;
}

export async function scanDiffFiles(files, options = {}) {
  const allFindings = [];
  for (const file of Array.isArray(files) ? files : []) {
    if (!file || file.status === 'removed') continue;
    const filePath = String(file.filename || file.path || 'unknown');
    let addedLines = [];
    if (typeof file.patch === 'string' && file.patch.includes('@@')) {
      addedLines = parseUnifiedPatch(file.patch);
    } else if (typeof file.text === 'string') {
      addedLines = plainTextToAddedLines(file.text);
    } else if (typeof file.patch === 'string') {
      addedLines = plainTextToAddedLines(file.patch);
    }
    const hits = await scanAddedLines(filePath, addedLines, options);
    allFindings.push(...hits);
  }

  const { score, status } = calculateRiskScore(allFindings);
  const auditDigest = await computeAuditDigest(
    { fileCount: Array.isArray(files) ? files.length : 0, tier: options.tier || 'free' },
    allFindings
  );

  return {
    score,
    status,
    findingCount: allFindings.length,
    findings: allFindings,
    auditDigest,
  };
}

export function calculateRiskScore(findings) {
  const weights = { CRITICAL: 35, HIGH: 20, MEDIUM: 10, LOW: 5 };
  let penalty = 0;
  for (const f of findings || []) {
    penalty += weights[f.severity] || 10;
  }
  const score = Math.max(0, 100 - penalty);
  const status = !findings || findings.length === 0 ? 'CLEAN' : score < 70 ? 'CRITICAL' : 'WARN';
  return { score, status };
}

export async function computeAuditDigest(meta = {}, findings = []) {
  const canonical = JSON.stringify({
    meta,
    findings: (findings || []).map((f) => ({
      path: f.path,
      line: f.line,
      ruleId: f.ruleId,
      severity: f.severity,
      fingerprint: f.fingerprint,
    })),
  });
  return (await sha256Hex(canonical)).slice(0, 24);
}

export function formatCheckRunPayload({
  headSha,
  findings = [],
  planTier = 'free',
  repoPrivate = false,
  auditDigest = '',
  docsUrl = 'https://kestreldevtools.site/pr-shield.html',
}) {
  const { score, status } = calculateRiskScore(findings);
  const hasCritical = findings.some((f) => f.severity === 'CRITICAL');
  const hasHigh = findings.some((f) => f.severity === 'HIGH');
  const shouldFail = hasCritical || (hasHigh && (planTier === 'pro' || planTier === 'team'));
  const conclusion = findings.length === 0 ? 'success' : shouldFail ? 'failure' : 'neutral';

  const annotations = findings.slice(0, 50).map((f) => ({
    path: f.path,
    start_line: Math.max(1, Number(f.line || 1)),
    end_line: Math.max(1, Number(f.line || 1)),
    annotation_level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'failure' : 'warning',
    title: `[${f.severity}] ${f.ruleId} — ${f.label}`,
    message: `Zero-Echo detection (masked: ${f.maskedPreview} | fp:${f.fingerprint}). ${f.remediation}`,
  }));

  const rows = findings
    .slice(0, 30)
    .map(
      (f) =>
        `| **${f.severity}** | \`${f.ruleId}\` | \`${f.path}:${f.line}\` | \`${f.maskedPreview}\` | \`${f.fingerprint}\` |`
    )
    .join('\n');

  const summary =
    findings.length === 0
      ? `**Score: 100/100 (CLEAN)** — Zero secrets, PII, or AI supply-chain issues detected in added PR lines.\n\n- **Plan**: \`${planTier.toUpperCase()}\` (${repoPrivate ? 'Private' : 'Public'} repo)\n- **Audit Digest (SHA-256)**: \`${auditDigest}\`\n- **Docs**: ${docsUrl}`
      : `**Score: ${score}/100 (${status})** — Detected **${findings.length}** issue(s). Raw secrets/PII are **never echoed**.\n\n| Severity | Rule | Location | Masked Preview | Fingerprint |\n| :--- | :--- | :--- | :--- | :--- |\n${rows}\n\n- **Plan**: \`${planTier.toUpperCase()}\`\n- **Audit Digest (SHA-256)**: \`${auditDigest}\`\n- **Docs & Policy**: ${docsUrl}`;

  return {
    name: 'Kestrel PR Shield',
    head_sha: headSha,
    status: 'completed',
    conclusion,
    output: {
      title:
        findings.length === 0
          ? 'Zero-Echo Security Gate Passed (100/100)'
          : `Blocked ${findings.length} security finding(s) — Score ${score}/100`,
      summary,
      annotations,
    },
  };
}

export function formatPrCommentMarkdown({
  findings = [],
  planTier = 'free',
  auditDigest = '',
  docsUrl = 'https://kestreldevtools.site/pr-shield.html',
}) {
  const { score, status } = calculateRiskScore(findings);
  const actionUpgradeFooter =
    planTier === 'action'
      ? `\n> **Managed GitHub App**: [Upgrade to Kestrel PR Shield App](${docsUrl}) (\`$19/mo Pro · $49/mo Team org-wide\` — zero workflow YAML across all repos).`
      : '';

  if (findings.length === 0) {
    return `${COMMENT_MARKER}
### Kestrel PR Shield — Security Gate Passed (\`100/100 CLEAN\`)

All previously flagged issues are resolved. Zero raw secrets or PII were logged.
- **Plan**: \`${planTier.toUpperCase()}\` | **Audit Digest**: \`${auditDigest}\` | [Docs](${docsUrl})${actionUpgradeFooter}`;
  }

  const rows = findings
    .slice(0, 25)
    .map(
      (f) =>
        `| **${f.severity}** | \`${f.ruleId}\` | \`${f.path}:${f.line}\` | \`${f.maskedPreview}\` | \`${f.fingerprint}\` |`
    )
    .join('\n');

  return `${COMMENT_MARKER}
### Kestrel PR Shield — Zero-Echo Security Alert (\`${score}/100 ${status}\`)

Detected **${findings.length}** security/compliance finding(s) in added PR lines. **Zero-Echo Guarantee:** raw secrets and PII are never echoed in PR comments or logs.

| Severity | Rule | Location | Masked Preview | Fingerprint |
| :--- | :--- | :--- | :--- | :--- |
${rows}

> **Plan**: \`${planTier.toUpperCase()}\` | **SHA-256 Audit Digest**: \`${auditDigest}\` | [Remediation Docs & Pro Upgrade](${docsUrl})${actionUpgradeFooter}`;
}

function mapSeverityToSarifLevel(severity) {
  const upper = String(severity || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH') return 'error';
  if (upper === 'MEDIUM') return 'warning';
  return 'note';
}

function mapSeverityToSecurityScore(severity) {
  const upper = String(severity || '').toUpperCase();
  if (upper === 'CRITICAL') return '9.5';
  if (upper === 'HIGH') return '7.5';
  if (upper === 'MEDIUM') return '5.0';
  return '3.0';
}

export function formatSarifReport({
  findings = [],
  auditDigest = '',
  docsUrl = 'https://kestreldevtools.site/pr-shield.html',
  toolVersion = '1.0.0',
} = {}) {
  const rules = [];
  const ruleIndexMap = new Map();

  const registerRule = (rule) => {
    const id = String(rule.id || rule.ruleId || 'KESTREL_UNKNOWN');
    if (ruleIndexMap.has(id)) return ruleIndexMap.get(id);
    const severity = String(rule.severity || 'MEDIUM').toUpperCase();
    const label = String(rule.label || id);
    const remediation = String(rule.remediation || 'Review and remediate finding before merging.');
    const category = String(rule.category || 'SECURITY');
    const idx = rules.length;
    ruleIndexMap.set(id, idx);
    rules.push({
      id,
      name: id,
      shortDescription: { text: label },
      fullDescription: { text: remediation },
      helpUri: docsUrl,
      help: { text: remediation, markdown: remediation },
      defaultConfiguration: {
        level: mapSeverityToSarifLevel(severity),
      },
      properties: {
        tags: ['security', 'zero-echo', category],
        precision: 'high',
        'security-severity': mapSeverityToSecurityScore(severity),
      },
    });
    return idx;
  };

  for (const r of [...DLP_RULES, ...SUPPLY_CHAIN_RULES]) {
    registerRule(r);
  }

  const results = (Array.isArray(findings) ? findings : []).map((f) => {
    const ruleId = String(f?.ruleId || 'KESTREL_UNKNOWN');
    const ruleIndex = registerRule({
      id: ruleId,
      severity: f?.severity,
      label: f?.label,
      remediation: f?.remediation,
      category: f?.category,
    });
    const severity = String(f?.severity || 'MEDIUM').toUpperCase();
    const maskedPreview = String(f?.maskedPreview || '***');
    const fingerprint = String(f?.fingerprint || '');
    const remediation = String(f?.remediation || 'Review and remediate finding before merging.');
    const startLine = Math.max(1, Number(f?.line) || 1);
    const rawPath = String(f?.path || 'unknown').replace(/\\/g, '/').replace(/^\.\//, '');
    const uri = rawPath || 'unknown';

    return {
      ruleId,
      ruleIndex,
      level: mapSeverityToSarifLevel(severity),
      message: {
        text: `[${severity}] ${ruleId}: Zero-Echo detection (masked: ${maskedPreview} | fp:${fingerprint}). ${remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine,
            },
          },
        },
      ],
      partialFingerprints: {
        'kestrel/v1': fingerprint,
      },
      fingerprints: {
        'kestrel/v1': fingerprint,
      },
    };
  });

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Kestrel PR Shield',
            version: toolVersion,
            informationUri: docsUrl,
            rules,
          },
        },
        results,
        properties: {
          auditDigest: String(auditDigest || ''),
          zeroEcho: true,
        },
      },
    ],
  };
}
