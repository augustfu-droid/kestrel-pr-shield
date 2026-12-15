import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  COMMENT_MARKER,
  formatPrCommentMarkdown,
  formatSarifReport,
  scanDiffFiles,
} from '../src/scanner.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');
const ACTION_ENTRY = path.join(PROJECT_ROOT, 'src', 'action-entry.mjs');
const ACTION_YML = path.join(PROJECT_ROOT, 'action.yml');

// Synthetic fixtures constructed dynamically so no literal secret sits in source
const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
const FAKE_GH = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
const FAKE_OPENAI = 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456';
const FAKE_CARD = '4532' + ' 0151 1283 0366';
const FAKE_IBAN = 'DE89' + ' 3704 0044 0532 0130 00';
const FAKE_SSN = '123-' + '45-' + '6789';

test('formatSarifReport emits valid SARIF 2.1.0, enforces startLine >= 1, and preserves Zero-Echo', async () => {
  const patch = [
    '@@ -1,1 +1,4 @@',
    `+const aws = "${FAKE_AWS}";`,
    `+const gh = "${FAKE_GH}";`,
    `+const card = "${FAKE_CARD}";`,
    `+const ssn = "${FAKE_SSN}"; // ${FAKE_OPENAI} ${FAKE_IBAN}`,
  ].join('\n');

  const scan = await scanDiffFiles([{ filename: 'src/secrets.js', patch }], { tier: 'pro' });
  assert.ok(scan.findingCount >= 6);

  // Inject edge-case line numbers (0, negative, NaN) to verify startLine >= 1 clamping
  const mutatedFindings = scan.findings.map((f, idx) =>
    idx === 0 ? { ...f, line: 0 } : idx === 1 ? { ...f, line: -5 } : idx === 2 ? { ...f, line: undefined } : f
  );

  const sarif = formatSarifReport({
    findings: mutatedFindings,
    auditDigest: scan.auditDigest,
  });

  assert.equal(sarif.version, '2.1.0');
  assert.match(sarif.$schema, /sarif.*2\.1\.0/i);
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'Kestrel PR Shield');
  assert.ok(Array.isArray(run.tool.driver.rules) && run.tool.driver.rules.length > 0);
  assert.equal(run.properties.auditDigest, scan.auditDigest);
  assert.equal(run.properties.zeroEcho, true);
  assert.equal(run.results.length, mutatedFindings.length);

  for (let i = 0; i < run.results.length; i += 1) {
    const res = run.results[i];
    const orig = mutatedFindings[i];
    assert.equal(res.ruleId, orig.ruleId);
    assert.ok(res.ruleIndex >= 0 && res.ruleIndex < run.tool.driver.rules.length);
    const startLine = res.locations[0].physicalLocation.region.startLine;
    assert.ok(Number.isInteger(startLine) && startLine >= 1, `Expected startLine >= 1, got ${startLine}`);
    assert.ok(res.message.text.includes(orig.ruleId));
    assert.ok(res.message.text.includes(orig.severity));
    assert.ok(res.message.text.includes(orig.maskedPreview));
    assert.ok(res.message.text.includes(orig.fingerprint));
    assert.ok(res.message.text.includes(orig.remediation));
    assert.equal(res.fingerprints['kestrel/v1'], orig.fingerprint);
  }

  const serialized = JSON.stringify(sarif);
  for (const secret of [FAKE_AWS, FAKE_GH, FAKE_OPENAI, FAKE_CARD, FAKE_IBAN, FAKE_SSN]) {
    assert.equal(serialized.includes(secret), false, `SARIF Zero-Echo violated for ${secret}`);
  }
});

test('formatPrCommentMarkdown appends 1-line Pro/Team GitHub App footer only for action tier', () => {
  const cleanAction = formatPrCommentMarkdown({
    findings: [],
    planTier: 'action',
    auditDigest: 'digest-clean-123',
  });
  assert.ok(cleanAction.startsWith(COMMENT_MARKER));
  assert.ok(cleanAction.includes('https://kestreldevtools.site/pr-shield.html'));
  assert.ok(cleanAction.includes('$19/mo Pro'));
  assert.ok(cleanAction.includes('$49/mo Team'));

  const findingsAction = formatPrCommentMarkdown({
    findings: [
      {
        path: 'src/app.js',
        line: 3,
        ruleId: 'SECRET_AWS_ACCESS_KEY',
        severity: 'CRITICAL',
        maskedPreview: 'AKIA************',
        fingerprint: 'abcdef123456',
      },
    ],
    planTier: 'action',
    auditDigest: 'digest-alert-456',
  });
  assert.ok(findingsAction.includes('https://kestreldevtools.site/pr-shield.html'));
  assert.ok(findingsAction.includes('$19/mo Pro'));
  assert.ok(findingsAction.includes('$49/mo Team'));
  assert.equal(findingsAction.includes(FAKE_AWS), false);

  const proComment = formatPrCommentMarkdown({
    findings: [],
    planTier: 'pro',
    auditDigest: 'digest-pro-789',
  });
  assert.equal(proComment.includes('$19/mo Pro'), false);
});

test('action.yml preserves node20 runtime and declares sarif-file input and output', () => {
  const yml = fs.readFileSync(ACTION_YML, 'utf8');
  assert.match(yml, /using:\s*'node20'/);
  assert.match(yml, /\bsarif-file:/);
});

test('action-entry.mjs writes BOM-free SARIF 2.1.0 under both INPUT_SARIF-FILE and INPUT_SARIF_FILE', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kestrel-sarif-'));
  try {
    // Initialize a temporary git repo with 2 commits so local git diff fallback scans added lines
    const gitOpts = { cwd: tmpRoot, stdio: 'pipe' };
    execFileSync('git', ['init'], gitOpts);
    execFileSync('git', ['config', 'user.name', 'Kestrel DevTools'], gitOpts);
    execFileSync('git', ['config', 'user.email', 'augustfu-droid@users.noreply.github.com'], gitOpts);
    fs.writeFileSync(path.join(tmpRoot, 'app.js'), 'export const ok = true;\n', 'utf8');
    execFileSync('git', ['add', 'app.js'], gitOpts);
    execFileSync('git', ['commit', '-m', 'init'], gitOpts);

    fs.writeFileSync(
      path.join(tmpRoot, 'app.js'),
      `export const ok = true;\nexport const k = "${FAKE_AWS}";\n`,
      'utf8'
    );
    execFileSync('git', ['add', 'app.js'], gitOpts);
    execFileSync('git', ['commit', '-m', 'add synthetic key'], gitOpts);

    // 1. GitHub Actions hyphenated env: INPUT_SARIF-FILE
    const out1 = path.join(tmpRoot, 'gh-output-1.txt');
    const sum1 = path.join(tmpRoot, 'gh-summary-1.md');
    const res1 = spawnSync(process.execPath, [ACTION_ENTRY], {
      cwd: tmpRoot,
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_TOKEN: '',
        GITHUB_REPOSITORY: '',
        GITHUB_EVENT_PATH: '',
        GITHUB_OUTPUT: out1,
        GITHUB_STEP_SUMMARY: sum1,
        'INPUT_FAIL-ON': 'critical',
        'INPUT_POST-COMMENT': 'false',
        'INPUT_SARIF-FILE': 'reports/nested/hyphen.sarif',
      },
    });
    assert.equal(res1.status, 1, `Expected exit 1 on critical finding, stderr=${res1.stderr}`);
    assert.equal(res1.stdout.includes(FAKE_AWS), false, 'stdout must obey Zero-Echo');

    const sarifPath1 = path.join(tmpRoot, 'reports', 'nested', 'hyphen.sarif');
    assert.equal(fs.existsSync(sarifPath1), true, 'Expected nested SARIF file from INPUT_SARIF-FILE');
    const rawBuf1 = fs.readFileSync(sarifPath1);
    assert.equal(rawBuf1[0] === 0xef && rawBuf1[1] === 0xbb && rawBuf1[2] === 0xbf, false, 'Must be BOM-free UTF-8');
    const rawStr1 = rawBuf1.toString('utf8');
    assert.equal(rawStr1.includes(FAKE_AWS), false, 'SARIF file must obey Zero-Echo');
    const parsed1 = JSON.parse(rawStr1);
    assert.equal(parsed1.version, '2.1.0');
    assert.ok(parsed1.runs[0].results.length >= 1);
    assert.equal(parsed1.runs[0].results[0].ruleId, 'SECRET_AWS_ACCESS_KEY');
    assert.ok(parsed1.runs[0].results[0].locations[0].physicalLocation.region.startLine >= 1);

    const ghOut1 = fs.readFileSync(out1, 'utf8');
    assert.match(ghOut1, /^sarif-file=reports\/nested\/hyphen\.sarif$/m);
    const ghSum1 = fs.readFileSync(sum1, 'utf8');
    assert.ok(ghSum1.includes('$19/mo Pro'));
    assert.equal(ghSum1.includes(FAKE_AWS), false);

    // 2. POSIX/Node underscored env: INPUT_SARIF_FILE (with fail-on: none)
    const out2 = path.join(tmpRoot, 'gh-output-2.txt');
    const res2 = spawnSync(process.execPath, [ACTION_ENTRY], {
      cwd: tmpRoot,
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_TOKEN: '',
        GITHUB_REPOSITORY: '',
        GITHUB_EVENT_PATH: '',
        GITHUB_OUTPUT: out2,
        GITHUB_STEP_SUMMARY: '',
        INPUT_FAIL_ON: 'none',
        INPUT_POST_COMMENT: 'false',
        INPUT_SARIF_FILE: 'reports/underscore.sarif',
      },
    });
    assert.equal(res2.status, 0, `Expected exit 0 when fail-on=none, stderr=${res2.stderr}`);
    const sarifPath2 = path.join(tmpRoot, 'reports', 'underscore.sarif');
    assert.equal(fs.existsSync(sarifPath2), true, 'Expected SARIF file from INPUT_SARIF_FILE');
    const parsed2 = JSON.parse(fs.readFileSync(sarifPath2, 'utf8'));
    assert.equal(parsed2.version, '2.1.0');
    assert.ok(parsed2.runs[0].results.length >= 1);
    assert.match(fs.readFileSync(out2, 'utf8'), /^sarif-file=reports\/underscore\.sarif$/m);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('action-entry.mjs rejects sarif-file path traversal, external absolute paths, and cross-drive paths', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kestrel-sarif-sec-'));
  const outsideTarget = path.resolve(tmpRoot, '..', `kestrel-escape-${Date.now()}.sarif`);
  try {
    const invalidPaths = [
      '../escape.sarif',
      '.',
      outsideTarget,
    ];
    if (process.platform === 'win32') {
      const currentDrive = path.parse(tmpRoot).root[0].toUpperCase();
      const altDrive = currentDrive === 'Z' ? 'Y' : 'Z';
      invalidPaths.push(`${altDrive}:\\kestrel-cross-drive\\escape.sarif`);
    }

    for (const badPath of invalidPaths) {
      const res = spawnSync(process.execPath, [ACTION_ENTRY], {
        cwd: tmpRoot,
        encoding: 'utf8',
        env: {
          ...process.env,
          GITHUB_TOKEN: '',
          GITHUB_REPOSITORY: '',
          GITHUB_EVENT_PATH: '',
          GITHUB_OUTPUT: '',
          GITHUB_STEP_SUMMARY: '',
          'INPUT_FAIL-ON': 'none',
          'INPUT_POST-COMMENT': 'false',
          'INPUT_SARIF-FILE': badPath,
        },
      });
      assert.equal(res.status, 1, `Expected exit 1 for unsafe sarif-file "${badPath}"`);
      assert.match(res.stderr, /Invalid sarif-file path outside workspace/);
    }
    assert.equal(fs.existsSync(outsideTarget), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    fs.rmSync(outsideTarget, { force: true });
  }
});
