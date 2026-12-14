#!/usr/bin/env node
/**
 * Zero-dependency GitHub Action entrypoint for Kestrel PR Shield.
 * Uses the exact same Zero-Echo scanner engine as the Cloudflare Worker GitHub App.
 */
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import {
  COMMENT_MARKER,
  formatPrCommentMarkdown,
  scanDiffFiles,
} from './scanner.mjs';

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function readInput(name, fallback = '') {
  const key = `INPUT_${name.toUpperCase()}`;
  return (process.env[key] ?? fallback).trim();
}

function escapeAnnotation(msg) {
  return String(msg || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function parseGitDiffToFiles(diffText) {
  const files = [];
  const chunks = String(diffText || '').split(/^diff --git /m).slice(1);
  for (const chunk of chunks) {
    const match = /a\/.+? b\/([^\r\n]+)/.exec(chunk);
    if (!match) continue;
    const filename = match[1].trim();
    const hunkIdx = chunk.indexOf('@@ ');
    if (hunkIdx === -1) continue;
    files.push({ filename, patch: chunk.slice(hunkIdx) });
  }
  return files;
}

async function loadPrFiles(token, repoFull, prNumber) {
  if (token && repoFull && prNumber) {
    const res = await fetch(
      `https://api.github.com/repos/${repoFull}/pulls/${prNumber}/files?per_page=100`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'kestrel-pr-shield-action/1.0.0',
        },
      }
    );
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) return data;
    }
  }

  // Fallback to local git diff
  try {
    const diff = execFileSync('git', ['diff', '--unified=0', 'HEAD~1..HEAD'], {
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
    });
    return parseGitDiffToFiles(diff);
  } catch {
    return [];
  }
}

async function upsertPrComment(token, repoFull, prNumber, markdown, hasFindings) {
  if (!token || !repoFull || !prNumber) return;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'kestrel-pr-shield-action/1.0.0',
    'Content-Type': 'application/json',
  };

  const listRes = await fetch(
    `https://api.github.com/repos/${repoFull}/issues/${prNumber}/comments?per_page=50`,
    { headers }
  );
  let existing = null;
  if (listRes.ok) {
    const comments = await listRes.json();
    if (Array.isArray(comments)) {
      existing = comments.find((c) => typeof c?.body === 'string' && c.body.includes(COMMENT_MARKER));
    }
  }

  if (existing?.id) {
    await fetch(`https://api.github.com/repos/${repoFull}/issues/comments/${existing.id}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ body: markdown }),
    });
    return;
  }

  if (hasFindings) {
    await fetch(`https://api.github.com/repos/${repoFull}/issues/${prNumber}/comments`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ body: markdown }),
    });
  }
}

async function main() {
  const token = readInput('github-token', process.env.GITHUB_TOKEN || '');
  const failOn = readInput('fail-on', 'critical').toLowerCase();
  const includeSupplyChain = readInput('supply-chain', 'true').toLowerCase() !== 'false';
  const postComment = readInput('post-comment', 'true').toLowerCase() !== 'false';

  const repoFull = process.env.GITHUB_REPOSITORY || '';
  let prNumber = null;
  if (process.env.GITHUB_EVENT_PATH && fs.existsSync(process.env.GITHUB_EVENT_PATH)) {
    try {
      const evt = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
      prNumber = evt?.pull_request?.number || evt?.number || null;
    } catch {
      prNumber = null;
    }
  }

  const files = await loadPrFiles(token, repoFull, prNumber);
  const scan = await scanDiffFiles(files, { tier: 'pro', includeSupplyChain });

  for (const f of scan.findings) {
    const level = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning';
    const msg = `[${f.severity}] ${f.ruleId} (masked: ${f.maskedPreview} | fp:${f.fingerprint}) — ${f.remediation}`;
    console.log(`::${level} file=${f.path},line=${f.line}::${escapeAnnotation(msg)}`);
  }

  const markdown = formatPrCommentMarkdown({
    findings: scan.findings,
    planTier: 'action',
    auditDigest: scan.auditDigest,
  });

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    const out = [
      `score=${scan.score}`,
      `status=${scan.status}`,
      `finding-count=${scan.findingCount}`,
      `audit-digest=${scan.auditDigest}`,
    ].join('\n');
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `${out}\n`, 'utf8');
  }

  if (postComment && prNumber) {
    await upsertPrComment(token, repoFull, prNumber, markdown, scan.findingCount > 0);
  }

  console.log(
    `Kestrel PR Shield completed: score=${scan.score}/100 status=${scan.status} findings=${scan.findingCount} digest=${scan.auditDigest}`
  );

  const thresholdMap = { critical: 4, high: 3, medium: 2, low: 1, none: 99 };
  const threshold = thresholdMap[failOn] ?? 4;
  const shouldFail = scan.findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
  if (shouldFail) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`Kestrel PR Shield Action error: ${err?.message || err}`);
  process.exitCode = 1;
});
