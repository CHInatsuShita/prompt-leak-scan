#!/usr/bin/env node
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const CLI_PATH = path.resolve(__dirname, '../bin/prompt-leak-scan.mjs');

const BATCH_SIZE = 50;
const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB per file safeguard
const BINARY_SNIFF_BYTES = 8192;
const MAX_SUMMARY_ROWS = 100;
const MAX_ANNOTATIONS = 25;

export const IGNORED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.output',
  '.cache',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.tox',
  '.terraform',
  'target',
  '.idea',
  '.vscode',
]);

export const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.tiff',
  '.tif',
  '.avif',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp3',
  '.mp4',
  '.wav',
  '.flac',
  '.ogg',
  '.avi',
  '.mov',
  '.mkv',
  '.webm',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.bin',
  '.wasm',
  '.pyc',
  '.pyo',
  '.class',
  '.jar',
  '.o',
  '.a',
  '.sqlite',
  '.sqlite3',
  '.db',
  '.ds_store',
]);

export function parseBooleanInput(rawValue, defaultValue, inputName) {
  if (rawValue === undefined || rawValue === null || String(rawValue).trim() === '') {
    return defaultValue;
  }
  const normalized = String(rawValue).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no') {
    return false;
  }
  throw new Error(`Invalid boolean value for "${inputName}": "${rawValue}" (expected "true" or "false")`);
}

export async function parsePathInput(rawPath, cwd = process.cwd()) {
  const trimmed = String(rawPath ?? '.').trim();
  if (!trimmed) {
    return ['.'];
  }

  // If the entire trimmed string resolves directly to an existing path (e.g. contains a comma), keep it intact.
  try {
    await fs.stat(path.resolve(cwd, trimmed));
    return [trimmed];
  } catch {
    // Fall through to split multiple paths separated by newlines or commas.
  }

  const parts = trimmed
    .split(/[\r\n,]+/)
    .map((segment) => segment.trim())
    .filter(Boolean);

  return parts.length > 0 ? parts : ['.'];
}

export function parseEntitiesInput(rawEntities) {
  if (!rawEntities || !String(rawEntities).trim()) {
    return [];
  }
  return String(rawEntities)
    .split(/[\r\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

export function formatMarkdownCode(value) {
  const safe = escapeMarkdownCell(value);
  if (safe.includes('`')) {
    return `\`\` ${safe} \`\``;
  }
  return `\`${safe}\``;
}

function escapeWorkflowCommandValue(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeWorkflowCommandProperty(value) {
  return escapeWorkflowCommandValue(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

async function isBinaryFile(absPath) {
  const ext = path.extname(absPath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext) || path.basename(absPath) === '.DS_Store') {
    return true;
  }

  const handle = await fs.open(absPath, 'r');
  try {
    const buffer = Buffer.alloc(BINARY_SNIFF_BYTES);
    const { bytesRead } = await handle.read(buffer, 0, BINARY_SNIFF_BYTES, 0);
    for (let i = 0; i < bytesRead; i += 1) {
      if (buffer[i] === 0) {
        return true;
      }
    }
    return false;
  } finally {
    await handle.close();
  }
}

function toDisplayPath(absPath, cwd) {
  const rel = path.relative(cwd, absPath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel.split(path.sep).join('/');
  }
  return absPath.split(path.sep).join('/');
}

/**
 * Recursively collect scannable text files from one or more file/directory paths.
 */
export async function collectTargetFiles(targetInputs, cwd = process.cwd()) {
  const seen = new Set();
  const files = [];
  const skipped = {
    binary: 0,
    tooLarge: 0,
  };

  async function walkDir(dirPath) {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) {
          continue;
        }
        await walkDir(fullPath);
      } else if (entry.isFile()) {
        if (seen.has(fullPath)) {
          continue;
        }
        const stat = await fs.stat(fullPath);
        if (stat.size > MAX_FILE_BYTES) {
          skipped.tooLarge += 1;
          continue;
        }
        if (await isBinaryFile(fullPath)) {
          skipped.binary += 1;
          continue;
        }
        seen.add(fullPath);
        files.push({
          absPath: fullPath,
          displayPath: toDisplayPath(fullPath, cwd),
        });
      }
    }
  }

  for (const rawTarget of targetInputs) {
    const resolved = path.resolve(cwd, rawTarget);
    let stat;
    try {
      stat = await fs.stat(resolved);
    } catch (err) {
      throw new Error(`Target path not found: "${rawTarget}" (${err.code || err.message})`);
    }

    if (stat.isDirectory()) {
      await walkDir(resolved);
    } else if (stat.isFile()) {
      if (!seen.has(resolved)) {
        if (stat.size > MAX_FILE_BYTES) {
          skipped.tooLarge += 1;
          continue;
        }
        if (await isBinaryFile(resolved)) {
          skipped.binary += 1;
          continue;
        }
        seen.add(resolved);
        files.push({
          absPath: resolved,
          displayPath: toDisplayPath(resolved, cwd),
        });
      }
    } else {
      throw new Error(`Unsupported path type (not a file or directory): "${rawTarget}"`);
    }
  }

  return { files, skipped };
}

/**
 * Invoke zero-dependency bin/prompt-leak-scan.mjs in masked --json --no-raw mode.
 */
async function scanBatchWithCli(batch, options, cwd) {
  const args = [CLI_PATH, ...batch.map((f) => f.displayPath), '--json', '--no-raw'];

  if (options.includeIp) {
    args.push('--include-ip');
  }
  if (options.includeDob) {
    args.push('--include-dob');
  }
  for (const entity of options.entities) {
    args.push('--entity', entity);
  }

  let stdout = '';
  let exitCode = 0;
  try {
    const res = await execFileAsync(process.execPath, args, {
      cwd,
      maxBuffer: 50 * 1024 * 1024,
      env: { ...process.env, NO_COLOR: '1' },
    });
    stdout = res.stdout;
  } catch (err) {
    exitCode = typeof err.code === 'number' ? err.code : 2;
    stdout = err.stdout || '';
    if (exitCode !== 1) {
      const stderr = (err.stderr || err.message || '').trim();
      throw new Error(`prompt-leak-scan CLI failed (exit ${exitCode}): ${stderr}`);
    }
  }

  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch (err) {
    throw new Error(`Failed to parse prompt-leak-scan JSON output: ${err.message}`);
  }

  if (Array.isArray(parsed.files)) {
    return parsed.files;
  }
  return [parsed];
}

/**
 * Render a strictly masked Markdown summary for $GITHUB_STEP_SUMMARY.
 */
export function buildStepSummaryMarkdown(summary) {
  const {
    status,
    failOnLeaks,
    filesScanned,
    filesWithLeaks,
    totalFindings,
    categoryCounts,
    findings,
    targetPaths,
  } = summary;

  let heading;
  let statusBadge;
  if (status === 'pass') {
    heading = '## 🛡️ Prompt Leak Scan — ✅ PASS';
    statusBadge = '✅ PASS';
  } else if (failOnLeaks) {
    heading = '## 🛡️ Prompt Leak Scan — ❌ FAIL';
    statusBadge = '❌ FAIL';
  } else {
    heading = '## 🛡️ Prompt Leak Scan — ⚠️ LEAKS DETECTED (non-blocking)';
    statusBadge = '⚠️ FAIL (non-blocking)';
  }

  const lines = [
    heading,
    '',
    '| Status | Files Scanned | Files With Leaks | Total Leaks | Fail on Leaks |',
    '| :--- | :---: | :---: | :---: | :---: |',
    `| ${statusBadge} | \`${filesScanned}\` | \`${filesWithLeaks}\` | \`${totalFindings}\` | \`${failOnLeaks}\` |`,
    '',
  ];

  const targetList = targetPaths.map((p) => formatMarkdownCode(p)).join(', ');
  lines.push(`**Target:** ${targetList}`, '');

  if (totalFindings === 0) {
    lines.push(
      `No leaked API keys, JWTs, credentialed URLs, private keys, or PII were detected across **${filesScanned}** scanned file(s).`,
      '',
    );
  } else {
    const activeCategories = Object.entries(categoryCounts)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1]);

    if (activeCategories.length > 0) {
      const breakdown = activeCategories
        .map(([cat, count]) => `${formatMarkdownCode(cat)}: **${count}**`)
        .join(' · ');
      lines.push(`**Breakdown by category:** ${breakdown}`, '');
    }

    lines.push(
      '### Detected Leaks (Masked — Zero Raw Secrets Logged)',
      '',
      '| File | Location | Token | Rule | Masked Value |',
      '| :--- | :--- | :--- | :--- | :--- |',
    );

    const visible = findings.slice(0, MAX_SUMMARY_ROWS);
    for (const item of visible) {
      lines.push(
        `| ${formatMarkdownCode(item.fileName)} | ${formatMarkdownCode(item.location)} | ${formatMarkdownCode(item.token)} | ${formatMarkdownCode(`${item.category}/${item.rule}`)} | ${formatMarkdownCode(item.masked)} |`,
      );
    }

    if (findings.length > MAX_SUMMARY_ROWS) {
      lines.push(
        '',
        `_Showing first ${MAX_SUMMARY_ROWS} of ${findings.length} masked findings._`,
      );
    }

    lines.push(
      '',
      '> **Tip:** Scrub prompts locally before committing with `node bin/prompt-leak-scan.mjs <file> --scrub`, or use [PromptScrub](https://promptscrub.pages.dev) in your browser for offline deterministic anonymization and 1-click AI response re-hydration.',
      '',
    );
  }

  return `${lines.join('\n')}\n`;
}

async function writeGithubOutputs(outputFile, outputs) {
  if (!outputFile) {
    return;
  }
  const lines = Object.entries(outputs).map(([key, value]) => `${key}=${value}`);
  await fs.appendFile(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function emitAnnotations(findings, failOnLeaks, log) {
  const level = failOnLeaks ? 'error' : 'warning';
  const visible = findings.slice(0, MAX_ANNOTATIONS);

  for (const item of visible) {
    const props = [`file=${escapeWorkflowCommandProperty(item.fileName)}`];
    if (Number.isInteger(item.line) && item.line > 0) {
      props.push(`line=${item.line}`);
      if (Number.isInteger(item.column) && item.column > 0) {
        props.push(`col=${item.column}`);
      }
    }
    props.push(`title=${escapeWorkflowCommandProperty(`Prompt Leak Scan: ${item.category}/${item.rule}`)}`);
    const message = escapeWorkflowCommandValue(
      `Detected ${item.token} (${item.category}/${item.rule}) at ${item.location} — masked: ${item.masked}`,
    );
    log(`::${level} ${props.join(',')}::${message}`);
  }

  if (findings.length > MAX_ANNOTATIONS) {
    log(
      `::notice::${findings.length - MAX_ANNOTATIONS} additional masked leak(s) omitted from inline annotations (see step summary).`,
    );
  }
}

export async function runAction(env = process.env, options = {}) {
  const cwd = options.cwd || process.cwd();
  const log = options.log || ((line) => console.log(line));
  const errorLog = options.errorLog || ((line) => console.error(line));

  const targetPaths = await parsePathInput(env.INPUT_PATH ?? '.', cwd);
  const failOnLeaks = parseBooleanInput(env.INPUT_FAIL_ON_LEAKS, true, 'fail-on-leaks');
  const includeIp = parseBooleanInput(env.INPUT_INCLUDE_IP, false, 'include-ip');
  const includeDob = parseBooleanInput(env.INPUT_INCLUDE_DOB, false, 'include-dob');
  const entities = parseEntitiesInput(env.INPUT_ENTITIES);
  const writeSummary = parseBooleanInput(env.INPUT_WRITE_SUMMARY, true, 'write-summary');

  const { files, skipped } = await collectTargetFiles(targetPaths, cwd);

  const reports = [];
  for (let i = 0; i < files.length; i += BATCH_SIZE) {
    const batch = files.slice(i, i + BATCH_SIZE);
    const batchReports = await scanBatchWithCli(
      batch,
      { includeIp, includeDob, entities },
      cwd,
    );
    reports.push(...batchReports);
  }

  const categoryCounts = {};
  const allFindings = [];
  let filesWithLeaks = 0;

  for (const report of reports) {
    const fileFindings = Array.isArray(report.findings) ? report.findings : [];
    if (fileFindings.length > 0) {
      filesWithLeaks += 1;
    }
    for (const f of fileFindings) {
      categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
      allFindings.push({
        fileName: report.fileName,
        location: f.location,
        line: f.line,
        column: f.column,
        token: f.token,
        category: f.category,
        rule: f.rule,
        masked: f.masked,
      });
    }
  }

  const filesScanned = reports.length;
  const totalFindings = allFindings.length;
  const status = totalFindings === 0 ? 'pass' : 'fail';

  const summaryData = {
    status,
    failOnLeaks,
    filesScanned,
    filesWithLeaks,
    totalFindings,
    categoryCounts,
    findings: allFindings,
    targetPaths,
    skipped,
  };

  // Write $GITHUB_OUTPUT before exiting so downstream steps always receive outputs.
  await writeGithubOutputs(env.GITHUB_OUTPUT, {
    'leaks-found': String(totalFindings),
    'files-scanned': String(filesScanned),
    status,
  });

  // Write masked Markdown table to $GITHUB_STEP_SUMMARY when requested.
  const summaryMarkdown = buildStepSummaryMarkdown(summaryData);
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(env.GITHUB_STEP_SUMMARY, summaryMarkdown, 'utf8');
  }

  // Strictly masked console output (never echoes raw secrets).
  log(`Prompt Leak Scan complete: status=${status.toUpperCase()} | files=${filesScanned} | leaks=${totalFindings}`);
  if (skipped.binary > 0 || skipped.tooLarge > 0) {
    log(`Skipped non-scannable files: binary=${skipped.binary}, oversized=${skipped.tooLarge}`);
  }

  if (totalFindings > 0) {
    for (const item of allFindings) {
      log(
        `  ✗ ${item.fileName} (${item.location}) | ${item.token} | ${item.category}/${item.rule} | ${item.masked}`,
      );
    }
    emitAnnotations(allFindings, failOnLeaks, log);
  }

  const exitCode = totalFindings > 0 && failOnLeaks ? 1 : 0;
  if (exitCode !== 0) {
    errorLog(
      `Prompt Leak Scan failed: ${totalFindings} masked leak(s) detected across ${filesWithLeaks} file(s).`,
    );
  }

  return {
    ...summaryData,
    summaryMarkdown,
    exitCode,
  };
}

const isMainModule =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === __filename;

if (isMainModule) {
  runAction(process.env)
    .then((result) => {
      process.exit(result.exitCode);
    })
    .catch((err) => {
      console.error(`::error::Prompt Leak Scan error: ${err.message}`);
      process.exit(2);
    });
}
