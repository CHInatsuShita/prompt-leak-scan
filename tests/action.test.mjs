import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { getDemoPromptPayload } from '../src/scanner.mjs';
import {
  buildStepSummaryMarkdown,
  collectTargetFiles,
  escapeMarkdownCell,
  formatMarkdownCode,
  parseBooleanInput,
  parseEntitiesInput,
  parsePathInput,
  runAction,
} from '../scripts/run-action.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const ACTION_YML_PATH = path.join(REPO_ROOT, 'action.yml');
const RUN_ACTION_PATH = path.join(REPO_ROOT, 'scripts/run-action.mjs');

// Runtime-assembled synthetic secrets so zero static secret literals appear in test source.
const SYNTH_SECRETS = [
  ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
  ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
  ['sk', 'live', '51Nx92KpQz7Lm4Vr8Tb2Yw6Hc9Jd3Kf0Mn'].join('_'),
  ['ghp', '9xK4mN2pQ7rS5tU8vW1yZ3aB6cD0eF4gH2jL'].join('_'),
  ['github', 'pat', '11A2B3C4D5E6F7G8H9I0J1_K2L3M4N5O6P7Q8R9S0T1U2V3'].join('_'),
  'Pr0d_V4ult_9921!',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsyntheticKey',
];

function parseSimpleYamlValue(raw) {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseActionYamlSections(content) {
  const lines = content.split(/\r?\n/);
  const top = {};
  const branding = {};
  const inputs = {};
  const outputs = {};
  let section = null;
  let subKey = null;

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (indent === 0) {
      subKey = null;
      const idx = trimmed.indexOf(':');
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim();
      const val = trimmed.slice(idx + 1).trim();
      if (val) {
        top[key] = parseSimpleYamlValue(val);
        section = null;
      } else {
        section = key;
      }
    } else if (indent === 2 && section) {
      const idx = trimmed.indexOf(':');
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim();
      const val = trimmed.slice(idx + 1).trim();
      if (section === 'branding') {
        branding[key] = parseSimpleYamlValue(val);
      } else if (section === 'inputs') {
        subKey = key;
        inputs[key] = {};
      } else if (section === 'outputs') {
        subKey = key;
        outputs[key] = {};
      } else if (section === 'runs' && val) {
        top[`runs.${key}`] = parseSimpleYamlValue(val);
      }
    } else if (indent === 4 && subKey && (section === 'inputs' || section === 'outputs')) {
      const idx = trimmed.indexOf(':');
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim();
      const val = trimmed.slice(idx + 1).trim();
      const target = section === 'inputs' ? inputs[subKey] : outputs[subKey];
      target[key] = parseSimpleYamlValue(val);
    }
  }

  return { top, branding, inputs, outputs };
}

function parseKeyValueFile(text) {
  const result = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const idx = line.indexOf('=');
    if (idx > 0) {
      result[line.slice(0, idx)] = line.slice(idx + 1);
    }
  }
  return result;
}

describe('action.yml GitHub Actions Marketplace metadata validation', () => {
  it('defines valid Marketplace metadata, branding, inputs, outputs, and safe composite execution', async () => {
    const raw = await fs.readFile(ACTION_YML_PATH, 'utf8');
    const parsed = parseActionYamlSections(raw);

    assert.equal(parsed.top.name, 'Prompt Leak Scan');
    assert.ok(parsed.top.description && parsed.top.description.length > 10);
    assert.ok(
      parsed.top.description.length <= 125,
      `description must be <= 125 chars, got ${parsed.top.description.length}`,
    );
    assert.equal(parsed.top.author, 'CHInatsuShita');
    assert.equal(parsed.branding.icon, 'shield');
    assert.equal(parsed.branding.color, 'green');
    assert.equal(parsed.top['runs.using'], 'composite');

    // Verify all required inputs and exact defaults
    assert.deepEqual(Object.keys(parsed.inputs), [
      'path',
      'fail-on-leaks',
      'include-ip',
      'include-dob',
      'entities',
      'write-summary',
    ]);
    assert.equal(parsed.inputs.path.default, '.');
    assert.equal(parsed.inputs['fail-on-leaks'].default, 'true');
    assert.equal(parsed.inputs['include-ip'].default, 'false');
    assert.equal(parsed.inputs['include-dob'].default, 'false');
    assert.equal(parsed.inputs.entities.default, '');
    assert.equal(parsed.inputs['write-summary'].default, 'true');

    // Verify all required composite outputs map to step outputs
    assert.deepEqual(Object.keys(parsed.outputs), [
      'leaks-found',
      'files-scanned',
      'status',
    ]);
    assert.equal(parsed.outputs['leaks-found'].value, '${{ steps.scan.outputs.leaks-found }}');
    assert.equal(parsed.outputs['files-scanned'].value, '${{ steps.scan.outputs.files-scanned }}');
    assert.equal(parsed.outputs.status.value, '${{ steps.scan.outputs.status }}');

    // Security check: run line must invoke scripts/run-action.mjs and never directly interpolate inputs.*
    const runLine = raw
      .split(/\r?\n/)
      .find((line) => line.trim().startsWith('run:'));
    assert.ok(runLine, 'expected a run: step in action.yml');
    assert.ok(runLine.includes('scripts/run-action.mjs'));
    assert.equal(runLine.includes('inputs.'), false, 'inputs must be passed via env:, not interpolated into run:');

    // Verify scripts/run-action.mjs has shebang and executable bit (100755)
    const stat = await fs.stat(RUN_ACTION_PATH);
    assert.ok((stat.mode & 0o111) !== 0, 'scripts/run-action.mjs must be executable (chmod +x)');
    const scriptHead = (await fs.readFile(RUN_ACTION_PATH, 'utf8')).split(/\r?\n/)[0];
    assert.equal(scriptHead, '#!/usr/bin/env node');
  });
});

describe('scripts/run-action.mjs helpers and execution', () => {
  it('parses boolean, path, entity, and markdown helpers safely', async () => {
    assert.equal(parseBooleanInput('true', false, 'x'), true);
    assert.equal(parseBooleanInput('FALSE', true, 'x'), false);
    assert.equal(parseBooleanInput('', true, 'x'), true);
    assert.throws(() => parseBooleanInput('maybe', true, 'fail-on-leaks'), /Invalid boolean/);

    assert.deepEqual(parseEntitiesInput('Meridian Health:COMPANY, Project Nova:PROJECT'), [
      'Meridian Health:COMPANY',
      'Project Nova:PROJECT',
    ]);
    assert.deepEqual(parseEntitiesInput(''), []);

    assert.equal(escapeMarkdownCell('a|b\nc'), 'a\\|b c');
    assert.equal(formatMarkdownCode('foo`bar|baz'), '`` foo`bar\\|baz ``');

    const md = buildStepSummaryMarkdown({
      status: 'pass',
      failOnLeaks: true,
      filesScanned: 3,
      filesWithLeaks: 0,
      totalFindings: 0,
      categoryCounts: {},
      findings: [],
      targetPaths: ['prompts'],
    });
    assert.ok(md.includes('PASS'));
    assert.ok(md.includes('| `3` | `0` | `0` | `true` |'));
  });

  it('scans a clean directory, skips .git/node_modules/binary files, and writes PASS outputs & summary', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pls-action-clean-'));
    try {
      const scanDir = path.join(tmpDir, 'fixtures');
      await fs.mkdir(path.join(scanDir, '.git'), { recursive: true });
      await fs.mkdir(path.join(scanDir, 'node_modules/pkg'), { recursive: true });

      await fs.writeFile(
        path.join(scanDir, 'prompt.md'),
        'Summarize Q4 latency metrics. Placeholder: ${API_KEY}\n',
        'utf8',
      );
      await fs.writeFile(
        path.join(scanDir, 'config.json'),
        JSON.stringify({ service: 'docs-bot', mode: 'safe' }, null, 2),
        'utf8',
      );
      // Binary file with NUL bytes and .png extension must be skipped
      await fs.writeFile(path.join(scanDir, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]));
      await fs.writeFile(path.join(scanDir, 'blob.dat'), Buffer.from([0x41, 0x42, 0x00, 0x43]));
      // Ignored dirs must be skipped even if they contain synthetic leaks
      await fs.writeFile(path.join(scanDir, '.git/ignored.txt'), getDemoPromptPayload(), 'utf8');
      await fs.writeFile(path.join(scanDir, 'node_modules/pkg/ignored.txt'), getDemoPromptPayload(), 'utf8');

      const outFile = path.join(tmpDir, 'github_output.txt');
      const summaryFile = path.join(tmpDir, 'github_summary.md');

      const { files, skipped } = await collectTargetFiles(['fixtures'], tmpDir);
      assert.equal(files.length, 2);
      assert.equal(skipped.binary, 2);

      const logs = [];
      const res = await runAction(
        {
          INPUT_PATH: 'fixtures',
          INPUT_FAIL_ON_LEAKS: 'true',
          INPUT_WRITE_SUMMARY: 'true',
          GITHUB_OUTPUT: outFile,
          GITHUB_STEP_SUMMARY: summaryFile,
        },
        { cwd: tmpDir, log: (m) => logs.push(m), errorLog: (m) => logs.push(m) },
      );

      assert.equal(res.exitCode, 0);
      assert.equal(res.status, 'pass');
      assert.equal(res.filesScanned, 2);
      assert.equal(res.totalFindings, 0);

      const outputs = parseKeyValueFile(await fs.readFile(outFile, 'utf8'));
      assert.deepEqual(outputs, {
        'leaks-found': '0',
        'files-scanned': '2',
        status: 'pass',
      });

      const summary = await fs.readFile(summaryFile, 'utf8');
      assert.ok(summary.includes('PASS'));
      assert.ok(summary.includes('**2** scanned file(s)'));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('blocks on synthetic leaks (exit 1), masks 100% of raw secrets in logs & summary, and supports fail-on-leaks=false', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pls-action-leaky-'));
    try {
      const leakyFile = path.join(tmpDir, 'incident.log');
      await fs.writeFile(leakyFile, getDemoPromptPayload(), 'utf8');

      // 1. Blocking mode via real child process execution of scripts/run-action.mjs
      const outBlocking = path.join(tmpDir, 'out-blocking.txt');
      const sumBlocking = path.join(tmpDir, 'sum-blocking.md');

      let code = 0;
      let stdout = '';
      let stderr = '';
      try {
        const res = await execFileAsync(process.execPath, [RUN_ACTION_PATH], {
          cwd: tmpDir,
          env: {
            ...process.env,
            INPUT_PATH: 'incident.log',
            INPUT_FAIL_ON_LEAKS: 'true',
            INPUT_WRITE_SUMMARY: 'true',
            GITHUB_OUTPUT: outBlocking,
            GITHUB_STEP_SUMMARY: sumBlocking,
          },
        });
        stdout = res.stdout;
        stderr = res.stderr;
      } catch (err) {
        code = err.code;
        stdout = err.stdout || '';
        stderr = err.stderr || '';
      }

      assert.equal(code, 1);
      const outputsBlocking = parseKeyValueFile(await fs.readFile(outBlocking, 'utf8'));
      assert.equal(outputsBlocking.status, 'fail');
      assert.equal(outputsBlocking['files-scanned'], '1');
      assert.ok(Number(outputsBlocking['leaks-found']) >= 14);

      const summaryBlocking = await fs.readFile(sumBlocking, 'utf8');
      assert.ok(summaryBlocking.includes('FAIL'));
      assert.ok(summaryBlocking.includes('[AWS_KEY_01]'));
      assert.ok(summaryBlocking.includes('[STRIPE_KEY_01]'));
      assert.ok(summaryBlocking.includes('[PEM_KEY_01]'));
      assert.ok(stdout.includes('::error file=incident.log'));

      // Security invariant: ZERO raw secrets may appear in stdout, stderr, output, or step summary
      const allSurfaces = `${stdout}\n${stderr}\n${summaryBlocking}\n${JSON.stringify(outputsBlocking)}`;
      for (const secret of SYNTH_SECRETS) {
        assert.equal(
          allSurfaces.includes(secret),
          false,
          `raw secret "${secret.slice(0, 8)}..." leaked into Action output or summary`,
        );
      }

      // 2. Non-blocking mode (fail-on-leaks=false) exits 0 while still reporting leaks & status=fail
      const outNonBlocking = path.join(tmpDir, 'out-nonblocking.txt');
      const sumNonBlocking = path.join(tmpDir, 'sum-nonblocking.md');
      const nbRes = await execFileAsync(process.execPath, [RUN_ACTION_PATH], {
        cwd: tmpDir,
        env: {
          ...process.env,
          INPUT_PATH: 'incident.log',
          INPUT_FAIL_ON_LEAKS: 'false',
          INPUT_WRITE_SUMMARY: 'true',
          GITHUB_OUTPUT: outNonBlocking,
          GITHUB_STEP_SUMMARY: sumNonBlocking,
        },
      });
      assert.ok(nbRes.stdout.includes('::warning file=incident.log'));

      const outputsNB = parseKeyValueFile(await fs.readFile(outNonBlocking, 'utf8'));
      assert.equal(outputsNB.status, 'fail');
      assert.equal(outputsNB['files-scanned'], '1');
      assert.ok(Number(outputsNB['leaks-found']) >= 14);

      const summaryNB = await fs.readFile(sumNonBlocking, 'utf8');
      assert.ok(summaryNB.includes('non-blocking'));
      for (const secret of SYNTH_SECRETS) {
        assert.equal(summaryNB.includes(secret), false);
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports include-ip, include-dob, comma-separated entities, write-summary=false, and multi-path inputs', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pls-action-opts-'));
    try {
      const f1 = path.join(tmpDir, 'a.txt');
      const f2 = path.join(tmpDir, 'b.txt');
      await fs.writeFile(
        f1,
        'Server 198.51.100.42 | Patient DOB: 1986-09-14 | Client: Meridian Health\n',
        'utf8',
      );
      await fs.writeFile(f2, 'Internal codename: Project Nova\n', 'utf8');

      const paths = await parsePathInput('a.txt, b.txt', tmpDir);
      assert.deepEqual(paths, ['a.txt', 'b.txt']);

      const outFile = path.join(tmpDir, 'out.txt');
      const summaryFile = path.join(tmpDir, 'summary.md');

      const res = await runAction(
        {
          INPUT_PATH: 'a.txt, b.txt',
          INPUT_FAIL_ON_LEAKS: 'false',
          INPUT_INCLUDE_IP: 'true',
          INPUT_INCLUDE_DOB: 'true',
          INPUT_ENTITIES: 'Meridian Health:COMPANY, Project Nova:PROJECT',
          INPUT_WRITE_SUMMARY: 'false',
          GITHUB_OUTPUT: outFile,
          GITHUB_STEP_SUMMARY: summaryFile,
        },
        { cwd: tmpDir, log: () => {}, errorLog: () => {} },
      );

      assert.equal(res.exitCode, 0);
      assert.equal(res.filesScanned, 2);
      assert.equal(res.totalFindings, 4);
      assert.equal(res.status, 'fail');
      assert.equal(res.categoryCounts.ip, 1);
      assert.equal(res.categoryCounts.dob, 1);
      assert.equal(res.categoryCounts.custom, 2);

      // Summary file must NOT have been created when write-summary=false
      await assert.rejects(() => fs.access(summaryFile));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails cleanly with exit code 2 when target path does not exist', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'pls-action-missing-'));
    try {
      let exitCode = 0;
      let stderr = '';
      try {
        await execFileAsync(process.execPath, [RUN_ACTION_PATH], {
          cwd: tmpDir,
          env: {
            ...process.env,
            INPUT_PATH: 'does-not-exist-dir',
          },
        });
      } catch (err) {
        exitCode = err.code;
        stderr = err.stderr || '';
      }
      assert.equal(exitCode, 2);
      assert.ok(stderr.includes('Target path not found'));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
