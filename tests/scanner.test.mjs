import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  getDemoPromptPayload,
  isKnownCardIin,
  isValidIban,
  isValidLuhn,
  maskSecret,
  parseCsvRows,
  scanAndScrubText,
} from '../src/scanner.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/prompt-leak-scan.mjs');

function runCliWithStdin(args, stdinText) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stdout, stderr });
    });
    child.stdin.end(stdinText, 'utf8');
  });
}

// Runtime-assembled synthetic credentials (avoids static secret literals in repository source).
const SYNTH = {
  awsAccess: ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
  awsTemp: ['ASIA', '1234567890ABCDEF'].join(''),
  awsSecret: ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
  stripeLive: ['sk', 'live', '51Nx92KpQz7Lm4Vr8Tb2Yw6Hc9Jd3Kf0Mn'].join('_'),
  stripeWh: ['whsec', '99887766554433221100aabbccddeeff'].join('_'),
  ghClassic: ['ghp', '9xK4mN2pQ7rS5tU8vW1yZ3aB6cD0eF4gH2jL'].join('_'),
  ghFine: ['github', 'pat', '11A2B3C4D5E6F7G8H9I0J1_K2L3M4N5O6P7Q8R9S0T1U2V3'].join('_'),
  jwt: [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiJ1c3JfODQyMSIsImVtYWlsIjoiZWxlbmEudmFuY2VAbWVyaWRpYW5oZWFsdGguaW8ifQ',
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  ].join('.'),
  dbUrl: [
    'postgres://svc_billing:',
    'Pr0d_V4ult_9921!',
    '@db-prod-01.meridianhealth.internal:5432/ledger',
  ].join(''),
  pemBlock: [
    ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join(''),
    'MIIEowIBAAKCAQEAsyntheticPemBodyForUnitTestingOnly00000000000001',
    ['-----END ', 'RSA PRIVATE KEY-----'].join(''),
  ].join('\n'),
};

describe('prompt-leak-scan validators (Luhn, Card IIN, ISO 13616 Mod-97 IBAN)', () => {
  it('validates real Luhn cards and rejects bad checksums and Unix ms timestamps', () => {
    assert.equal(isValidLuhn('4532-0151-1283-0366'), true);
    assert.equal(isValidLuhn('3782-822463-10005'), true);
    assert.equal(isValidLuhn('4532-0151-1283-0367'), false);
    assert.equal(isValidLuhn('4444444444444444'), false);

    assert.equal(isKnownCardIin('4532015112830366'), true);
    assert.equal(isKnownCardIin('378282246310005'), true);
    // 13-digit Unix ms timestamp starting with 17... (even if Luhn-valid!) must NOT look like a card
    assert.equal(isValidLuhn('1766692164002'), true);
    assert.equal(isKnownCardIin('1766692164002'), false);
  });

  it('validates ISO 13616 Mod-97 IBANs with country-specific length enforcement', () => {
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
    assert.equal(isValidIban('GB82 WEST 1234 5698 7654 32'), true);
    assert.equal(isValidIban('FR76 3000 6000 0112 3456 7890 189'), true);
    assert.equal(isValidIban('NL91 ABNA 0417 1643 00'), true);
    // Corrupted check digit
    assert.equal(isValidIban('DE88 3704 0044 0532 0130 00'), false);
    // Wrong length for DE (21 instead of 22)
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 0'), false);
    // Non-IBAN country code
    assert.equal(isValidIban('ZZ98 1234 5678 9012 3456'), false);
  });
});

describe('prompt-leak-scan detection & deterministic anonymization engine', () => {
  it('detects all 11 core secret & PII types in demo payload, masks raw values, and passes zero-leak verification', () => {
    const demo = getDemoPromptPayload();
    const report = scanAndScrubText(demo, { fileName: 'demo.log' });

    assert.equal(report.overallPassed, false);
    assert.equal(report.showRaw, false);
    assert.equal(report.verification.passed, true);
    assert.equal(report.verification.residualCount, 0);

    const rules = new Set(report.findings.map((f) => f.rule));
    for (const expectedRule of [
      'aws_access_key',
      'secret_assignment',
      'stripe_key',
      'github_token',
      'jwt',
      'credentialed_url',
      'private_key_block',
      'us_ssn',
      'email',
      'phone',
      'credit_card',
      'iban',
    ]) {
      assert.ok(rules.has(expectedRule), `expected rule ${expectedRule} to match`);
    }

    // Repeated email must map deterministically to the same [EMAIL_01] token
    const emailMatches = report.findings.filter((f) => f.rule === 'email');
    assert.equal(emailMatches.length, 3);
    assert.equal(emailMatches[0].token, '[EMAIL_01]');
    assert.equal(emailMatches[1].token, '[EMAIL_02]');
    assert.equal(emailMatches[2].token, '[EMAIL_01]');

    // Raw secrets must NEVER appear in default masked report findings or tokenSummary
    const serializedAudit = JSON.stringify({
      findings: report.findings,
      tokenSummary: report.tokenSummary,
    });
    for (const rawSecret of [
      SYNTH.awsAccess,
      SYNTH.awsSecret,
      SYNTH.stripeLive,
      SYNTH.ghClassic,
      SYNTH.ghFine,
      SYNTH.jwt,
      SYNTH.dbUrl,
      'Pr0d_V4ult_9921!',
      '412-88-3904',
      'elena.vance@meridianhealth.io',
      '4532-0151-1283-0366',
      'DE89 3704 0044 0532 0130 00',
    ]) {
      assert.equal(
        serializedAudit.includes(rawSecret),
        false,
        `raw secret "${rawSecret.slice(0, 8)}..." leaked into masked audit JSON`,
      );
      assert.equal(
        report.scrubbedOutput.includes(rawSecret),
        false,
        `raw secret "${rawSecret.slice(0, 8)}..." survived in scrubbedOutput`,
      );
    }

    // Re-scanning scrubbedOutput must return PASS with 0 findings
    const rescan = scanAndScrubText(report.scrubbedOutput, { fileName: 'scrubbed.log' });
    assert.equal(rescan.overallPassed, true);
    assert.equal(rescan.totalFindings, 0);
  });

  it('avoids false positives on invalid SSNs, timestamps, clean URLs, and template placeholders', () => {
    const cleanPrompt = [
      'Timestamp: 1766692164002 at 14:22:01Z (release v2.4.1.0 on 127.0.0.1)',
      'Docs: https://promptscrub.pages.dev and https://example.com/docs?page=2&lang=en',
      'Invalid SSNs: 000-12-3456, 666-12-3456, 901-12-3456, 123-00-4567, 123-45-0000',
      'Bad Luhn card: 4532-0151-1283-0367 | Bad IBAN: DE88 3704 0044 0532 0130 00',
      'Template env: DB_PASSWORD=${DB_PASSWORD} | API_SECRET=<your-secret>',
      'Empty env keys followed by next line:',
      'AWS_SECRET_ACCESS_KEY=',
      'STRIPE_SECRET_KEY=',
    ].join('\n');

    const report = scanAndScrubText(cleanPrompt, { fileName: 'clean.txt' });
    assert.equal(report.overallPassed, true);
    assert.equal(report.totalFindings, 0);
  });

  it('preserves token collision safety and case-insensitive email deduplication', () => {
    const text = [
      'Existing placeholder [EMAIL_01] must not collide.',
      'Contact Alice@Example.org and later alice@example.org.',
    ].join('\n');

    const report = scanAndScrubText(text);
    assert.equal(report.totalFindings, 2);
    assert.equal(report.uniqueFindings, 1);
    assert.equal(report.findings[0].token, '[EMAIL_02]');
    assert.equal(report.findings[1].token, '[EMAIL_02]');
    assert.ok(report.scrubbedOutput.includes('Existing placeholder [EMAIL_01]'));
    assert.ok(report.scrubbedOutput.includes('Contact [EMAIL_02] and later [EMAIL_02].'));
  });

  it('handles structure-aware RFC 4180 CSV scrubbing without breaking quoted commas', () => {
    const csv = [
      'id,email,ssn,iban,salary,password',
      'EMP-1,elena.vance@meridianhealth.io,412-88-3904,DE89 3704 0044 0532 0130 00,"$162,000",Sup3rS3cret!99',
      'EMP-2,elena.vance@meridianhealth.io,218-44-7712,GB82 WEST 1234 5698 7654 32,"$148,500",Sup3rS3cret!99',
    ].join('\n');

    const report = scanAndScrubText(csv, { fileName: 'payroll.csv' });
    assert.equal(report.detectedFormat, 'csv');
    assert.equal(report.overallPassed, false);
    assert.equal(report.verification.passed, true);

    const scrubbedRows = parseCsvRows(report.scrubbedOutput);
    assert.equal(scrubbedRows.length, 3);
    assert.equal(scrubbedRows[0].join(','), 'id,email,ssn,iban,salary,password');
    // Same email & password share deterministic tokens across rows; salary stays intact
    assert.equal(scrubbedRows[1][1], '[EMAIL_01]');
    assert.equal(scrubbedRows[2][1], '[EMAIL_01]');
    assert.equal(scrubbedRows[1][4], '$162,000');
    assert.equal(scrubbedRows[1][5], '[SECRET_01]');
    assert.equal(scrubbedRows[2][5], '[SECRET_01]');
    assert.ok(report.scrubbedOutput.includes('"$162,000"'));
  });

  it('handles structure-aware JSON scrubbing keeping JSON.parse 100% valid with escaped PEM keys', () => {
    const payload = {
      service: 'billing-api',
      auth: {
        awsKey: SYNTH.awsTemp,
        stripeWebhook: SYNTH.stripeWh,
        privateKey: SYNTH.pemBlock,
        db_password: 'ProdPassword#2026',
      },
      customers: [
        { email: 'ops@acme.example', phone: '+44 20 7946 0958', note: 'Primary contact' },
        { email: 'ops@acme.example', note: 'Duplicate contact' },
      ],
    };

    const report = scanAndScrubText(JSON.stringify(payload, null, 2), { fileName: 'config.json' });
    assert.equal(report.detectedFormat, 'json');
    assert.equal(report.jsonValid, true);
    assert.equal(report.verification.passed, true);

    const parsedScrubbed = JSON.parse(report.scrubbedOutput);
    assert.equal(parsedScrubbed.auth.awsKey, '[AWS_KEY_01]');
    assert.equal(parsedScrubbed.auth.stripeWebhook, '[STRIPE_KEY_01]');
    assert.equal(parsedScrubbed.auth.privateKey, '[PEM_KEY_01]');
    assert.equal(parsedScrubbed.auth.db_password, '[SECRET_01]');
    assert.equal(parsedScrubbed.customers[0].email, '[EMAIL_01]');
    assert.equal(parsedScrubbed.customers[1].email, '[EMAIL_01]');
    assert.equal(parsedScrubbed.customers[0].phone, '[PHONE_01]');
    assert.equal(parsedScrubbed.service, 'billing-api');

    const paths = new Set(report.findings.map((f) => f.jsonPath));
    assert.ok(paths.has('$.auth.privateKey'));
    assert.ok(paths.has('$.customers[0].email'));
  });

  it('supports optional IPv4/IPv6, DOB, and longest-first boundary-safe custom entities', () => {
    const text = [
      'Server 198.51.100.42 and IPv6 2001:db8:85a3::8a2e:370:7334 running v1.2.3.4 at 14:22:01.',
      'Patient DOB: 1986-09-14 at Meridian Health (not MeridianHealthcare).',
    ].join('\n');

    const report = scanAndScrubText(text, {
      categories: { ip: true, dob: true, custom: true },
      customEntities: [{ term: 'Meridian Health', labelPrefix: 'COMPANY', caseSensitive: false }],
    });

    assert.ok(report.scrubbedOutput.includes('[IP_01]'));
    assert.ok(report.scrubbedOutput.includes('[IP_02]'));
    assert.ok(report.scrubbedOutput.includes('v1.2.3.4'));
    assert.ok(report.scrubbedOutput.includes('14:22:01'));
    assert.ok(report.scrubbedOutput.includes('DOB: [DOB_01]'));
    assert.ok(report.scrubbedOutput.includes('at [COMPANY_01] (not MeridianHealthcare)'));
  });

  it('masks every secret type safely via maskSecret', () => {
    assert.equal(maskSecret(SYNTH.jwt, 'JWT'), 'eyJ••••.eyJ••••.••••');
    assert.equal(maskSecret(SYNTH.dbUrl, 'CRED_URL'), 'postgres://••••:••••@••••');
    assert.equal(maskSecret('elena.vance@meridianhealth.io', 'EMAIL'), 'e•••@m•••.io');
    assert.equal(maskSecret('412-88-3904', 'SSN'), '•••-••-••04');
    assert.ok(maskSecret(SYNTH.pemBlock, 'PEM_KEY').includes('[MASKED'));
    assert.equal(maskSecret(SYNTH.pemBlock, 'PEM_KEY').includes('MIIEow'), false);
  });
});

describe('prompt-leak-scan CLI exit codes, stdin (-), --scrub, --json, and --no-raw', () => {
  it('runs --demo --json, exits 1, and leaks zero raw secrets into stdout', async () => {
    let stdout = '';
    let code = 0;
    try {
      const res = await execFileAsync(process.execPath, [CLI_PATH, '--demo', '--json']);
      stdout = res.stdout;
    } catch (err) {
      stdout = err.stdout || '';
      code = err.code;
    }
    assert.equal(code, 1);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.overallPassed, false);
    assert.equal(parsed.showRaw, false);
    assert.equal(parsed.scrubbedOutput, undefined);
    assert.equal(stdout.includes(SYNTH.awsAccess), false);
    assert.equal(stdout.includes(SYNTH.stripeLive), false);
    assert.equal(stdout.includes(SYNTH.ghClassic), false);
    assert.equal(stdout.includes(SYNTH.jwt), false);
  });

  it('runs --demo --expect-fail and exits 0', async () => {
    const res = await execFileAsync(process.execPath, [CLI_PATH, '--demo', '--expect-fail']);
    assert.ok(res.stdout.includes('FAIL'));
  });

  it('runs --demo --scrub and pipes clean anonymized output into stdin (-) with exit 0', async () => {
    const scrubRes = await execFileAsync(process.execPath, [CLI_PATH, '--demo', '--scrub']);
    assert.ok(scrubRes.stdout.includes('[AWS_KEY_01]'));
    assert.ok(scrubRes.stdout.includes('[STRIPE_KEY_01]'));
    assert.ok(scrubRes.stdout.includes('[GH_TOKEN_01]'));
    assert.ok(scrubRes.stdout.includes('[EMAIL_01]'));
    assert.ok(scrubRes.stdout.includes('[PEM_KEY_01]'));
    assert.equal(scrubRes.stdout.includes(SYNTH.awsAccess), false);

    const pipeRes = await runCliWithStdin(['-', '--json'], scrubRes.stdout);
    assert.equal(pipeRes.code, 0);
    const parsed = JSON.parse(pipeRes.stdout);
    assert.equal(parsed.overallPassed, true);
    assert.equal(parsed.totalFindings, 0);
  });

  it('supports stdin (-) leak detection (exit 1) and --scrub --fail-on-leak (exit 1)', async () => {
    const leakInput = `AWS_ACCESS_KEY_ID=${SYNTH.awsAccess}\nEmail: dev@corp.example\n`;

    const scanRes = await runCliWithStdin(['-'], leakInput);
    assert.equal(scanRes.code, 1);
    assert.equal(scanRes.stdout.includes(SYNTH.awsAccess), false);
    assert.ok(scanRes.stdout.includes('[AWS_KEY_01]'));

    const scrubStrict = await runCliWithStdin(['-', '--scrub', '--fail-on-leak'], leakInput);
    assert.equal(scrubStrict.code, 1);
    assert.ok(scrubStrict.stdout.includes('AWS_ACCESS_KEY_ID=[AWS_KEY_01]'));
    assert.ok(scrubStrict.stdout.includes('Email: [EMAIL_01]'));
  });

  it('scans multiple files on disk and returns exit 2 on usage errors', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'prompt-leak-scan-'));
    try {
      const cleanFile = path.join(tmpDir, 'clean.txt');
      const dirtyFile = path.join(tmpDir, 'dirty.txt');
      await fs.writeFile(cleanFile, 'Summarize Q4 latency trends with no PII.\n', 'utf8');
      await fs.writeFile(dirtyFile, `Token: ${SYNTH.stripeLive}\n`, 'utf8');

      // Single clean file -> exit 0
      const cleanRes = await execFileAsync(process.execPath, [CLI_PATH, cleanFile, '--json']);
      assert.equal(JSON.parse(cleanRes.stdout).overallPassed, true);

      // Multi-file scan with 1 clean + 1 dirty -> exit 1 + aggregated report
      let multiStdout = '';
      let multiCode = 0;
      try {
        await execFileAsync(process.execPath, [CLI_PATH, cleanFile, dirtyFile, '--json']);
      } catch (err) {
        multiStdout = err.stdout || '';
        multiCode = err.code;
      }
      assert.equal(multiCode, 1);
      const multiReport = JSON.parse(multiStdout);
      assert.equal(multiReport.filesScanned, 2);
      assert.equal(multiReport.filesWithLeaks, 1);
      assert.equal(multiReport.totalFindings, 1);
      assert.equal(multiStdout.includes(SYNTH.stripeLive), false);

      // Usage errors -> exit 2
      for (const badArgs of [
        [],
        ['--unknown-flag'],
        ['--format', 'yaml', cleanFile],
        [path.join(tmpDir, 'does-not-exist.txt')],
        [cleanFile, dirtyFile, '--scrub'],
      ]) {
        let errCode = 0;
        try {
          await execFileAsync(process.execPath, [CLI_PATH, ...badArgs]);
        } catch (err) {
          errCode = err.code;
        }
        assert.equal(errCode, 2, `expected exit code 2 for args: ${badArgs.join(' ')}`);
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports --categories, --include-ip, --entity, --raw opt-in, auth query URLs, and truncated PEM headers', async () => {
    const truncatedPem = ['-----BEGIN ', 'OPENSSH PRIVATE KEY-----'].join('');
    const signedUrl = 'https://files.example.org/export.csv?api_key=live_secret_9876543210';
    const sample = [
      `Fetch ${signedUrl}.`,
      `Header: ${truncatedPem}`,
      'Client: Meridian Health | Host: 198.51.100.42 | Mail: ops@meridianhealth.io',
    ].join('\n');

    // Scan with --include-ip and --entity via stdin
    const scrubRes = await runCliWithStdin(
      ['-', '--include-ip', '--entity', 'Meridian Health:COMPANY', '--scrub'],
      sample,
    );
    assert.equal(scrubRes.code, 0);
    assert.ok(scrubRes.stdout.includes('Fetch [CRED_URL_01].'));
    assert.ok(scrubRes.stdout.includes('Header: [PEM_KEY_01]'));
    assert.ok(scrubRes.stdout.includes('Client: [COMPANY_01] | Host: [IP_01] | Mail: [EMAIL_01]'));

    // Category filter (--categories email) ignores URLs, PEM headers, and IPs
    const emailOnly = await runCliWithStdin(['-', '--categories', 'email', '--json'], sample);
    assert.equal(emailOnly.code, 1);
    const parsedEmailOnly = JSON.parse(emailOnly.stdout);
    assert.equal(parsedEmailOnly.totalFindings, 1);
    assert.equal(parsedEmailOnly.findings[0].category, 'email');
    assert.equal(parsedEmailOnly.findings[0].raw, undefined);

    // Explicit --raw opt-in exposes raw matched values while --no-raw keeps them masked
    const rawRes = await runCliWithStdin(['-', '--categories', 'email', '--raw', '--json'], sample);
    assert.equal(rawRes.code, 1);
    const parsedRaw = JSON.parse(rawRes.stdout);
    assert.equal(parsedRaw.showRaw, true);
    assert.equal(parsedRaw.findings[0].raw, 'ops@meridianhealth.io');
  });
});
