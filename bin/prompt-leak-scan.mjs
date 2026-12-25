#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ALL_CATEGORIES,
  DEFAULT_CATEGORIES,
  VERSION,
  getDemoPromptPayload,
  scanAndScrubText,
} from '../src/scanner.mjs';

const USE_COLOR = Boolean(process.stdout.isTTY && !process.env.NO_COLOR);
const C = USE_COLOR
  ? {
      reset: '\x1b[0m',
      bold: '\x1b[1m',
      dim: '\x1b[2m',
      red: '\x1b[31m',
      green: '\x1b[32m',
      yellow: '\x1b[33m',
      cyan: '\x1b[36m',
    }
  : {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      green: '',
      yellow: '',
      cyan: '',
    };

function printHelp() {
  console.log(`
prompt-leak-scan v${VERSION} — Zero-dependency offline secret & PII scanner and deterministic prompt anonymizer

Usage:
  prompt-leak-scan <file...> [options]
  prompt-leak-scan - [options]             Read prompt/log/CSV/JSON from stdin
  prompt-leak-scan --demo [options]

Options:
  --scrub                  Output deterministically anonymized text ([AWS_KEY_01], [EMAIL_01], ...)
  --json                   Emit machine-readable JSON audit report (great for CI / pre-commit)
  --no-raw                 Mask raw secrets in output (default; safe for CI logs)
  --raw                    Include raw matched secret values in audit output (local debugging only)
  --format <mode>          Input parser: "auto" (default), "text", "csv", or "json"
  --categories <list>      Comma-separated categories: ${ALL_CATEGORIES.join(',')}
  --include-ip             Also detect IPv4 & IPv6 addresses
  --include-dob            Also detect context-anchored dates of birth
  --entity <term[:LABEL]>  Detect/scrub custom entity term (repeatable, e.g. "Acme Corp:COMPANY")
  --fail-on-leak           With --scrub, exit 1 if any leaks were scrubbed
  --demo                   Scan built-in synthetic incident prompt containing 11 secret/PII leak types
  --expect-fail            Invert pass/fail exit code for CI self-verification
  -h, --help               Show this help text
  -v, --version            Show version

Exit Codes:
  0  PASS  — Zero secrets/PII detected (or verified zero-leak --scrub output)
  1  FAIL  — One or more secrets/PII leaks detected
  2  ERROR — Invalid arguments, missing input, or unreadable file

Need an interactive offline browser workbench with 1-click AI response re-hydration & AES-GCM vault maps?
  PromptScrub:      https://promptscrub.pages.dev
  ZeroUpload Suite: https://zeroupload-hub.pages.dev
`);
}

function parseEntitySpec(spec) {
  if (!spec || !spec.trim()) {
    throw new Error('--entity requires a value like "Meridian Health:COMPANY"');
  }
  const colonIdx = spec.lastIndexOf(':');
  if (colonIdx > 0 && colonIdx < spec.length - 1) {
    const term = spec.slice(0, colonIdx).trim();
    const labelPrefix = spec.slice(colonIdx + 1).trim();
    if (term.length < 2) {
      throw new Error('--entity term must be at least 2 characters');
    }
    return { term, labelPrefix, caseSensitive: false };
  }
  const term = spec.trim();
  if (term.length < 2) {
    throw new Error('--entity term must be at least 2 characters');
  }
  return { term, labelPrefix: 'CUSTOM', caseSensitive: false };
}

function parseArgs(argv) {
  const opts = {
    files: [],
    scrub: false,
    json: false,
    showRaw: false,
    format: 'auto',
    categories: { ...DEFAULT_CATEGORIES },
    customEntities: [],
    failOnLeak: false,
    demo: false,
    expectFail: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--scrub') {
      opts.scrub = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--no-raw') {
      opts.showRaw = false;
    } else if (arg === '--raw') {
      opts.showRaw = true;
    } else if (arg === '--include-ip') {
      opts.categories.ip = true;
    } else if (arg === '--include-dob') {
      opts.categories.dob = true;
    } else if (arg === '--fail-on-leak') {
      opts.failOnLeak = true;
    } else if (arg === '--demo') {
      opts.demo = true;
    } else if (arg === '--expect-fail') {
      opts.expectFail = true;
    } else if (arg === '--format') {
      const value = argv[++i];
      if (!['auto', 'text', 'csv', 'json'].includes(value)) {
        throw new Error('--format must be "auto", "text", "csv", or "json"');
      }
      opts.format = value;
    } else if (arg === '--categories') {
      const value = argv[++i];
      if (!value) {
        throw new Error('--categories requires a comma-separated list');
      }
      const nextCats = {};
      for (const cat of ALL_CATEGORIES) {
        nextCats[cat] = false;
      }
      const requested = value
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      if (requested.length === 0) {
        throw new Error('--categories cannot be empty');
      }
      for (const cat of requested) {
        if (!ALL_CATEGORIES.includes(cat)) {
          throw new Error(`Unknown category "${cat}". Valid categories: ${ALL_CATEGORIES.join(', ')}`);
        }
        nextCats[cat] = true;
      }
      opts.categories = nextCats;
    } else if (arg === '--entity') {
      const value = argv[++i];
      opts.customEntities.push(parseEntitySpec(value));
      opts.categories.custom = true;
    } else if (arg === '-') {
      opts.files.push('-');
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.files.push(arg);
    }
  }

  return opts;
}

async function readStdinUtf8() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function stripScrubbedFromReport(report, includeScrubbed) {
  if (includeScrubbed) {
    return report;
  }
  const { scrubbedOutput: _omitted, scrubbedSha256: _omittedSha, verification: _omittedVerif, ...rest } =
    report;
  return rest;
}

function printHumanReport(report, isDemo) {
  const verdict = report.overallPassed
    ? `${C.green}${C.bold}PASS — ZERO SECRETS OR PII DETECTED${C.reset}`
    : `${C.red}${C.bold}FAIL — ${report.totalFindings} SECRET/PII LEAK(S) DETECTED (${report.uniqueFindings} UNIQUE)${C.reset}`;

  console.log('');
  console.log(
    `${C.bold}prompt-leak-scan audit${C.reset}${isDemo ? ' (built-in synthetic incident demo)' : ''}`,
  );
  console.log(
    `${C.dim}Source: ${report.fileName} | Format: ${report.detectedFormat} | Mode: ${
      report.showRaw ? 'RAW' : 'MASKED (--no-raw)'
    }${C.reset}`,
  );
  console.log(`${C.dim}SHA-256: ${report.sha256}${C.reset}`);
  console.log(`Verdict: ${verdict}`);

  if (report.warnings.length > 0) {
    for (const warning of report.warnings) {
      console.log(`${C.yellow}Warning:${C.reset} ${warning}`);
    }
  }

  if (report.findings.length > 0) {
    console.log('');
    console.log(`${C.red}${C.bold}Detected Leaks (${report.findings.length}):${C.reset}`);
    for (const f of report.findings) {
      const valueDisplay = report.showRaw ? f.raw : f.masked;
      console.log(
        `  ✗ #${f.index} ${C.cyan}${f.token}${C.reset} | ${f.category}/${f.rule} | ${f.location} | ${valueDisplay}`,
      );
    }

    console.log('');
    console.log(
      `${C.cyan}Tip:${C.reset} Re-run with ${C.bold}--scrub${C.reset} to emit deterministic anonymized text, or use PromptScrub in your browser for 1-click AI response re-hydration: https://promptscrub.pages.dev`,
    );
  }
  console.log('');
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    printHelp();
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  if (opts.demo && opts.files.length > 0) {
    console.error('Error: Cannot combine --demo with file paths or stdin (-)');
    process.exit(2);
  }

  if (!opts.demo && opts.files.length === 0) {
    console.error('Error: Provide one or more file paths, "-" for stdin, or --demo');
    printHelp();
    process.exit(2);
  }

  if (opts.scrub && !opts.json && opts.files.length > 1) {
    console.error('Error: --scrub accepts a single file, "-" (stdin), or --demo (or combine with --json)');
    process.exit(2);
  }

  const inputs = [];
  if (opts.demo) {
    inputs.push({
      fileName: 'demo-incident-prompt.log',
      content: getDemoPromptPayload(),
    });
  } else {
    let stdinRead = false;
    for (const target of opts.files) {
      if (target === '-') {
        if (stdinRead) {
          console.error('Error: Stdin ("-") can only be specified once');
          process.exit(2);
        }
        stdinRead = true;
        try {
          const content = await readStdinUtf8();
          inputs.push({ fileName: '<stdin>', content });
        } catch (err) {
          console.error(`Error reading stdin: ${err.message}`);
          process.exit(2);
        }
      } else {
        const resolved = path.resolve(target);
        try {
          const content = await fs.readFile(resolved, 'utf8');
          inputs.push({ fileName: target, content });
        } catch (err) {
          console.error(`Error reading "${target}": ${err.message}`);
          process.exit(2);
        }
      }
    }
  }

  const reports = inputs.map((item) =>
    scanAndScrubText(item.content, {
      fileName: item.fileName,
      format: opts.format,
      showRaw: opts.showRaw,
      categories: opts.categories,
      customEntities: opts.customEntities,
    }),
  );

  const anyLeaks = reports.some((r) => !r.overallPassed);
  const anyResidual = reports.some((r) => !r.verification.passed);

  if (opts.scrub) {
    if (opts.json) {
      if (reports.length === 1) {
        console.log(JSON.stringify(reports[0], null, 2));
      } else {
        console.log(
          JSON.stringify(
            {
              tool: 'prompt-leak-scan',
              version: VERSION,
              overallPassed: !anyLeaks,
              zeroLeakVerified: !anyResidual,
              filesScanned: reports.length,
              filesWithLeaks: reports.filter((r) => !r.overallPassed).length,
              totalFindings: reports.reduce((sum, r) => sum + r.totalFindings, 0),
              showRaw: opts.showRaw,
              files: reports,
            },
            null,
            2,
          ),
        );
      }
    } else {
      // Pure anonymized output to stdout for clean shell piping (| pbcopy, > safe.txt, etc.)
      process.stdout.write(reports[0].scrubbedOutput);
      if (reports[0].scrubbedOutput.length > 0 && !reports[0].scrubbedOutput.endsWith('\n')) {
        process.stdout.write('\n');
      }
    }

    const failed = anyResidual || (opts.failOnLeak && anyLeaks);
    if (opts.expectFail) {
      process.exit(failed ? 0 : 1);
    }
    process.exit(failed ? 1 : 0);
  }

  if (opts.json) {
    if (reports.length === 1) {
      console.log(JSON.stringify(stripScrubbedFromReport(reports[0], false), null, 2));
    } else {
      console.log(
        JSON.stringify(
          {
            tool: 'prompt-leak-scan',
            version: VERSION,
            overallPassed: !anyLeaks,
            filesScanned: reports.length,
            filesWithLeaks: reports.filter((r) => !r.overallPassed).length,
            totalFindings: reports.reduce((sum, r) => sum + r.totalFindings, 0),
            showRaw: opts.showRaw,
            files: reports.map((r) => stripScrubbedFromReport(r, false)),
          },
          null,
          2,
        ),
      );
    }
  } else {
    for (const report of reports) {
      printHumanReport(report, opts.demo);
    }
  }

  if (opts.expectFail) {
    process.exit(anyLeaks ? 0 : 1);
  }
  process.exit(anyLeaks ? 1 : 0);
}

main().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(2);
});
