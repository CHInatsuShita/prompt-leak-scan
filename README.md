# prompt-leak-scan

**Zero-dependency offline CLI & GitHub Action to scan prompts, crash logs, CSVs, JSONs, and `stdin` for leaked API keys, JWTs, credentialed DB URLs, private keys, and PII — with masked CI logs (`--no-raw` default) and deterministic `--scrub` anonymization.**

[![CI](https://github.com/CHInatsuShita/prompt-leak-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/CHInatsuShita/prompt-leak-scan/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)

---

## Use in GitHub Actions (`uses: CHInatsuShita/prompt-leak-scan@v1`)

Add an offline, zero-dependency leak gate to any Pull Request or push workflow in seconds. Every finding is **masked by default** (`AKIA••••••••LE`, `eyJ••••.eyJ••••.••••`) in logs, inline PR annotations, and the **GitHub Actions Step Summary** Markdown table — so a failed CI run never echoes raw credentials.

```yaml
name: Prompt Leak Check

on:
  pull_request:
  push:
    branches: [main]

jobs:
  prompt-leak-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan prompts & fixtures for leaked secrets or PII
        id: leak_scan
        uses: CHInatsuShita/prompt-leak-scan@v1
        with:
          path: prompts/
          fail-on-leaks: 'true'
          include-ip: 'false'
          include-dob: 'false'
          entities: 'Meridian Health:COMPANY'
          write-summary: 'true'

      - name: Inspect outputs
        if: always()
        run: |
          echo "Status: ${{ steps.leak_scan.outputs.status }}"
          echo "Files scanned: ${{ steps.leak_scan.outputs.files-scanned }}"
          echo "Leaks found: ${{ steps.leak_scan.outputs.leaks-found }}"
```

### Action Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | File or directory path (or comma/newline-separated paths) to scan. Skips `.git`, `node_modules`, build artifacts, and binary files automatically. |
| `fail-on-leaks` | `'true'` | Exit with code `1` when one or more secrets or PII leaks are detected. Set `'false'` for audit-only mode while still populating outputs and Step Summary. |
| `include-ip` | `'false'` | Also detect IPv4 and IPv6 addresses (ignores version strings like `v1.2.3.4` and timestamps). |
| `include-dob` | `'false'` | Also detect context-anchored and CSV/JSON dates of birth. |
| `entities` | `''` | Optional comma-separated custom entities to detect (e.g. `"Meridian Health:COMPANY,Project Nova:PROJECT"`). |
| `write-summary` | `'true'` | Write a masked Markdown audit table to `$GITHUB_STEP_SUMMARY` with zero raw secrets logged. |

### Action Outputs

| Output | Example | Description |
| :--- | :--- | :--- |
| `leaks-found` | `'0'` / `'15'` | Total number of secrets and PII leaks detected across all scanned files. |
| `files-scanned` | `'12'` | Total number of text/prompt/CSV/JSON files scanned. |
| `status` | `'pass'` / `'fail'` | Scan verdict (`'pass'` when `0` leaks found, `'fail'` when `>= 1` leak found). |

> **Need to scrub prompts interactively in your browser and 1-click re-hydrate AI replies?** Try **[PromptScrub Web App](https://promptscrub.pages.dev)** — part of **[ZeroUpload Studio](https://zeroupload-hub.pages.dev)**, running 100% locally in your browser with zero uploads.

---

## Why scan and scrub before sending to LLMs or committing to git?

Every day, engineers paste staging stack traces into ChatGPT or Claude, analysts drop customer CSVs into AI assistants, and teams commit prompt fixtures that accidentally contain live `AKIA...` AWS keys, `sk_live_...` Stripe secrets, `ghp_...` GitHub PATs, JWTs, `postgres://user:pass@host` DSNs, PEM private keys, SSNs, or payment cards.

Two common pitfalls make this worse:
- **Naive redactors** replace every secret with `[REDACTED]`, destroying entity relationships so the LLM can no longer tell whether two log lines refer to the same user or service.
- **Noisy CI scanners** echo the raw leaked credential straight into build logs — turning a failed CI check into a second credential leak.

`prompt-leak-scan` runs **100% offline with zero runtime dependencies** and solves both:

1. **Masked by default (`--no-raw`)** — Audit reports and `--json` output mask matched credentials (`AKIA••••••••LE`, `postgres://••••:••••@••••`, `eyJ••••.eyJ••••.••••`) so CI logs never echo leaked secrets.
2. **Deterministic `--scrub` anonymization** — Maps every unique secret or PII value to a stable semantic token (`elena.vance@meridianhealth.io` → `[EMAIL_01]` everywhere, `AKIA...` → `[AWS_KEY_01]`), followed by an independent second-pass zero-leak verifier.
3. **Structure-aware CSV & JSON modes** — Scrubs RFC 4180 CSV cells and JSON string leaves (including escaped multi-line PEM keys) without breaking quoted commas (`"$162,000"`) or `JSON.parse()` validity.
4. **Low false positives** — Uses real **Luhn + ISO/IEC 7812 IIN** validation for credit cards (rejecting Unix millisecond timestamps), **ISO 13616 country-length + Mod-97** math for IBANs, SSA prefix rules for US SSNs, and template placeholder filtering (`${DB_PASSWORD}`, `<secret>`).

---

## What It Detects

| Category | Built-in Detectors | Example Token |
| :--- | :--- | :--- |
| `secrets` | AWS keys (`AKIA`/`ASIA`), Stripe keys (`sk_live_`/`rk_`/`whsec_`), GitHub PATs (`ghp_`/`github_pat_`), 3-part JWTs (`eyJ...`), PEM/OpenSSH/PGP private key blocks & headers, OpenAI/Anthropic/Slack/Google/SendGrid/HF/npm keys, Bearer tokens, secret env/JSON assignments | `[AWS_KEY_01]`, `[STRIPE_KEY_01]`, `[GH_TOKEN_01]`, `[JWT_01]`, `[PEM_KEY_01]` |
| `cred_url` | Credentialed DB & service URLs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `https://user:pass@host`) and URLs with auth/token query params | `[CRED_URL_01]` |
| `email` | Email addresses (case-insensitive deterministic deduplication) | `[EMAIL_01]` |
| `ssn` | US Social Security Numbers (excluding invalid SSA `000`/`666`/`9xx` prefixes) | `[SSN_01]` |
| `phone` | US and international E.164-formatted phone numbers | `[PHONE_01]` |
| `payment` | Luhn + IIN validated credit cards & ISO 13616 Mod-97 validated IBANs | `[CARD_01]`, `[IBAN_01]` |
| `ip` *(opt-in)* | IPv4 & IPv6 addresses via `--include-ip` (ignores `v1.2.3.4` versions & `HH:MM:SS` timestamps) | `[IP_01]` |
| `dob` *(opt-in)* | Context-anchored & CSV/JSON dates of birth via `--include-dob` | `[DOB_01]` |
| `custom` *(opt-in)* | Boundary-safe longest-first custom entities via `--entity "Meridian Health:COMPANY"` | `[COMPANY_01]` |

---

## Quickstart

Requires **Node.js 20+** (no `npm install` needed — zero dependencies!).

```bash
git clone https://github.com/CHInatsuShita/prompt-leak-scan.git
cd prompt-leak-scan
```

### 1. Run the built-in 11-leak incident prompt demo

```bash
node bin/prompt-leak-scan.mjs --demo
```

Sample output (notice `--no-raw` masking keeps every secret safe and reuses `[EMAIL_01]` deterministically):

```text
prompt-leak-scan audit (built-in synthetic incident demo)
Source: demo-incident-prompt.log | Format: text | Mode: MASKED (--no-raw)
SHA-256: 1a0d35143ad6692068aca557e93b4a3a74ef51d560ebb430191783a05019e306
Verdict: FAIL — 15 SECRET/PII LEAK(S) DETECTED (14 UNIQUE)

Detected Leaks (15):
  ✗ #1 [EMAIL_01] | email/email | line 2:24 | e•••@m•••.io
  ✗ #2 [EMAIL_02] | email/email | line 2:66 | o•••@m•••.io
  ✗ #3 [EMAIL_01] | email/email | line 3:34 | e•••@m•••.io
  ✗ #4 [SSN_01] | ssn/us_ssn | line 4:22 | •••-••-••04
  ✗ #5 [PHONE_01] | phone/phone | line 4:43 | •••-•••-••21
  ✗ #6 [CARD_01] | payment/credit_card | line 5:14 | 45••••••••••66
  ✗ #7 [IBAN_01] | payment/iban | line 5:47 | DE89••••••••00
  ✗ #8 [AWS_KEY_01] | secrets/aws_access_key | line 8:19 | AKIA••••••••LE
  ✗ #9 [SECRET_01] | secrets/secret_assignment | line 9:23 | wJal••••••••KEY
  ✗ #10 [STRIPE_KEY_01] | secrets/stripe_key | line 10:19 | sk_l••••••••0Mn
  ✗ #11 [GH_TOKEN_01] | secrets/github_token | line 11:14 | ghp_••••••••2jL
  ✗ #12 [GH_TOKEN_02] | secrets/github_token | line 12:25 | gith••••••••2V3
  ✗ #13 [CRED_URL_01] | cred_url/credentialed_url | line 13:14 | postgres://••••:••••@••••
  ✗ #14 [JWT_01] | secrets/jwt | line 14:23 | eyJ••••.eyJ••••.••••
  ✗ #15 [PEM_KEY_01] | secrets/private_key_block | line 17:1 | -----BEGIN PRIVATE KEY----- [MASKED 182 chars]
```

### 2. Deterministically scrub prompts, CSVs, JSONs, or `stdin` (`-`)

```bash
# Scrub a crash log from stdin and pipe directly to clipboard or verify zero leaks
cat crash.log | node bin/prompt-leak-scan.mjs - --scrub

# End-to-end zero-leak self-test (exits 0: PASS)
node bin/prompt-leak-scan.mjs --demo --scrub | node bin/prompt-leak-scan.mjs -

# Scrub a CSV or JSON file while preserving valid RFC 4180 CSV / JSON syntax
node bin/prompt-leak-scan.mjs ./customers.csv --scrub > ./customers-safe.csv
node bin/prompt-leak-scan.mjs ./payload.json --entity "Meridian Health:COMPANY" --scrub > ./payload-safe.json

# CI / pre-commit gate with masked JSON audit output (never leaks raw secrets in logs)
node bin/prompt-leak-scan.mjs ./prompts/system.md ./fixtures/sample.json --json
```

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | **PASS** — Zero secrets/PII detected (or verified zero-leak `--scrub` output) |
| `1` | **FAIL** — One or more secrets/PII leaks found (also triggered with `--scrub --fail-on-leak`) |
| `2` | **ERROR** — Invalid CLI flags, missing input, or unreadable file |

---

## Programmatic API

```js
import fs from 'node:fs/promises';
import { scanAndScrubText } from './src/scanner.mjs';

const prompt = await fs.readFile('./incident.log', 'utf8');
const report = scanAndScrubText(prompt, {
  fileName: 'incident.log',
  customEntities: [{ term: 'Meridian Health', labelPrefix: 'COMPANY' }],
});

console.log(report.overallPassed, report.totalFindings, report.verification.passed);
// Safe anonymized prompt ready for ChatGPT / Claude / Gemini:
console.log(report.scrubbedOutput);
```

---

## Need interactive 1-click AI response re-hydration in your browser?

`prompt-leak-scan` is the open-source CLI companion for terminals, git hooks, and CI/CD pipelines.

When you want to paste a scrubbed prompt into ChatGPT, Claude, or Gemini and then **1-click re-hydrate the AI's anonymized code fix or SQL reply back to real local values** (with live token highlighting, optional **WebCrypto PBKDF2 + AES-GCM encrypted vault maps**, and printable **Zero-Leak AI Compliance Audit Certificates**), check out **[PromptScrub](https://promptscrub.pages.dev)**:

- **100% offline inside your browser** (unplug Wi-Fi after load to verify `0 bytes` uploaded in DevTools).
- Deterministic reversible tokens (`[AWS_KEY_01]`, `[EMAIL_01]`, `[COMPANY_01]`) across Text, SQL, Logs, RFC 4180 CSVs, and JSON + 1-click AI response re-hydration that flags hallucinated tokens.
- Free up to 3,000 characters or 25 CSV rows with zero signup; optional `$19` one-time Pro unlock.
- Part of **[ZeroUpload Studio](https://zeroupload-hub.pages.dev)** — a suite of 100% browser-local privacy utilities for engineers, finance, ops, and legal teams.

---

## Running Tests

```bash
npm test
```

## License

MIT © 2026 CHInatsuShita
