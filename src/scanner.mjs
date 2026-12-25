import crypto from 'node:crypto';

export const VERSION = '1.0.0';

export const ALL_CATEGORIES = [
  'secrets',
  'cred_url',
  'email',
  'ssn',
  'phone',
  'payment',
  'ip',
  'dob',
  'custom',
];

export const DEFAULT_CATEGORIES = Object.freeze({
  secrets: true,
  cred_url: true,
  email: true,
  ssn: true,
  phone: true,
  payment: true,
  ip: false,
  dob: false,
  custom: true,
});

// Official ISO 13616 IBAN country lengths (prevents random alphanumeric Mod-97 collisions).
const IBAN_COUNTRY_LENGTHS = new Map([
  ['AD', 24], ['AE', 23], ['AL', 28], ['AT', 20], ['AZ', 28], ['BA', 20],
  ['BE', 16], ['BG', 22], ['BH', 22], ['BI', 27], ['BR', 29], ['BY', 28],
  ['CH', 21], ['CR', 22], ['CY', 28], ['CZ', 24], ['DE', 22], ['DJ', 27],
  ['DK', 18], ['DO', 28], ['EE', 20], ['EG', 29], ['ES', 24], ['FI', 18],
  ['FK', 18], ['FO', 18], ['FR', 27], ['GB', 22], ['GE', 22], ['GI', 23],
  ['GL', 18], ['GR', 27], ['GT', 28], ['HN', 28], ['HR', 21], ['HU', 28],
  ['IE', 22], ['IL', 23], ['IQ', 23], ['IS', 26], ['IT', 27], ['JO', 30],
  ['KW', 30], ['KZ', 20], ['LB', 28], ['LC', 32], ['LI', 21], ['LT', 20],
  ['LU', 20], ['LV', 21], ['LY', 25], ['MC', 27], ['MD', 24], ['ME', 22],
  ['MK', 19], ['MN', 20], ['MR', 27], ['MT', 31], ['MU', 30], ['NI', 28],
  ['NL', 18], ['NO', 15], ['OM', 23], ['PK', 24], ['PL', 28], ['PS', 29],
  ['PT', 25], ['QA', 29], ['RO', 24], ['RS', 22], ['RU', 33], ['SA', 24],
  ['SC', 31], ['SD', 18], ['SE', 24], ['SI', 19], ['SK', 24], ['SM', 27],
  ['SO', 23], ['ST', 25], ['SV', 28], ['TL', 23], ['TN', 24], ['TR', 26],
  ['UA', 29], ['VA', 22], ['VG', 24], ['XK', 20], ['YE', 30],
]);

const PLACEHOLDER_TOKEN_RE = /^\[[A-Z][A-Z0-9_]*_\d{2,}\]$/;
const TEMPLATE_PLACEHOLDER_RE =
  /^(?:changeme|replace_?me|your_?(?:secret|key|password|token)|placeholder|redacted|null|none|undefined|\*+|x+|\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|\[[A-Z][A-Z0-9_]*_\d{2,}\])$/i;

const SENSITIVE_FIELD_KEY_RE =
  /^(?:password|passwd|pwd|db_?password|database_?password|redis_?password|secret|secret_?key|secret_?access_?key|aws_?secret_?access_?key|api_?key|api_?secret|access_?token|refresh_?token|private_?key|client_?secret|webhook_?secret|signing_?secret|jwt_?secret|auth_?secret|auth_?token|bearer_?token)$/i;
const DOB_FIELD_KEY_RE = /^(?:dob|date_of_birth|birth_?date|birthdate)$/i;
const DATE_VALUE_RE = /^(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})$/;

/**
 * Luhn checksum validation (13-19 digits, rejects repeated identical digits).
 */
export function isValidLuhn(rawDigits) {
  const digits = String(rawDigits).replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * ISO/IEC 7812 payment card IIN/BIN prefix check to reject Unix ms timestamps (17...) and random IDs.
 */
export function isKnownCardIin(rawDigits) {
  const d = String(rawDigits).replace(/\D/g, '');
  const len = d.length;
  if (len < 13 || len > 19) return false;

  // Visa: 4 (13, 16, or 19 digits)
  if (d.startsWith('4') && (len === 13 || len === 16 || len === 19)) return true;
  // Mastercard: 51-55 or 2221-2720 (16 digits)
  const p2 = Number(d.slice(0, 2));
  const p4 = Number(d.slice(0, 4));
  const p6 = Number(d.slice(0, 6));
  if (len === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return true;
  // Amex: 34 or 37 (15 digits)
  if (len === 15 && (p2 === 34 || p2 === 37)) return true;
  // Discover: 6011, 644-649, 65, 622126-622925 (16-19 digits)
  const p3 = Number(d.slice(0, 3));
  if (
    len >= 16 &&
    (p4 === 6011 || (p3 >= 644 && p3 <= 649) || p2 === 65 || (p6 >= 622126 && p6 <= 622925))
  ) {
    return true;
  }
  // JCB: 3528-3589 (16-19 digits)
  if (len >= 16 && p4 >= 3528 && p4 <= 3589) return true;
  // Diners Club: 300-305, 36, 38-39 (14-19 digits)
  if (len >= 14 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39)) return true;
  // UnionPay: 62 (16-19 digits)
  if (len >= 16 && p2 === 62) return true;
  // Maestro: 50, 56-58, 63, 67 (13-19 digits)
  if (p2 === 50 || (p2 >= 56 && p2 <= 58) || p2 === 63 || p2 === 67) return true;

  return false;
}

/**
 * ISO 13616 IBAN verification: official country length check + exact Mod-97 === 1 arithmetic.
 */
export function isValidIban(raw) {
  const cleaned = String(raw).replace(/[\s-]/g, '').toUpperCase();
  if (cleaned.length < 15 || cleaned.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;

  const country = cleaned.slice(0, 2);
  const expectedLength = IBAN_COUNTRY_LENGTHS.get(country);
  if (!expectedLength || cleaned.length !== expectedLength) return false;

  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      remainder = (remainder * 100 + (code - 55)) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

function isValidIpv6Candidate(candidate) {
  if (!candidate.includes(':')) return false;
  if (candidate.includes('::')) {
    if (candidate === '::' || candidate.includes(':::')) return false;
    if (candidate.indexOf('::') !== candidate.lastIndexOf('::')) return false;
    const parts = candidate.split(':').filter((p) => p.length > 0);
    return parts.length >= 1 && parts.length <= 7 && parts.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p));
  }
  const groups = candidate.split(':');
  return groups.length === 8 && groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function isWordChar(ch) {
  return Boolean(ch) && /[A-Za-z0-9_]/.test(ch);
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeLabelPrefix(prefix) {
  const cleaned = String(prefix || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'CUSTOM';
}

export function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Masks matched secrets/PII so CI logs and JSON audit reports never echo leaked credentials.
 */
export function maskSecret(raw, tokenPrefix = 'SECRET') {
  const value = String(raw);
  if (tokenPrefix === 'PEM_KEY') {
    const headerMatch = value.match(/-----BEGIN ([A-Z0-9 ]+)-----/);
    const kind = headerMatch ? headerMatch[1] : 'PRIVATE KEY';
    return `-----BEGIN ${kind}----- [MASKED ${value.length} chars]`;
  }
  if (tokenPrefix === 'CRED_URL') {
    const schemeMatch = value.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : 'url';
    return `${scheme}://••••:••••@••••`;
  }
  if (tokenPrefix === 'JWT') {
    return 'eyJ••••.eyJ••••.••••';
  }
  if (tokenPrefix === 'EMAIL') {
    const atIdx = value.indexOf('@');
    if (atIdx > 0) {
      const local = value.slice(0, atIdx);
      const domain = value.slice(atIdx + 1);
      const lastDot = domain.lastIndexOf('.');
      const tld = lastDot >= 0 ? domain.slice(lastDot) : '';
      return `${local[0]}•••@${domain[0] || '•'}•••${tld}`;
    }
  }
  if (tokenPrefix === 'SSN') {
    const digits = value.replace(/\D/g, '');
    return `•••-••-••${digits.slice(-2)}`;
  }
  if (tokenPrefix === 'PHONE') {
    const digits = value.replace(/\D/g, '');
    return `•••-•••-••${digits.slice(-2)}`;
  }
  if (tokenPrefix === 'CARD') {
    const digits = value.replace(/\D/g, '');
    return `${digits.slice(0, 2)}••••••••••${digits.slice(-2)}`;
  }
  if (tokenPrefix === 'IBAN') {
    const cleaned = value.replace(/[\s-]/g, '').toUpperCase();
    return `${cleaned.slice(0, 4)}••••••••${cleaned.slice(-2)}`;
  }
  if (value.length <= 10) {
    return '••••••••';
  }
  if (value.length <= 24) {
    return `${value.slice(0, 4)}••••••••${value.slice(-2)}`;
  }
  return `${value.slice(0, 4)}••••••••${value.slice(-3)}`;
}

/**
 * Deterministic token vault shared across an entire document (text, CSV cells, or JSON leaves).
 */
class DeterministicVault {
  constructor(reservedText) {
    this.reservedText = reservedText;
    this.keyToEntry = new Map();
    this.prefixCounters = new Map();
    this.orderedEntries = [];
  }

  getOrAssign(raw, category, rule, tokenPrefix, caseSensitive) {
    const normPrefix = normalizeLabelPrefix(tokenPrefix);
    const lookupKey = `${category}::${normPrefix}::${caseSensitive ? raw : raw.toLowerCase()}`;

    const existing = this.keyToEntry.get(lookupKey);
    if (existing) {
      existing.occurrences += 1;
      return existing;
    }

    let counter = this.prefixCounters.get(normPrefix) ?? 0;
    let token = '';
    do {
      counter += 1;
      token = `[${normPrefix}_${String(counter).padStart(2, '0')}]`;
    } while (this.reservedText.includes(token));

    this.prefixCounters.set(normPrefix, counter);

    const entry = {
      token,
      original: raw,
      masked: maskSecret(raw, normPrefix),
      category,
      rule,
      tokenPrefix: normPrefix,
      occurrences: 1,
      caseSensitive,
    };
    this.keyToEntry.set(lookupKey, entry);
    this.orderedEntries.push(entry);
    return entry;
  }

  getEntries() {
    return this.orderedEntries.map((e) => ({ ...e }));
  }
}

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToLineCol(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIndex = Math.max(0, hi);
  return {
    line: lineIndex + 1,
    column: offset - lineStarts[lineIndex] + 1,
  };
}

function trimTrailingSentencePunctuation(value) {
  let end = value.length;
  while (end > 0 && /[.,;:!?)]/.test(value[end - 1])) {
    // Keep balanced closing parens only if an opening paren exists inside URL
    if (value[end - 1] === ')' && value.slice(0, end).includes('(')) break;
    end -= 1;
  }
  return value.slice(0, end);
}

/**
 * Collect candidate secret and PII spans with priority ranks for conflict-free overlap resolution.
 */
export function collectCandidateSpans(text, categories, customEntities = []) {
  const spans = [];

  const pushRegex = (regex, category, rule, tokenPrefix, priority, caseSensitive, opts = {}) => {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(text)) !== null) {
      const groupIdx = opts.groupIndex ?? 0;
      let value = m[groupIdx];
      if (!value) {
        if (m.index === regex.lastIndex) regex.lastIndex += 1;
        continue;
      }
      const start = groupIdx === 0 ? m.index : m.index + m[0].lastIndexOf(value);
      if (opts.transform) {
        value = opts.transform(value);
        if (!value) continue;
      }
      const end = start + value.length;
      if (PLACEHOLDER_TOKEN_RE.test(value)) continue;
      if (opts.validator && !opts.validator(value, m, start, end)) {
        continue;
      }
      spans.push({
        start,
        end,
        raw: value,
        category,
        rule,
        tokenPrefix,
        priority,
        caseSensitive,
      });
    }
  };

  // 1. API Keys, Private Keys, JWTs & Cloud Secrets (Priority 91 - 100)
  if (categories.secrets) {
    // Full PEM / OpenSSH / PGP private key blocks
    pushRegex(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
      'secrets',
      'private_key_block',
      'PEM_KEY',
      100,
      true,
    );
    // Standalone truncated PEM key headers
    pushRegex(
      /-----BEGIN [A-Z0-9 ]*(?:PRIVATE|RSA|EC|OPENSSH|DSA|PGP) KEY(?: BLOCK)?-----/g,
      'secrets',
      'private_key_header',
      'PEM_KEY',
      98,
      true,
    );
    // AWS Access Key IDs (AKIA / ASIA / ABIA / ACCA)
    pushRegex(
      /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
      'secrets',
      'aws_access_key',
      'AWS_KEY',
      94,
      true,
    );
    // Stripe Live/Test/Restricted/Webhook Keys
    pushRegex(
      /\b(?:(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,99}|whsec_[0-9A-Za-z]{16,99})\b/g,
      'secrets',
      'stripe_key',
      'STRIPE_KEY',
      94,
      true,
    );
    // GitHub PATs (classic ghp_/gho_/ghu_/ghs_/ghr_ & fine-grained github_pat_)
    pushRegex(
      /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
      'secrets',
      'github_token',
      'GH_TOKEN',
      94,
      true,
    );
    // 3-part JWTs (eyJ... . ey... . sig)
    pushRegex(
      /\beyJ[A-Za-z0-9_-]{6,}\.ey[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b/g,
      'secrets',
      'jwt',
      'JWT',
      94,
      true,
    );
    // OpenAI / Anthropic / Slack / Google / SendGrid / HuggingFace / npm keys
    pushRegex(
      /(?<![A-Za-z0-9_-])(?:sk-(?:proj-|svcacct-|ant-api\d*-)[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,})\b/g,
      'secrets',
      'api_key',
      'API_KEY',
      93,
      true,
    );
    // Secret environment/config variable assignments (preserves key name for debugging)
    pushRegex(
      /\b(?:AWS_SECRET_ACCESS_KEY|SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|STRIPE_WEBHOOK_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|CLIENT_SECRET|SIGNING_SECRET|API_SECRET|PRIVATE_TOKEN|DB_PASSWORD|DATABASE_PASSWORD|REDIS_PASSWORD|JWT_SECRET|AUTH_SECRET)[ \t]*[:=][ \t]*['"]?([A-Za-z0-9/+=._~!-]{12,})['"]?/gi,
      'secrets',
      'secret_assignment',
      'SECRET',
      92,
      true,
      {
        groupIndex: 1,
        validator: (val) => !TEMPLATE_PLACEHOLDER_RE.test(val),
      },
    );
    // Generic Bearer tokens (lower priority than JWT 94 so Bearer <jwt> becomes [JWT_01])
    pushRegex(
      /\bBearer[ \t]+([A-Za-z0-9._~+/=-]{16,})\b/g,
      'secrets',
      'bearer_token',
      'BEARER',
      91,
      true,
      {
        groupIndex: 1,
        validator: (val) => !TEMPLATE_PLACEHOLDER_RE.test(val),
      },
    );
  }

  // 2. Credentialed Database / Service URLs & Auth Query URLs (Priority 95 - 96)
  if (categories.cred_url) {
    pushRegex(
      /\b(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp|mssql|clickhouse|cockroachdb|neo4j(?:\+s)?):\/\/[^\s'"<>@/:]+:[^\s'"<>@]+@[^\s'"<>}\]]+/gi,
      'cred_url',
      'credentialed_url',
      'CRED_URL',
      96,
      true,
      {
        transform: trimTrailingSentencePunctuation,
      },
    );
    pushRegex(
      /\bhttps?:\/\/[^\s'"<>}\]]+\?[^\s'"<>}\]]*(?:token|api_?key|secret|password|passwd|auth|access_token|signature|sig|x-amz-signature|client_secret)=[^\s'"<>}\]]+/gi,
      'cred_url',
      'auth_query_url',
      'CRED_URL',
      95,
      true,
      {
        transform: trimTrailingSentencePunctuation,
      },
    );
  }

  // 3. Email Addresses (Priority 88)
  if (categories.email) {
    pushRegex(
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
      'email',
      'email',
      'EMAIL',
      88,
      false,
      {
        validator: (val) => {
          if (val.includes('..') || val.startsWith('.')) return false;
          const domain = val.split('@')[1];
          return Boolean(domain) && !domain.startsWith('-') && !domain.startsWith('.');
        },
      },
    );
  }

  // 4. US SSNs (Priority 86)
  if (categories.ssn) {
    // Standard hyphenated SSN excluding invalid SSA prefixes (000, 666, 900-999, 00, 0000)
    pushRegex(
      /(?<![A-Za-z0-9-])(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9-])/g,
      'ssn',
      'us_ssn',
      'SSN',
      86,
      true,
    );
    // Context-labeled space-separated SSN
    pushRegex(
      /\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)[ \t]*[:=#-]?[ \t]*((?!000|666|9\d{2})\d{3}[ \t]+(?!00)\d{2}[ \t]+(?!0000)\d{4})\b/gi,
      'ssn',
      'us_ssn',
      'SSN',
      86,
      true,
      { groupIndex: 1 },
    );
  }

  // 5. Luhn-validated Credit Cards & ISO 13616 Mod-97 IBANs (Priority 86)
  if (categories.payment) {
    pushRegex(
      /(?<![A-Za-z0-9-])(?:\d[ -]?){13,18}\d(?![A-Za-z0-9-])/g,
      'payment',
      'credit_card',
      'CARD',
      86,
      true,
      {
        validator: (matched) => {
          const digits = matched.replace(/\D/g, '');
          if (digits.length < 13 || digits.length > 19) return false;
          if (!/^(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5})$/.test(matched)) {
            return false;
          }
          return isKnownCardIin(digits) && isValidLuhn(digits);
        },
      },
    );

    pushRegex(
      /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g,
      'payment',
      'iban',
      'IBAN',
      86,
      false,
      {
        validator: (matched) => isValidIban(matched),
      },
    );
  }

  // 6. Custom Entity Dictionary (Priority 82, longest-first boundary-safe)
  if (categories.custom && customEntities.length > 0) {
    const validRules = customEntities
      .map((rule) => ({
        term: String(rule.term || '').trim(),
        labelPrefix: normalizeLabelPrefix(rule.labelPrefix || 'CUSTOM'),
        caseSensitive: Boolean(rule.caseSensitive),
      }))
      .filter((r) => r.term.length >= 2)
      .sort((a, b) => b.term.length - a.term.length);

    for (const rule of validRules) {
      const flags = rule.caseSensitive ? 'g' : 'gi';
      const re = new RegExp(escapeRegExp(rule.term), flags);
      let m;
      while ((m = re.exec(text)) !== null) {
        const start = m.index;
        const end = start + m[0].length;
        const startsWord = isWordChar(rule.term[0]);
        const endsWord = isWordChar(rule.term[rule.term.length - 1]);
        const prevChar = start > 0 ? text[start - 1] : undefined;
        const nextChar = end < text.length ? text[end] : undefined;

        if (startsWord && isWordChar(prevChar)) continue;
        if (endsWord && isWordChar(nextChar)) continue;

        spans.push({
          start,
          end,
          raw: m[0],
          category: 'custom',
          rule: 'custom_entity',
          tokenPrefix: rule.labelPrefix,
          priority: 82,
          caseSensitive: rule.caseSensitive,
        });
      }
    }
  }

  // 7. Context-Anchored Dates of Birth (Optional, Priority 76)
  if (categories.dob) {
    pushRegex(
      /\b(?:dob|date[ \t]+of[ \t]+birth|birth[ \t]*date|born(?:[ \t]+on)?)[ \t]*[:=#-]?[ \t]*(\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)[ \t]+\d{1,2},?[ \t]+\d{4})\b/gi,
      'dob',
      'dob',
      'DOB',
      76,
      true,
      { groupIndex: 1 },
    );
  }

  // 8. Phone Numbers (US & International E.164 formatted, Priority 74)
  if (categories.phone) {
    pushRegex(
      /(?<!\d\.)(?<!\w)(?:\+1[ \t.-]?)?(?:\([2-9]\d{2}\)[ \t.-]?|[2-9]\d{2}[ \t.-])[2-9]\d{2}[ \t.-]\d{4}(?!\.\d)(?!\d)/g,
      'phone',
      'phone',
      'PHONE',
      74,
      true,
    );
    pushRegex(
      /(?<!\w)\+(?:[2-9]\d{0,2})[ \t.-]\d{2,4}[ \t.-]\d{3,4}(?:[ \t.-]\d{3,4})?(?!\d)/g,
      'phone',
      'phone',
      'PHONE',
      74,
      true,
      {
        validator: (val) => {
          const digits = val.replace(/\D/g, '');
          return digits.length >= 8 && digits.length <= 15;
        },
      },
    );
  }

  // 9. IPv4 & IPv6 Addresses (Optional, Priority 70)
  if (categories.ip) {
    pushRegex(
      /(?<![A-Za-z0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.\d|\d)/g,
      'ip',
      'ipv4',
      'IP',
      70,
      true,
      {
        validator: (_val, match) => {
          const idx = match.index;
          if (idx > 0 && (text[idx - 1] === 'v' || text[idx - 1] === 'V')) return false;
          return true;
        },
      },
    );
    pushRegex(
      /(?<![A-Fa-f0-9:])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:]{0,30}(?![A-Fa-f0-9:])/g,
      'ip',
      'ipv6',
      'IP',
      70,
      false,
      {
        validator: (val) => isValidIpv6Candidate(val),
      },
    );
  }

  return spans;
}

export function selectNonOverlappingSpans(candidates) {
  if (candidates.length <= 1) return candidates;

  const sorted = [...candidates].sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const chosen = [];
  for (const cand of sorted) {
    const overlaps = chosen.some((s) => cand.start < s.end && cand.end > s.start);
    if (!overlaps) {
      chosen.push(cand);
    }
  }

  return chosen.sort((a, b) => a.start - b.start);
}

/**
 * RFC 4180 CSV parser preserving quoted cells, escaped quotes (""), embedded newlines, and 1-based row line numbers.
 */
export function parseCsvRowsWithLines(input) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  let lineNumber = 1;
  let rowStartLine = 1;
  let rowHasStarted = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];

    if (!rowHasStarted && ch !== '\r' && ch !== '\n') {
      rowStartLine = lineNumber;
      rowHasStarted = true;
    }

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
        if (ch === '\r' && next === '\n') {
          cell += '\n';
          lineNumber += 1;
          i += 1;
        } else if (ch === '\n' || ch === '\r') {
          lineNumber += 1;
        }
      }
    } else if (ch === '"' && cell.length === 0) {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(cell);
      rows.push({ line: rowStartLine, cells: row });
      row = [];
      cell = '';
      lineNumber += 1;
      rowHasStarted = false;
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      row.push(cell);
      rows.push({ line: rowStartLine, cells: row });
      row = [];
      cell = '';
      lineNumber += 1;
      rowHasStarted = false;
    } else {
      cell += ch;
    }
  }

  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push({ line: rowStartLine, cells: row });
  }

  while (
    rows.length > 0 &&
    rows[rows.length - 1].cells.length === 1 &&
    rows[rows.length - 1].cells[0] === ''
  ) {
    rows.pop();
  }

  return rows;
}

export function parseCsvRows(input) {
  return parseCsvRowsWithLines(input).map((r) => r.cells);
}

export function serializeCsvRows(rows) {
  return rows
    .map((row) =>
      row
        .map((cell) => {
          if (/[",\r\n]/.test(cell)) {
            return `"${cell.replace(/"/g, '""')}"`;
          }
          return cell;
        })
        .join(','),
    )
    .join('\n');
}

export function detectInputFormat(rawInput, requestedMode = 'auto', fileName = '') {
  if (requestedMode && requestedMode !== 'auto') return requestedMode;
  const trimmed = rawInput.trim();
  if (!trimmed) return 'text';

  const ext = String(fileName || '').toLowerCase();

  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed !== null && typeof parsed === 'object') {
        return 'json';
      }
    } catch {
      // Not valid JSON; fall through
    }
  }

  const parsedCsv = parseCsvRowsWithLines(trimmed);
  if (parsedCsv.length >= 2) {
    const header = parsedCsv[0].cells;
    const colCount = header.length;
    const minCols = ext.endsWith('.csv') ? 2 : 3;
    if (colCount >= minCols) {
      const sampleRows = parsedCsv.slice(1, Math.min(parsedCsv.length, 6));
      const consistent = sampleRows.every((r) => r.cells.length === colCount);
      const looksLikeHeaders = header.every(
        (h) => h.trim().length > 0 && h.trim().length <= 42 && !/^\d{4}-\d{2}-\d{2}T/.test(h.trim()),
      );
      if (consistent && looksLikeHeaders) {
        return 'csv';
      }
    }
  }

  return 'text';
}

function scrubTextSpanPass(text, vault, categories, customEntities, recordFinding) {
  if (!text) return text;
  const candidates = collectCandidateSpans(text, categories, customEntities);
  if (candidates.length === 0) return text;
  const selected = selectNonOverlappingSpans(candidates);

  let out = '';
  let cursor = 0;
  for (const span of selected) {
    if (span.start < cursor) continue;
    out += text.slice(cursor, span.start);
    const entry = vault.getOrAssign(
      span.raw,
      span.category,
      span.rule,
      span.tokenPrefix,
      span.caseSensitive,
    );
    recordFinding(span, entry);
    out += entry.token;
    cursor = span.end;
  }
  out += text.slice(cursor);
  return out;
}

function scrubStructuredLeaf(value, fieldKey, vault, categories, customEntities, recordFinding) {
  const trimmed = value.trim();
  if (!trimmed) return value;

  const normalScrubbed = scrubTextSpanPass(value, vault, categories, customEntities, recordFinding);
  if (normalScrubbed !== value) {
    return normalScrubbed;
  }

  if (fieldKey) {
    const cleanKey = fieldKey.trim();
    if (categories.dob && DOB_FIELD_KEY_RE.test(cleanKey) && DATE_VALUE_RE.test(trimmed)) {
      const entry = vault.getOrAssign(trimmed, 'dob', 'dob_field', 'DOB', true);
      recordFinding(
        { start: 0, end: trimmed.length, raw: trimmed, category: 'dob', rule: 'dob_field', tokenPrefix: 'DOB' },
        entry,
      );
      return entry.token;
    }
    if (
      categories.secrets &&
      SENSITIVE_FIELD_KEY_RE.test(cleanKey) &&
      trimmed.length >= 6 &&
      !TEMPLATE_PLACEHOLDER_RE.test(trimmed)
    ) {
      const entry = vault.getOrAssign(trimmed, 'secrets', 'secret_field', 'SECRET', true);
      recordFinding(
        { start: 0, end: trimmed.length, raw: trimmed, category: 'secrets', rule: 'secret_field', tokenPrefix: 'SECRET' },
        entry,
      );
      return entry.token;
    }
  }

  return value;
}

function scrubJsonNode(node, parentKey, jsonPath, vault, categories, customEntities, onLeafFinding) {
  if (typeof node === 'string') {
    return scrubStructuredLeaf(node, parentKey, vault, categories, customEntities, (span, entry) => {
      onLeafFinding(span, entry, jsonPath);
    });
  }
  if (Array.isArray(node)) {
    return node.map((item, idx) =>
      scrubJsonNode(item, parentKey, `${jsonPath}[${idx}]`, vault, categories, customEntities, onLeafFinding),
    );
  }
  if (node !== null && typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const childPath = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k)
        ? `${jsonPath}.${k}`
        : `${jsonPath}[${JSON.stringify(k)}]`;
      out[k] = scrubJsonNode(v, k, childPath, vault, categories, customEntities, onLeafFinding);
    }
    return out;
  }
  return node;
}

/**
 * Independent second-pass zero-leak verifier over scrubbed output.
 */
export function verifyZeroLeaks({ scrubbedOutput, vaultEntries, categories, customEntities }) {
  const residualLeaks = [];
  let tokenStripped = scrubbedOutput;
  for (const entry of vaultEntries) {
    tokenStripped = tokenStripped.split(entry.token).join(' ');
  }

  const lowerStripped = tokenStripped.toLowerCase();
  for (const entry of vaultEntries) {
    if (entry.original.length < 3) continue;
    if (entry.caseSensitive) {
      if (tokenStripped.includes(entry.original)) {
        residualLeaks.push({
          kind: 'vault-residual',
          token: entry.token,
          category: entry.category,
          masked: entry.masked,
        });
      }
    } else if (entry.category === 'custom') {
      const re = new RegExp(escapeRegExp(entry.original), 'gi');
      let m;
      while ((m = re.exec(tokenStripped)) !== null) {
        const prevChar = m.index > 0 ? tokenStripped[m.index - 1] : undefined;
        const nextChar =
          m.index + m[0].length < tokenStripped.length
            ? tokenStripped[m.index + m[0].length]
            : undefined;
        const startsWord = isWordChar(entry.original[0]);
        const endsWord = isWordChar(entry.original[entry.original.length - 1]);
        if (!(startsWord && isWordChar(prevChar)) && !(endsWord && isWordChar(nextChar))) {
          residualLeaks.push({
            kind: 'vault-residual',
            token: entry.token,
            category: entry.category,
            masked: entry.masked,
          });
          break;
        }
      }
    } else if (lowerStripped.includes(entry.original.toLowerCase())) {
      residualLeaks.push({
        kind: 'vault-residual',
        token: entry.token,
        category: entry.category,
        masked: entry.masked,
      });
    }
  }

  const residualSpans = selectNonOverlappingSpans(
    collectCandidateSpans(tokenStripped, categories, customEntities),
  );
  for (const span of residualSpans) {
    residualLeaks.push({
      kind: 'pattern-residual',
      category: span.category,
      rule: span.rule,
      masked: maskSecret(span.raw, span.tokenPrefix),
    });
  }

  return {
    passed: residualLeaks.length === 0,
    residualCount: residualLeaks.length,
    residualLeaks,
  };
}

/**
 * Scan and deterministically scrub plain text, prompts, CSVs, or JSON payloads.
 */
export function scanAndScrubText(rawInput, options = {}) {
  const input = String(rawInput ?? '');
  const fileName = options.fileName ?? '<stdin>';
  const requestedFormat = options.format ?? 'auto';
  const showRaw = Boolean(options.showRaw);
  const customEntities = Array.isArray(options.customEntities) ? options.customEntities : [];
  const categories = {
    ...DEFAULT_CATEGORIES,
    ...(options.categories || {}),
  };

  const detectedFormat = detectInputFormat(input, requestedFormat, fileName);
  const vault = new DeterministicVault(input);
  const findings = [];
  const warnings = [];
  let scrubbedOutput = '';
  let jsonValid = null;

  const pushFinding = (span, entry, loc) => {
    const finding = {
      index: findings.length + 1,
      rule: span.rule,
      category: span.category,
      token: entry.token,
      tokenPrefix: entry.tokenPrefix,
      masked: entry.masked,
      ...loc,
    };
    if (showRaw) {
      finding.raw = span.raw;
    }
    findings.push(finding);
  };

  if (detectedFormat === 'csv') {
    const parsedRows = parseCsvRowsWithLines(input);
    if (parsedRows.length === 0) {
      scrubbedOutput = '';
    } else {
      const header = parsedRows[0].cells;
      const scrubbedRows = [header];
      for (let r = 1; r < parsedRows.length; r += 1) {
        const { line, cells } = parsedRows[r];
        const scrubbedRow = cells.map((cell, colIndex) => {
          const columnName = header[colIndex] ?? `col_${colIndex + 1}`;
          return scrubStructuredLeaf(
            cell,
            columnName,
            vault,
            categories,
            customEntities,
            (span, entry) => {
              pushFinding(span, entry, {
                line,
                row: r + 1,
                columnName,
                location: `row ${r + 1}, col ${columnName} (line ${line})`,
              });
            },
          );
        });
        scrubbedRows.push(scrubbedRow);
      }
      scrubbedOutput = serializeCsvRows(scrubbedRows);
    }
  } else if (detectedFormat === 'json') {
    try {
      const parsed = JSON.parse(input);
      const scrubbedNode = scrubJsonNode(
        parsed,
        undefined,
        '$',
        vault,
        categories,
        customEntities,
        (span, entry, jsonPath) => {
          pushFinding(span, entry, {
            jsonPath,
            location: jsonPath,
          });
        },
      );
      scrubbedOutput = JSON.stringify(scrubbedNode, null, 2);
      JSON.parse(scrubbedOutput);
      jsonValid = true;
    } catch {
      warnings.push('Input is not valid JSON; fell back to plain text scanning.');
      const lineStarts = buildLineStarts(input);
      scrubbedOutput = scrubTextSpanPass(input, vault, categories, customEntities, (span, entry) => {
        const { line, column } = offsetToLineCol(lineStarts, span.start);
        pushFinding(span, entry, {
          line,
          column,
          location: `line ${line}:${column}`,
        });
      });
      jsonValid = false;
    }
  } else {
    const lineStarts = buildLineStarts(input);
    scrubbedOutput = scrubTextSpanPass(input, vault, categories, customEntities, (span, entry) => {
      const { line, column } = offsetToLineCol(lineStarts, span.start);
      pushFinding(span, entry, {
        line,
        column,
        location: `line ${line}:${column}`,
      });
    });
  }

  const vaultEntries = vault.getEntries();
  const categoryCounts = {};
  for (const cat of ALL_CATEGORIES) {
    categoryCounts[cat] = 0;
  }
  for (const f of findings) {
    categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
  }

  const tokenSummary = vaultEntries.map((entry) => {
    const summary = {
      token: entry.token,
      category: entry.category,
      rule: entry.rule,
      masked: entry.masked,
      occurrences: entry.occurrences,
    };
    if (showRaw) {
      summary.raw = entry.original;
    }
    return summary;
  });

  const verification = verifyZeroLeaks({
    scrubbedOutput,
    vaultEntries,
    categories,
    customEntities,
  });

  return {
    tool: 'prompt-leak-scan',
    version: VERSION,
    fileName,
    detectedFormat,
    sha256: sha256Hex(input),
    scrubbedSha256: sha256Hex(scrubbedOutput),
    overallPassed: findings.length === 0,
    totalFindings: findings.length,
    uniqueFindings: vaultEntries.length,
    showRaw,
    jsonValid,
    categoryCounts,
    findings,
    tokenSummary,
    verification,
    warnings,
    scrubbedOutput,
  };
}

/**
 * Generates a realistic synthetic incident prompt at runtime containing all 11 core leak types.
 * Token strings are assembled dynamically so source files contain zero static secret literals.
 */
export function getDemoPromptPayload() {
  const awsAccess = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
  const awsSecret = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
  const stripeKey = ['sk', 'live', '51Nx92KpQz7Lm4Vr8Tb2Yw6Hc9Jd3Kf0Mn'].join('_');
  const ghClassic = ['ghp', '9xK4mN2pQ7rS5tU8vW1yZ3aB6cD0eF4gH2jL'].join('_');
  const ghFineGrained = ['github', 'pat', '11A2B3C4D5E6F7G8H9I0J1_K2L3M4N5O6P7Q8R9S0T1U2V3'].join('_');
  const jwtHeader = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
  const jwtPayload = 'eyJzdWIiOiJ1c3JfODQyMSIsImVtYWlsIjoiZWxlbmEudmFuY2VAbWVyaWRpYW5oZWFsdGguaW8ifQ';
  const jwtSig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const jwt = [jwtHeader, jwtPayload, jwtSig].join('.');
  const dbUrl = [
    'postgres://svc_billing:',
    'Pr0d_V4ult_9921!',
    '@db-prod-01.meridianhealth.internal:5432/ledger',
  ].join('');
  const pemBlock = [
    ['-----BEGIN ', 'PRIVATE KEY-----'].join(''),
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsyntheticKey',
    'DataLine01ForOfflinePromptLeakScanDemoVerificationOnly0000000001',
    ['-----END ', 'PRIVATE KEY-----'].join(''),
  ].join('\n');

  return [
    '[2026-12-25T14:22:01Z] ERROR billing-worker (Meridian Health)',
    'Reporter: Elena Vance <elena.vance@meridianhealth.io> | On-Call: ops-oncall@meridianhealth.io',
    'Follow-up: confirm rotation with elena.vance@meridianhealth.io after redeploy.',
    'Customer Record: SSN 412-88-3904 | Phone: (415) 890-4421',
    'Refund Card: 4532-0151-1283-0366 | SEPA IBAN: DE89 3704 0044 0532 0130 00',
    '',
    '# Environment dump (DO NOT PASTE RAW INTO AN LLM):',
    `AWS_ACCESS_KEY_ID=${awsAccess}`,
    `AWS_SECRET_ACCESS_KEY=${awsSecret}`,
    `STRIPE_SECRET_KEY=${stripeKey}`,
    `GITHUB_TOKEN=${ghClassic}`,
    `GITHUB_FINE_GRAINED_PAT=${ghFineGrained}`,
    `DATABASE_URL=${dbUrl}`,
    `Authorization: Bearer ${jwt}`,
    '',
    '# Signing key accidentally copied into prompt:',
    pemBlock,
    '',
    'Question for AI: Explain why the webhook failed and write a safe retry helper.',
  ].join('\n');
}
