import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const ALLOWED_DOMAIN = 'drngpasc.ac.in';

export function normalizeDobString(rawDob, dateFormat = 'YYYY-MM-DD') {
  if (typeof rawDob !== 'string') return null;
  const trimmed = rawDob.trim();
  if (!trimmed || FORMULA_PREFIX_RE.test(trimmed) || CONTROL_CHAR_RE.test(trimmed)) {
    return null;
  }

  let year;
  let month;
  let day;

  if (dateFormat === 'YYYY-MM-DD') {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
    if (!match) return null;
    year = Number(match[1]);
    month = Number(match[2]);
    day = Number(match[3]);
  } else if (dateFormat === 'DD-MM-YYYY' || dateFormat === 'DD/MM/YYYY') {
    const sep = dateFormat.includes('/') ? '/' : '-';
    const regex = sep === '/' ? /^(\d{2})\/(\d{2})\/(\d{4})$/ : /^(\d{2})-(\d{2})-(\d{4})$/;
    const match = regex.exec(trimmed);
    if (!match) return null;
    day = Number(match[1]);
    month = Number(match[2]);
    year = Number(match[3]);
  } else {
    throw new Error(`Unsupported date format: ${dateFormat}`);
  }

  const maxYear = new Date().getUTCFullYear() - 15;
  if (year < 1970 || year > maxYear || month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }

  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    return null;
  }

  return `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

export function normalizeCollegeEmail(rawEmail) {
  if (typeof rawEmail !== 'string') return null;
  const trimmed = rawEmail.trim();
  if (!trimmed || FORMULA_PREFIX_RE.test(trimmed) || CONTROL_CHAR_RE.test(trimmed)) {
    return null;
  }
  const normalized = trimmed.toLowerCase();
  if (!/^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(normalized)) {
    return null;
  }
  const parts = normalized.split('@');
  if (parts.length !== 2 || parts[1] !== ALLOWED_DOMAIN) {
    return null;
  }
  return normalized;
}

export function computeDobHmacHex(pepper, normalizedEmail, isoDob) {
  if (typeof pepper !== 'string' || pepper.length < 16) {
    throw new Error('DOB_HMAC_PEPPER must be at least 16 characters.');
  }
  return crypto
    .createHmac('sha256', pepper)
    .update(`${normalizedEmail}:${isoDob}`)
    .digest('hex');
}

export function parseCsvText(csvText) {
  const lines = csvText
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length < 2) {
    throw new Error('CSV must include a header row and at least one data row.');
  }

  const splitRow = (line) =>
    line.split(',').map((cell) => cell.trim().replace(/^"(.*)"$/, '$1').trim());

  const headers = splitRow(lines[0]).map((h) => h.toLowerCase());
  const emailIdx = headers.findIndex((h) => h === 'email' || h === 'email id' || h === 'email_id');
  const dobIdx = headers.findIndex((h) => h === 'dob' || h === 'date of birth' || h === 'date_of_birth');

  if (emailIdx === -1 || dobIdx === -1) {
    throw new Error('CSV header must include Email ID and DOB columns.');
  }

  return lines.slice(1).map((line, idx) => {
    const cols = splitRow(line);
    return {
      rowNumber: idx + 2,
      rawEmail: cols[emailIdx] ?? '',
      rawDob: cols[dobIdx] ?? '',
    };
  });
}

export function validateAndPrepareImport({
  rows,
  pepper,
  dateFormat = 'YYYY-MM-DD',
  maxPilotRows = 30,
}) {
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new Error('No student rows found to import.');
  }
  if (rows.length > maxPilotRows) {
    throw new Error(`Row count (${rows.length}) exceeds configured pilot limit (${maxPilotRows}).`);
  }

  const errors = [];
  const seenEmails = new Map();
  const prepared = [];

  for (const row of rows) {
    const email = normalizeCollegeEmail(row.rawEmail);
    if (!email) {
      errors.push(`Row ${row.rowNumber}: Invalid or unauthorized college email.`);
      continue;
    }

    const dob = normalizeDobString(row.rawDob, dateFormat);
    if (!dob) {
      errors.push(`Row ${row.rowNumber}: Invalid date of birth format or calendar date.`);
      continue;
    }

    if (seenEmails.has(email)) {
      errors.push(
        `Row ${row.rowNumber}: Duplicate email detected (first seen at row ${seenEmails.get(email)}).`
      );
      continue;
    }

    seenEmails.set(email, row.rowNumber);
    prepared.push({
      email,
      dob_hmac: computeDobHmacHex(pepper, email, dob),
    });
  }

  if (errors.length > 0) {
    const err = new Error(`Validation failed with ${errors.length} error(s):\n${errors.join('\n')}`);
    err.validationErrors = errors;
    throw err;
  }

  return prepared;
}

async function runCli() {
  const args = process.argv.slice(2);
  const fileArgIdx = args.indexOf('--file');
  const batchArgIdx = args.indexOf('--batch');
  const formatArgIdx = args.indexOf('--date-format');
  const applyMode = args.includes('--apply');

  if (fileArgIdx === -1 || !args[fileArgIdx + 1]) {
    console.error('Usage: node scripts/import-dob-registry.mjs --file <path.csv> [--date-format YYYY-MM-DD] [--apply --batch <batch-id>]');
    process.exit(1);
  }

  const filePath = path.resolve(args[fileArgIdx + 1]);
  const dateFormat = formatArgIdx !== -1 && args[formatArgIdx + 1] ? args[formatArgIdx + 1] : 'YYYY-MM-DD';
  const batchId = batchArgIdx !== -1 && args[batchArgIdx + 1] ? args[batchArgIdx + 1] : '';
  const pepper = process.env.DOB_HMAC_PEPPER || '';

  const csvText = await fs.readFile(filePath, 'utf8');
  const rows = parseCsvText(csvText);
  const records = validateAndPrepareImport({ rows, pepper, dateFormat });

  console.log(`Dry-run validation passed: ${records.length} valid unique record(s) prepared.`);

  if (!applyMode) {
    console.log('Dry-run mode active (--apply not passed). No database changes were made.');
    return;
  }

  if (!batchId) {
    throw new Error('--batch <batch-id> is required when using --apply.');
  }

  const supabaseUrl = process.env.SUPABASE_URL || '';
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  if (!supabaseUrl || !serviceRoleKey) {
    throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required for --apply.');
  }

  const { createClient } = await import('@supabase/supabase-js');
  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data, error } = await supabaseAdmin.rpc('dob_import_registry_batch', {
    p_records: records,
    p_source_batch: batchId,
    p_actor: process.env.IMPORT_ACTOR || 'cli-admin',
  });

  if (error) {
    throw error;
  }

  console.log('Import complete:', JSON.stringify(data));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
