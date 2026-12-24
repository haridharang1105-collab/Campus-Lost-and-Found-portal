import { describe, expect, it } from 'vitest';
import {
  computeDobHmacHex,
  parseCsvText,
  validateAndPrepareImport,
} from './import-dob-registry.mjs';

const TEST_PEPPER = 'test-dob-pepper-secret-32-chars!!';

describe('import-dob-registry dry-run validator', () => {
  it('normalizes valid dummy CSV rows and computes keyed HMAC digests', () => {
    const csv = [
      'Email ID,DOB',
      '24UGCCA00112@DRNGPASC.AC.IN,2006-05-14',
      '24ugcca00113@drngpasc.ac.in,2006-08-22',
    ].join('\n');

    const rows = parseCsvText(csv);
    const prepared = validateAndPrepareImport({ rows, pepper: TEST_PEPPER });

    expect(prepared).toHaveLength(2);
    expect(prepared[0].email).toBe('24ugcca00112@drngpasc.ac.in');
    expect(prepared[0].dob_hmac).toBe(
      computeDobHmacHex(TEST_PEPPER, '24ugcca00112@drngpasc.ac.in', '2006-05-14')
    );
    expect(prepared[0].dob_hmac).toMatch(/^[0-9a-f]{64}$/);
  });

  it('rejects duplicate normalized emails and conflicting records', () => {
    const csv = [
      'Email ID,DOB',
      '24ugcca00112@drngpasc.ac.in,2006-05-14',
      '24UGCCA00112@drngpasc.ac.in,2006-05-15',
    ].join('\n');

    const rows = parseCsvText(csv);
    expect(() => validateAndPrepareImport({ rows, pepper: TEST_PEPPER })).toThrow(
      /Duplicate email detected/i
    );
  });

  it('rejects formula injection, non-college domains, and invalid calendar dates without leaking DOBs', () => {
    const csv = [
      'Email ID,DOB',
      '=cmd|calc,2006-05-14',
      'student@gmail.com,2006-05-14',
      '24ugcca00113@drngpasc.ac.in,2006-02-30',
    ].join('\n');

    const rows = parseCsvText(csv);
    let caught;
    try {
      validateAndPrepareImport({ rows, pepper: TEST_PEPPER });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeDefined();
    expect(caught.validationErrors).toHaveLength(3);
    expect(caught.message).not.toContain('2006-05-14');
    expect(caught.message).not.toContain('2006-02-30');
  });
});
