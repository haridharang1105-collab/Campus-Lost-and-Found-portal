import { describe, expect, it } from 'vitest';
import {
  extractEmailDomain,
  isAllowedCollegeEmail,
  normalizeEmail,
} from './domainValidation.js';

describe('domainValidation', () => {
  it('accepts valid @drngpasc.ac.in student emails', () => {
    expect(isAllowedCollegeEmail('24ugcca00112@drngpasc.ac.in')).toBe(true);
    expect(isAllowedCollegeEmail('faculty@drngpasc.ac.in')).toBe(true);
  });

  it('normalizes uppercase and surrounding whitespace before checking domain', () => {
    expect(normalizeEmail('  24UGCCA00112@DRNGPASC.AC.IN  ')).toBe('24ugcca00112@drngpasc.ac.in');
    expect(isAllowedCollegeEmail('  24UGCCA00112@DRNGPASC.AC.IN  ')).toBe(true);
    expect(isAllowedCollegeEmail('Student.Name@Drngpasc.Ac.In')).toBe(true);
  });

  it('rejects personal Gmail and other non-college domains', () => {
    expect(isAllowedCollegeEmail('student@gmail.com')).toBe(false);
    expect(isAllowedCollegeEmail('student@outlook.com')).toBe(false);
    expect(isAllowedCollegeEmail('student@othercollege.edu')).toBe(false);
  });

  it('rejects domain spoofing, subdomains when disabled, and malformed addresses', () => {
    expect(isAllowedCollegeEmail('attacker@drngpasc.ac.in.evil.com')).toBe(false);
    expect(isAllowedCollegeEmail('attacker@fakedrngpasc.ac.in')).toBe(false);
    expect(isAllowedCollegeEmail('student@mail.drngpasc.ac.in')).toBe(false);
    expect(isAllowedCollegeEmail('a@b@drngpasc.ac.in')).toBe(false);
    expect(isAllowedCollegeEmail('bad email@drngpasc.ac.in')).toBe(false);
    expect(isAllowedCollegeEmail('@drngpasc.ac.in')).toBe(false);
    expect(isAllowedCollegeEmail('')).toBe(false);
    expect(isAllowedCollegeEmail(null)).toBe(false);
    expect(extractEmailDomain('invalid')).toBeNull();
  });

  it('allows subdomains only when explicitly enabled', () => {
    expect(isAllowedCollegeEmail('student@mail.drngpasc.ac.in', ['drngpasc.ac.in'], true)).toBe(
      true
    );
  });
});
