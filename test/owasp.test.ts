/** The OWASP Top 10:2025 table and a finding's category (src/owasp.mts). */
import { describe, expect, it } from 'vitest';
import { cweIds, cweUrl, OWASP_TOP10, owaspCategory, owaspOf } from '../src/owasp.mjs';

describe('OWASP Top 10:2025', () => {
  it('ten categories, each CWE in one only, as OWASP maps them (249 in all)', () => {
    expect(OWASP_TOP10.map((c) => c.id)).toEqual([...Array(10)].map((_, i) => `A${String(i + 1).padStart(2, '0')}:2025`));
    const all = OWASP_TOP10.flatMap((c) => c.cwes);
    expect(all).toHaveLength(249);
    expect(new Set(all).size).toBe(all.length);
    expect(owaspCategory('A09:2025')).toMatchObject({
      name: 'Security Logging and Alerting Failures',
      url: 'https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/',
    });
    expect(owaspCategory('A11:2025')).toBeUndefined();
  });

  it('CWE IDs from what the tools write, each once', () => {
    expect(cweIds(['CWE-079', 'external/cwe/cwe-079', 'cwe-89', 'CWE-134: Use of Externally-Controlled Format String'])).toEqual([
      'CWE-79',
      'CWE-89',
      'CWE-134',
    ]);
    expect(cweIds('CWE-1321')).toEqual(['CWE-1321']);
    expect(cweIds(undefined)).toEqual([]);
    expect(cweIds(['NVD-CWE-noinfo', 'A03:2021 - Injection'])).toEqual([]);
    expect(cweUrl('CWE-79')).toBe('https://cwe.mitre.org/data/definitions/79.html');
  });

  it("a component's finding is A03, whatever its advisory's CWE; code by its first mapped CWE; else none", () => {
    for (const check of ['audit', 'eol', 'libraries', 'image']) expect(owaspOf({ check, cwe: ['CWE-79'] })).toBe('A03:2025');
    expect(owaspOf({ check: 'codeql', cwe: ['CWE-79', 'CWE-116'] })).toBe('A05:2025');
    expect(owaspOf({ check: 'secrets', cwe: ['CWE-798'] })).toBe('A07:2025');
    // an infrastructure misconfiguration: A02, with no CWE from Trivy
    expect(owaspOf({ check: 'iac' })).toBe('A02:2025');
    // the first that maps: CWE-400 (resource consumption) maps nowhere
    expect(owaspOf({ check: 'semgrep', cwe: ['CWE-400', 'CWE-22'] })).toBe('A01:2025');
    expect(owaspOf({ check: 'semgrep', cwe: ['CWE-400'] })).toBeUndefined();
    expect(owaspOf({ check: 'sonarqube' })).toBeUndefined();
  });
});
