/**
 * The OWASP Top 10:2025 (https://top10.owasp.org/2025/), each category with the CWEs OWASP maps to it ("List of Mapped
 * CWEs" on its page), and the category of a finding: from its check for vulnerable or outdated components (A03,
 * whatever the advisory's own CWE: the risk to this application is the component it ships), else from its CWEs.
 * Pure: tested in test/owasp.test.ts.
 */

export interface OwaspCategory {
  /** A01:2025 */
  id: string;
  name: string;
  url: string;
  cwes: number[];
}

const page = (id: string, name: string) => `https://top10.owasp.org/2025/${id.slice(0, 3)}_2025-${name.replace(/ /g, '_')}/`;
const category = (id: string, name: string, cwes: number[]): OwaspCategory => ({ id, name, url: page(id, name), cwes });

export const OWASP_TOP10: OwaspCategory[] = [
  category(
    'A01:2025',
    'Broken Access Control',
    [
      22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552,
      566, 601, 615, 639, 668, 732, 749, 862, 863, 918, 922, 1275,
    ],
  ),
  category('A02:2025', 'Security Misconfiguration', [5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174]),
  category('A03:2025', 'Software Supply Chain Failures', [447, 1035, 1104, 1329, 1357, 1395]),
  category(
    'A04:2025',
    'Cryptographic Failures',
    [
      261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759,
      760, 780, 916, 1240, 1241,
    ],
  ),
  category(
    'A05:2025',
    'Injection',
    [
      20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493,
      500, 564, 610, 643, 644, 917,
    ],
  ),
  category(
    'A06:2025',
    'Insecure Design',
    [
      73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642,
      646, 653, 656, 657, 676, 693, 799, 807, 841, 1021, 1022, 1125,
    ],
  ),
  category(
    'A07:2025',
    'Authentication Failures',
    [
      258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 613,
      620, 640, 798, 940, 941, 1390, 1391, 1392, 1393,
    ],
  ),
  category('A08:2025', 'Software or Data Integrity Failures', [345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926]),
  category('A09:2025', 'Security Logging and Alerting Failures', [117, 221, 223, 532, 778]),
  category(
    'A10:2025',
    'Mishandling of Exceptional Conditions',
    [209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478, 484, 550, 636, 703, 754, 755, 756],
  ),
];

const BY_ID = new Map(OWASP_TOP10.map((c) => [c.id, c]));
const BY_CWE = new Map(OWASP_TOP10.flatMap((c) => c.cwes.map((n) => [n, c] as const)));

export const owaspCategory = (id: string | undefined) => (id ? BY_ID.get(id) : undefined);

/**
 * CWE IDs as scanboard keeps them, "CWE-79": from "CWE-079", "cwe-79", "CWE-79: Improper Neutralization…" or
 * "external/cwe/cwe-079"; in order, each once.
 */
export function cweIds(raw: (string | undefined)[] | string | undefined): string[] {
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  const ids = list.map((s) => /cwe[-/](\d+)/i.exec(s ?? '')?.[1]).filter((n): n is string => !!n);
  return [...new Set(ids.map((n) => `CWE-${Number(n)}`))];
}

/** Checks whose findings are components: a vulnerable or outdated dependency, image package or runtime. */
const SUPPLY_CHAIN = new Set(['audit', 'eol', 'libraries', 'image']);

/**
 * A finding's OWASP Top 10:2025 category: A03 for a component, A07 for a leaked secret (CWE-798, hard-coded
 * credentials: said by the check, so results saved before findings had a `cwe` map too), A02 for an infrastructure
 * misconfiguration (iac), else its first mapped CWE's; none when no CWE maps.
 */
export function owaspOf(f: { check: string; cwe?: string[] }): string | undefined {
  if (SUPPLY_CHAIN.has(f.check)) return 'A03:2025';
  if (f.check === 'secrets') return 'A07:2025';
  // a misconfiguration (Trivy's checks name no CWE)
  if (f.check === 'iac') return 'A02:2025';
  for (const c of f.cwe ?? []) {
    const found = BY_CWE.get(Number(c.slice(4)));
    if (found) return found.id;
  }
  return undefined;
}

export const cweUrl = (cwe: string) => `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html`;
