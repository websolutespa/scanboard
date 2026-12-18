/**
 * The licence policy of `"licences"` in scanboard.json, part of `audit`: each production dependency's licence against
 * the patterns denied. Pure: the SPDX expressions, the policy, and the licence as each source records it; the files and
 * the registries are read by licence-sources.mts.
 *
 * - **SPDX expressions** read as they are: `MIT OR GPL-3.0-only` passes a policy denying `GPL-*` (MIT can be chosen),
 *   `MIT AND GPL-3.0-only` doesn't; `GPL-2.0-only WITH Classpath-exception-2.0` is GPL-2.0-only's.
 * - **A licence that isn't an expression** (`Apache 2.0`, a licence's whole text, a file) is unknown, never allowed;
 *   a few common spellings and PyPI's classifiers are read as the SPDX identifiers they stand for.
 * - **Patterns**: SPDX identifiers, case-insensitive, `*` for any run of characters: `GPL-*` denies GPL-2.0-only and
 *   GPL-3.0-or-later, not LGPL-2.1-only; `*GPL*` all three and an unversioned `GPL`.
 */

export interface LicencePolicy {
  /** SPDX identifier patterns that mustn't be shipped */
  deny: string[];
  /** packages accepted whatever their licence (a name, or a pattern with `*`), with why: no finding for them */
  packages: Record<string, string>;
}

export type Ecosystem = 'npm' | 'pypi' | 'composer' | 'nuget';

/** A production dependency's licence, as found: an expression, or why there's none to read. */
export interface PackageLicence {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** the SPDX expression (or what stands in for one) */
  licence?: string;
  /** where it was read: "package-lock.json", "node_modules", "the npm registry"… */
  source?: string;
  /** with no licence: why ("the registry has none", "a licence file, not an expression") */
  missing?: string;
}

export type Verdict = { verdict: 'allowed' } | { verdict: 'denied'; denied: string[] } | { verdict: 'unknown'; why: string };

// ---------- SPDX expressions

type Node = { id: string } | { op: 'AND' | 'OR'; left: Node; right: Node };

/** The expression's tree, or why it isn't one. Operators in any case (npm's packages write `or` too). */
export function parseSpdx(expression: string): Node | string {
  const tokens = expression.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const peek = () => tokens[i]?.toUpperCase();
  const isId = (t: string | undefined) => !!t && /^[A-Za-z0-9.+:-]+$/.test(t) && !['AND', 'OR', 'WITH'].includes(t.toUpperCase());
  const atom = (): Node | string => {
    if (peek() === '(') {
      i++;
      const inner = or();
      if (typeof inner === 'string') return inner;
      if (peek() !== ')') return 'a parenthesis left open';
      i++;
      return inner;
    }
    const t = tokens[i];
    if (!isId(t)) return t === undefined ? 'it ends where a licence is expected' : `"${t}" where a licence is expected`;
    i++;
    // an exception narrows the licence it follows: the licence decides
    if (peek() === 'WITH') {
      if (!isId(tokens[i + 1])) return 'WITH without an exception';
      i += 2;
    }
    return { id: t };
  };
  const chain = (op: 'AND' | 'OR', next: () => Node | string) => (): Node | string => {
    let left = next();
    while (typeof left !== 'string' && peek() === op) {
      i++;
      const right = next();
      if (typeof right === 'string') return right;
      left = { op, left, right };
    }
    return left;
  };
  const and = chain('AND', atom);
  const or = chain('OR', and);
  if (!tokens.length) return 'empty';
  const tree = or();
  if (typeof tree === 'string') return tree;
  if (i < tokens.length) return `"${tokens[i]}" after a complete expression`;
  return tree;
}

const patternOf = (p: string) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');

/** Whether a name matches one of the patterns (`*` for any run of characters; package names compared as they are). */
export const matchesAny = (name: string, patterns: readonly string[], caseless = true) =>
  patterns.some((p) => (caseless ? patternOf(p) : new RegExp(patternOf(p).source)).test(name));

/** An expression against the denied patterns: allowed when the licences it lets you choose include no denied one. */
export function judge(expression: string | undefined, deny: readonly string[]): Verdict {
  if (!expression) return { verdict: 'unknown', why: 'no licence recorded' };
  const tree = parseSpdx(normalizeLicence(expression));
  if (typeof tree === 'string') return { verdict: 'unknown', why: `"${short(expression)}" isn't an SPDX expression (${tree})` };
  // the denied licences that can't be avoided: none when one side of an OR is free of them
  const blocking = (n: Node): string[] => {
    if ('id' in n) return matchesAny(n.id, deny) ? [n.id] : [];
    const l = blocking(n.left);
    const r = blocking(n.right);
    if (n.op === 'AND') return [...l, ...r];
    return l.length && r.length ? [...l, ...r] : [];
  };
  const denied = [...new Set(blocking(tree))];
  return denied.length ? { verdict: 'denied', denied } : { verdict: 'allowed' };
}

const short = (s: string) => (s.length > 60 ? `${s.slice(0, 57).trimEnd()}…` : s).replace(/\s+/g, ' ');

/** Common spellings of the usual licences, as their SPDX identifiers; anything else as it is. */
const SPELLINGS: [RegExp, string][] = [
  [/^(the )?mit( license)?$/i, 'MIT'],
  [/^(the )?apache( software)?( license)?,?( version)? ?2(\.0)?$/i, 'Apache-2.0'],
  [/^(the )?isc( license)?$/i, 'ISC'],
  [/^bsd[- ]?3[- ]clause( license)?$|^new bsd( license)?$/i, 'BSD-3-Clause'],
  [/^bsd[- ]?2[- ]clause( license)?$|^simplified bsd( license)?$/i, 'BSD-2-Clause'],
  [/^mpl[- ]?2(\.0)?$|^mozilla public license,? (version )?2\.0$/i, 'MPL-2.0'],
  [/^public domain$/i, 'LicenseRef-public-domain'],
];
export function normalizeLicence(licence: string): string {
  const t = licence.trim().replace(/^\((.*)\)$/s, (m, inner: string) => (inner.includes('(') ? m : inner));
  for (const [re, id] of SPELLINGS) if (re.test(t)) return id;
  return t;
}

// ---------- what each source records

/** package.json's `license` (a string, or the old `{ type }`), or the old `licenses` list (any of them). */
export function npmLicence(manifest: { license?: unknown; licenses?: unknown }): { licence?: string; missing?: string } {
  const typeOf = (x: unknown) => (typeof x === 'string' ? x : typeof x === 'object' && x && 'type' in x ? String(x.type) : undefined);
  const one = typeOf(manifest.license);
  const many = Array.isArray(manifest.licenses) ? manifest.licenses.map(typeOf).filter((x): x is string => !!x) : [];
  const licence = one ?? (many.length ? many.map((l) => (/\s/.test(l) ? `(${l})` : l)).join(' OR ') : undefined);
  if (!licence) return { missing: 'no licence in its package.json' };
  if (/^see licen[cs]e in /i.test(licence)) return { missing: `a licence file, not an expression (${short(licence)})` };
  return { licence };
}

/** composer.lock's `license` list: the package may be used under any of them. */
export function composerLicence(licences: unknown): { licence?: string; missing?: string } {
  const list = Array.isArray(licences) ? licences.filter((x): x is string => typeof x === 'string' && !!x.trim()) : [];
  if (!list.length) return { missing: 'no licence in composer.lock' };
  return { licence: list.map((l) => (/\s/.test(l.trim()) ? `(${l.trim()})` : l.trim())).join(' OR ') };
}

/** PyPI's trove classifiers, as SPDX identifiers: the versioned ones only, but GPL's family unversioned too. */
const CLASSIFIERS: Record<string, string> = {
  'MIT License': 'MIT',
  'MIT No Attribution License (MIT-0)': 'MIT-0',
  'Apache Software License': 'Apache-2.0',
  'BSD License': 'BSD',
  'ISC License (ISCL)': 'ISC',
  'Python Software Foundation License': 'PSF-2.0',
  'Mozilla Public License 2.0 (MPL 2.0)': 'MPL-2.0',
  'The Unlicense (Unlicense)': 'Unlicense',
  'Zope Public License': 'ZPL-2.1',
  'GNU General Public License (GPL)': 'GPL',
  'GNU General Public License v2 (GPLv2)': 'GPL-2.0-only',
  'GNU General Public License v2 or later (GPLv2+)': 'GPL-2.0-or-later',
  'GNU General Public License v3 (GPLv3)': 'GPL-3.0-only',
  'GNU General Public License v3 or later (GPLv3+)': 'GPL-3.0-or-later',
  'GNU Lesser General Public License v2 (LGPLv2)': 'LGPL-2.0-only',
  'GNU Lesser General Public License v2 or later (LGPLv2+)': 'LGPL-2.0-or-later',
  'GNU Lesser General Public License v3 (LGPLv3)': 'LGPL-3.0-only',
  'GNU Lesser General Public License v3 or later (LGPLv3+)': 'LGPL-3.0-or-later',
  'GNU Library or Lesser General Public License (LGPL)': 'LGPL',
  'GNU Affero General Public License v3': 'AGPL-3.0-only',
  'GNU Affero General Public License v3 or later (AGPLv3+)': 'AGPL-3.0-or-later',
  'Eclipse Public License 2.0 (EPL-2.0)': 'EPL-2.0',
};

/**
 * A Python package's licence from its core metadata (a dist-info's METADATA, or PyPI's JSON as the same fields):
 * License-Expression first (PEP 639), then a License that reads as an expression (not a licence's text), then the
 * licence classifiers (any of them).
 */
export function pythonLicence(m: { expression?: string | null; license?: string | null; classifiers?: string[] }): {
  licence?: string;
  missing?: string;
} {
  if (m.expression?.trim()) return { licence: m.expression.trim() };
  const text = m.license?.trim();
  if (text && text.length <= 80 && !text.includes('\n') && typeof parseSpdx(normalizeLicence(text)) !== 'string') return { licence: text };
  const ids = [
    ...new Set(
      (m.classifiers ?? [])
        .filter((c) => c.startsWith('License :: '))
        .map((c) => CLASSIFIERS[c.split(' :: ').at(-1) ?? ''])
        .filter((x): x is string => !!x),
    ),
  ];
  if (ids.length) return { licence: ids.join(' OR ') };
  if (text) return { licence: text };
  return { missing: 'no licence in its metadata' };
}

/** A dist-info's METADATA (an email-style header): the fields pythonLicence reads. */
export function parseMetadata(text: string): { expression?: string; license?: string; classifiers: string[] } {
  const head = text.split(/\r?\n\r?\n/)[0];
  const fields: [string, string][] = [];
  for (const line of head.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && fields.length) fields[fields.length - 1][1] += `\n${line.trim()}`;
    else {
      const m = /^([\w-]+):\s?(.*)$/.exec(line);
      if (m) fields.push([m[1].toLowerCase(), m[2]]);
    }
  }
  const get = (k: string) => fields.find(([f]) => f === k)?.[1];
  return {
    expression: get('license-expression'),
    license: get('license'),
    classifiers: fields.filter(([f]) => f === 'classifier').map(([, v]) => v),
  };
}

/** A .nuspec's licence: `<license type="expression">`, else a licenseUrl that names one; a licence file is unknown. */
export function nuspecLicence(xml: string): { licence?: string; missing?: string } {
  const decode = (s: string) =>
    s
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, '&');
  const license = /<license\b([^>]*)>([^<]*)<\/license>/i.exec(xml);
  if (license) {
    const type = /type\s*=\s*["']([^"']*)["']/i.exec(license[1])?.[1].toLowerCase();
    if (type === 'expression') return { licence: decode(license[2].trim()) };
    if (type === 'file') return { missing: `a licence file in the package (${license[2].trim()}), not an expression` };
  }
  const url = /<licenseUrl>([^<]*)<\/licenseUrl>/i.exec(xml)?.[1].trim();
  if (url) {
    const u = decode(url);
    const named =
      /^https?:\/\/licenses\.nuget\.org\/(.+)$/i.exec(u)?.[1] ??
      /^https?:\/\/(?:www\.)?opensource\.org\/licen[cs]es\/([\w.+-]+?)(?:\.php|\.html)?\/?$/i.exec(u)?.[1] ??
      (/^https?:\/\/(?:www\.)?apache\.org\/licenses\/LICENSE-2\.0(?:\.(?:txt|html))?$/i.test(u) ? 'Apache-2.0' : undefined);
    if (named) return { licence: decodeURIComponent(named) };
    return { missing: `only a licence URL (${short(u)}), not an expression` };
  }
  return { missing: 'no licence in its .nuspec' };
}
