/**
 * The `libraries` check: front-end libraries no lockfile lists, a jQuery copied into `wwwroot/lib`, a Bootstrap in a
 * theme folder, an AngularJS loaded from a CDN in a page. `audit` reads lockfiles, so it never sees them.
 *
 * Recognised as retire.js (https://retirejs.github.io/retire.js/, Apache-2.0) recognises them, with its signatures
 * (jsrepository-v5.json, the file its CLI uses): for each library, regexes for the file's name, its content (a version
 * comment, a version string in minified code), a rewrite of the content, SHA-1s of known copies, and CDN URLs; and its
 * vulnerable ranges, each with the advisory, CVEs, CWEs and severity. The matching here is retire.js's own (its
 * node/lib/retire.js), ported: scanboard runs no retire.js code, and nothing but the signatures' download leaves the
 * machine. Not ported: its `func` and `ast` extractors, which need to run or parse the code.
 *
 * The signatures are downloaded whole (about 650 KB) and cached for a day in <dataDir>/security/, trimmed to what's
 * used. Pure apart from loadSignatures, tested in test/libraries.test.ts on part of the real file
 * (test/samples/retire-signatures.json).
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';

export const SIGNATURES_URL = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json';
const MAX_AGE = 86_400_000;

/** retire.js's placeholder for a version in its regexes (its `replaceVersion`) */
const VERSION = '[0-9][0-9.a-z_\\-]+';

export interface Vulnerability {
  atOrAbove?: string;
  below?: string;
  excludes?: string[];
  severity?: string;
  cwe?: string[];
  identifiers?: { summary?: string; CVE?: string[]; githubID?: string; issue?: string; bug?: string; pr?: string; retid?: string };
  info?: string[];
}

export interface Library {
  npmname?: string;
  vulnerabilities: Vulnerability[];
  extractors: {
    filename?: string[];
    filecontent?: string[];
    filecontentreplace?: string[];
    uri?: string[];
    hashes?: Record<string, string>;
  };
}

/** The signatures as scanboard caches them: each library with what's used of it. */
export interface Signatures {
  fetchedAt: number;
  libraries: Record<string, Library>;
}

/** The download, trimmed to what's used: no `func` or `ast` extractor, no example; anything else is not the file. */
export function trimSignatures(raw: unknown, fetchedAt: number): Signatures | string {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return 'the retire.js signatures are not a JSON object';
  const libraries: Record<string, Library> = {};
  for (const [name, value] of Object.entries(raw as Record<string, unknown>)) {
    if (name === 'retire-example') continue;
    const lib = value as Partial<Library> & { extractors?: Record<string, unknown> };
    if (typeof lib !== 'object' || lib === null || typeof lib.extractors !== 'object' || lib.extractors === null) continue;
    const e = lib.extractors;
    const strings = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : undefined);
    libraries[name] = {
      ...(typeof lib.npmname === 'string' ? { npmname: lib.npmname } : {}),
      vulnerabilities: Array.isArray(lib.vulnerabilities) ? lib.vulnerabilities : [],
      extractors: {
        ...(strings(e.filename) ? { filename: strings(e.filename) } : {}),
        ...(strings(e.filecontent) ? { filecontent: strings(e.filecontent) } : {}),
        ...(strings(e.filecontentreplace) ? { filecontentreplace: strings(e.filecontentreplace) } : {}),
        ...(strings(e.uri) ? { uri: strings(e.uri) } : {}),
        ...(typeof e.hashes === 'object' && e.hashes !== null ? { hashes: e.hashes as Record<string, string> } : {}),
      },
    };
  }
  // the file has jQuery's entry since its first version: without it, this isn't the file
  if (!libraries.jquery?.vulnerabilities.length) return 'the retire.js signatures have no jquery entry: not the expected file';
  return { fetchedAt, libraries };
}

/** The signatures: the cached copy when under a day old, else downloaded. Unreachable: an older copy, with a note; none: why. */
export async function loadSignatures(
  cacheFile: string,
  fetchImpl: typeof fetch = fetch,
  now = Date.now(),
): Promise<{ signatures: Signatures; note?: string } | string> {
  let cached: Signatures | undefined;
  try {
    cached = JSON.parse(readFileSync(cacheFile, 'utf8')) as Signatures;
    if (typeof cached.fetchedAt !== 'number' || typeof cached.libraries !== 'object' || cached.libraries === null) cached = undefined;
  } catch {
    // none yet
  }
  if (cached && now - cached.fetchedAt < MAX_AGE) return { signatures: cached };
  let problem: string;
  try {
    const res = await fetchImpl(SIGNATURES_URL, { headers: { 'user-agent': 'scanboard' }, signal: AbortSignal.timeout(60_000) });
    if (!res.ok) problem = `raw.githubusercontent.com answered ${res.status}`;
    else {
      const trimmed = trimSignatures(await res.json(), now);
      if (typeof trimmed !== 'string') {
        try {
          writeFileSync(cacheFile, JSON.stringify(trimmed));
        } catch {
          // a cache that can't be written only costs the next run a download
        }
        return { signatures: trimmed };
      }
      problem = trimmed;
    }
  } catch (e) {
    problem = `raw.githubusercontent.com unreachable (${(e as Error).message})`;
  }
  if (cached)
    return { signatures: cached, note: `${problem}: using the signatures of ${new Date(cached.fetchedAt).toISOString().slice(0, 10)}` };
  return problem;
}

// ---------- matching, as retire.js does it

interface Compiled {
  name: string;
  /** its npm package's name */
  npm: string;
  filename: RegExp[];
  filecontent: RegExp[];
  filecontentreplace: { re: RegExp; replacement: string }[];
  uri: RegExp[];
}

/** Each library's regexes, the version placeholder filled in; one that doesn't compile is left out. */
export function compile(signatures: Signatures): Compiled[] {
  const re = (source: string, anchored = false) => {
    try {
      const s = source.replaceAll('§§version§§', VERSION);
      return new RegExp(anchored ? `^${s}$` : s, 'g');
    } catch {
      return undefined;
    }
  };
  const all = <T,>(list: (T | undefined)[]) => list.filter((x): x is T => !!x);
  return Object.entries(signatures.libraries).map(([name, lib]) => ({
    name,
    npm: lib.npmname ?? name,
    filename: all((lib.extractors.filename ?? []).map((s) => re(s, true))),
    filecontent: all((lib.extractors.filecontent ?? []).map((s) => re(s))),
    filecontentreplace: all(
      (lib.extractors.filecontentreplace ?? []).map((s) => {
        // "/regex/replacement/"
        const m = /^\/(.*[^\\])\/([^/]+)\/$/.exec(s);
        const r = m ? re(m[1]) : undefined;
        return r && m ? { re: r, replacement: m[2] } : undefined;
      }),
    ),
    uri: all((lib.extractors.uri ?? []).map((s) => re(s))),
  }));
}

export type How = 'content' | 'hash' | 'file name' | 'URL';

export interface Detection {
  library: string;
  version: string;
}

const minless = (v: string) => v.replace(/(\.|-)min$/, '');
// bundlers put content hashes where a version would be (svelte-890f984e77ad.js): not a version
const looksLikeHash = (v: string) => /^[0-9a-f]{7,}$/.test(minless(v));

function matches(re: RegExp, text: string): string[] {
  re.lastIndex = 0;
  const found: string[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m[1] !== undefined) found.push(m[1]);
    if (m[0] === '') re.lastIndex++;
  }
  return found;
}

const uniq = (list: Detection[]) => [...new Map(list.map((d) => [`${d.library} ${d.version}`, d])).values()];

/**
 * The libraries in a JavaScript file, as retire.js's scanFileContent and scanFileName find them: its content's
 * version strings, else a rewrite of its content, else its SHA-1 among known copies; else its file name.
 */
export function detectInFile(
  path: string,
  content: string,
  compiled: Compiled[],
  signatures: Signatures,
): { found: Detection[]; how?: How } {
  const text = content.replace(/(\r\n|\r)/g, '\n');
  const fromContent = uniq(
    compiled.flatMap((c) => c.filecontent.flatMap((re) => matches(re, text).map((v) => ({ library: c.name, version: minless(v) })))),
  );
  if (fromContent.length) return { found: fromContent, how: 'content' };
  const fromRewrite = uniq(
    compiled.flatMap((c) =>
      c.filecontentreplace.flatMap(({ re, replacement }) => {
        re.lastIndex = 0;
        const out: Detection[] = [];
        for (let m = re.exec(text); m; m = re.exec(text)) {
          out.push({ library: c.name, version: minless(m[0].replace(new RegExp(re.source), replacement)) });
          if (m[0] === '') re.lastIndex++;
        }
        return out;
      }),
    ),
  );
  if (fromRewrite.length) return { found: fromRewrite, how: 'content' };
  const sha1 = createHash('sha1').update(text).digest('hex');
  for (const [library, lib] of Object.entries(signatures.libraries)) {
    const version = lib.extractors.hashes?.[sha1];
    if (version) return { found: [{ library, version }], how: 'hash' };
  }
  const base = posix.basename(path.replace(/\\/g, '/'));
  const fromName = uniq(
    compiled.flatMap((c) =>
      c.filename.flatMap((re) =>
        matches(re, base)
          .filter((v) => !looksLikeHash(v))
          .map((v) => ({ library: c.name, version: minless(v) })),
      ),
    ),
  );
  return fromName.length ? { found: fromName, how: 'file name' } : { found: [] };
}

/** an npm CDN's path (jsDelivr's /npm/bootstrap@5.3.3/…, unpkg's /jquery@3.7.1/…): the package and its exact version */
const NPM_CDN_PATH = new RegExp(`^/(?:npm/)?((?:@[^/@]+/)?[^/@]+)@(${VERSION})(?:/|$)`);

/**
 * The libraries a script URL names (a CDN's): retire.js's `uri` regexes on the URL, its `filename` ones on its last
 * segment; and, which its signatures leave out, an npm CDN's path, which names the package and its version outright.
 */
export function detectInUrl(url: string, compiled: Compiled[]): Detection[] {
  const path = url.split(/[?#]/)[0];
  const base = path.split('/').pop() ?? '';
  const npm = NPM_CDN_PATH.exec(path.replace(/^(?:https?:)?\/\/[^/]+/i, ''));
  return uniq([
    ...compiled.flatMap((c) =>
      [...c.uri.flatMap((re) => matches(re, path)), ...c.filename.flatMap((re) => matches(re, base))]
        .filter((v) => !looksLikeHash(v))
        .map((v) => ({ library: c.name, version: minless(v) })),
    ),
    ...(npm ? compiled.filter((c) => c.npm === npm[1]).map((c) => ({ library: c.name, version: npm[2] })) : []),
  ]);
}

/** The script URLs of a page, each with its line: `<script … src="…">`, absolute or protocol-relative (a CDN's). */
export function scriptUrls(page: string): { url: string; line: number }[] {
  const found: { url: string; line: number }[] = [];
  const re = /<script\b[^>]*?\bsrc\s*=\s*["']?((?:https?:)?\/\/[^"'\s>]+)/gi;
  for (let m = re.exec(page); m; m = re.exec(page)) found.push({ url: m[1], line: page.slice(0, m.index).split('\n').length });
  return found;
}

/** retire.js's comparison: parts split on . - +, numbers as numbers, a number above a word ("1.0.0" ≥ "1.0.0-rc1"). */
export function isAtOrAbove(a: string, b: string): boolean {
  const [x, y] = [a.split(/[.\-+]/), b.split(/[.\-+]/)];
  const comparable = (n: string | undefined) => (n === undefined ? 0 : /^[0-9]+$/.test(n) ? parseInt(n, 10) : n);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const [p, q] = [comparable(x[i]), comparable(y[i])];
    if (typeof p !== typeof q) return typeof p === 'number';
    if (p > q) return true;
    if (p < q) return false;
  }
  return true;
}

/** A library version's vulnerabilities: the ranges it's in (atOrAbove ≤ version < below), but those it's excluded from. */
export function vulnerabilitiesOf(d: Detection, signatures: Signatures): Vulnerability[] {
  return (signatures.libraries[d.library]?.vulnerabilities ?? []).filter(
    (v) =>
      (v.below === undefined || !isAtOrAbove(d.version, v.below)) &&
      (v.atOrAbove === undefined || isAtOrAbove(d.version, v.atOrAbove)) &&
      !v.excludes?.includes(d.version),
  );
}

// ---------- the scan

/** The files whose content is read: JavaScript. */
export const SCRIPT_FILE = /\.(js|mjs|cjs)$/i;
/** The files whose `<script src>` are read: pages and templates. */
export const PAGE_FILE =
  /\.(html?|xhtml|cshtml|vbhtml|razor|aspx|ascx|master|php|phtml|twig|ejs|hbs|handlebars|mustache|njk|liquid|erb|jsp|vue|svelte|astro)$/i;
/** past this, a file is left out (and counted): no library copy is this large, a generated bundle can be */
export const MAX_BYTES = 16 * 1024 * 1024;

export interface Found extends Detection {
  /** the library's npm package, when its name in the signatures isn't (angularjs: angular) */
  npmname?: string;
  file: string;
  /** a page's line with the script tag */
  line?: number;
  how: How;
  /** the script's URL, for one a page loads */
  url?: string;
  vulnerabilities: Vulnerability[];
}

export interface Scan {
  /** every library recognised, vulnerable or not */
  found: Found[];
  scripts: number;
  pages: number;
  /** files left out for their size */
  tooLarge: string[];
}

/**
 * The libraries in the files given (the files git sees, the data folder and node_modules left out by the caller). It
 * gives way to the event loop between files, so the other checks running at the same time keep going.
 */
export async function scanFiles(
  files: string[],
  read: (file: string) => { text: string } | { size: number } | undefined,
  signatures: Signatures,
): Promise<Scan> {
  const compiled = compile(signatures);
  const npm = (d: Detection) => {
    const npmname = signatures.libraries[d.library]?.npmname;
    return npmname && npmname !== d.library ? { npmname } : {};
  };
  const scan: Scan = { found: [], scripts: 0, pages: 0, tooLarge: [] };
  for (const file of files) {
    const script = SCRIPT_FILE.test(file);
    if (!script && !PAGE_FILE.test(file)) continue;
    const got = read(file);
    if (!got) continue;
    if ('size' in got) {
      scan.tooLarge.push(file);
      continue;
    }
    if (script) {
      scan.scripts++;
      const { found, how } = detectInFile(file, got.text, compiled, signatures);
      for (const d of found) scan.found.push({ ...d, ...npm(d), file, how: how!, vulnerabilities: vulnerabilitiesOf(d, signatures) });
    } else {
      scan.pages++;
      for (const { url, line } of scriptUrls(got.text))
        for (const d of detectInUrl(url, compiled))
          scan.found.push({ ...d, ...npm(d), file, line, url, how: 'URL', vulnerabilities: vulnerabilitiesOf(d, signatures) });
    }
    await new Promise((resolve) => setImmediate(resolve));
  }
  return scan;
}
