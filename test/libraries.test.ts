/**
 * The libraries check (src/libraries.mts, fromLibraries in src/findings.mts): front-end libraries recognised as
 * retire.js recognises them, on part of its real signature file (test/samples/retire-signatures.json: jQuery,
 * Bootstrap, AngularJS, Moment.js, its example and its "don't check" entry, from jsrepository-v5.json of 2026-12-18).
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fromLibraries, retireFixed } from '../src/findings.mjs';
import {
  compile,
  detectInFile,
  detectInUrl,
  isAtOrAbove,
  loadSignatures,
  scanFiles,
  scriptUrls,
  trimSignatures,
  vulnerabilitiesOf,
  type Signatures,
} from '../src/libraries.mjs';
import { owaspOf } from '../src/owasp.mjs';

const raw = JSON.parse(readFileSync(join(import.meta.dirname, 'samples', 'retire-signatures.json'), 'utf8')) as Record<string, unknown>;
const FETCHED = Date.UTC(2026, 11, 18);
const signatures = trimSignatures(raw, FETCHED) as Signatures;
const compiled = compile(signatures);
const inFile = (path: string, content: string) => detectInFile(path, content, compiled, signatures);
const versions = (list: { library: string; version: string }[]) => list.map((d) => `${d.library}@${d.version}`);

/** a scan of files given by their text */
const scanOf = (files: Record<string, string | number>) =>
  scanFiles(Object.keys(files), (f) => (typeof files[f] === 'number' ? { size: files[f] } : { text: files[f] }), signatures);

describe('the signatures', () => {
  it('trimmed to what is used: no example, no func or ast extractor; anything else is not the file', () => {
    expect(Object.keys(signatures.libraries)).toEqual(['jquery', 'bootstrap', 'angularjs', 'moment.js', 'dont check']);
    expect(Object.keys(signatures.libraries.jquery.extractors)).toEqual(['filename', 'filecontent', 'filecontentreplace', 'uri', 'hashes']);
    expect(Object.keys(signatures.libraries['moment.js'].extractors)).toEqual(['filename', 'filecontent', 'uri']);
    expect(signatures.libraries.angularjs.npmname).toBe('angular');
    expect(signatures.fetchedAt).toBe(FETCHED);
    expect(trimSignatures([], 1)).toMatch(/not a JSON object/);
    expect(trimSignatures({ bootstrap: raw.bootstrap }, 1)).toMatch(/no jquery entry: not the expected file/);
  });

  it('cached for a day; unreachable: the older copy, said so; none at all, or not the file: an error', async () => {
    const dir = join(import.meta.dirname, '..', 'node_modules', '.libraries-test');
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const cache = join(dir, 'libraries-signatures.json');
    const down = (() => Promise.reject(new Error('offline'))) as unknown as typeof fetch;
    const served = (body: unknown, status = 200) =>
      (() => Promise.resolve(new Response(JSON.stringify(body), { status }))) as unknown as typeof fetch;
    expect(await loadSignatures(cache, down, 10)).toMatch(/raw\.githubusercontent\.com unreachable \(offline\)/);
    expect(await loadSignatures(cache, served({ nope: {} }), 10)).toMatch(/no jquery entry/);
    expect(await loadSignatures(cache, served('', 503), 10)).toBe('raw.githubusercontent.com answered 503');

    const downloaded = await loadSignatures(cache, served(raw), FETCHED);
    expect(downloaded).toEqual({ signatures });
    expect(JSON.parse(readFileSync(cache, 'utf8'))).toEqual(signatures);
    const fresh = await loadSignatures(cache, down, FETCHED + 23 * 3_600_000);
    expect(fresh).toEqual({ signatures });
    const stale = await loadSignatures(cache, down, FETCHED + 25 * 3_600_000);
    expect(stale).toMatchObject({
      signatures,
      note: 'raw.githubusercontent.com unreachable (offline): using the signatures of 2026-12-18',
    });
    writeFileSync(cache, '{"fetchedAt":"x"}');
    expect(await loadSignatures(cache, down, FETCHED)).toMatch(/unreachable/);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('recognising a library', () => {
  it("in a file's content: its banner, or the version in its minified code", () => {
    const jquery = '/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}';
    expect(inFile('wwwroot/lib/jquery/dist/jquery.min.js', jquery)).toEqual({
      found: [{ library: 'jquery', version: '1.12.4' }],
      how: 'content',
    });
    expect(versions(inFile('lib/b.js', '/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n */').found)).toEqual(['bootstrap@3.3.7']);
    expect(versions(inFile('a.js', '/**\n * @license AngularJS v1.5.8\n * (c) 2010-2016 Google, Inc.\n */').found)).toEqual([
      'angularjs@1.5.8',
    ]);
    // a bundle that inlines two: both
    expect(versions(inFile('dist/vendor.js', `${jquery}\n/*!\n * Bootstrap v4.0.0\n */`).found)).toEqual([
      'jquery@1.12.4',
      'bootstrap@4.0.0',
    ]);
    // Windows line ends read as \n
    expect(versions(inFile('lib/b.js', '/*!\r\n * Bootstrap v3.3.7 (http://getbootstrap.com)\r\n */').found)).toEqual(['bootstrap@3.3.7']);
  });

  it('by a rewrite of its content: a jQuery whose banner was stripped', () => {
    const code = `var a=b.document,c="2.1.4",d=function(a,b){return new d.fn.init(a,b)},e=/^[\\s\\uFEFF\\xA0]+|[\\s\\uFEFF\\xA0]+$/g,f=/^-ms-/,g=/-([\\da-z])/gi,h=function(a,b){return b.toUpperCase()};d.fn=d.prototype={jquery:c,constructor:d}`;
    expect(inFile('js/vendor.js', code)).toEqual({ found: [{ library: 'jquery', version: '2.1.4' }], how: 'content' });
  });

  it("by its SHA-1 among the known copies; else by its file name, but a bundler's content hash is no version", () => {
    const text = 'a copy with no version in it\n';
    const sha1 = createHash('sha1').update(text).digest('hex');
    const withHash: Signatures = {
      ...signatures,
      libraries: { ...signatures.libraries, jquery: { ...signatures.libraries.jquery, extractors: { hashes: { [sha1]: '1.8.1' } } } },
    };
    expect(detectInFile('x.js', text, compile(withHash), withHash)).toEqual({
      found: [{ library: 'jquery', version: '1.8.1' }],
      how: 'hash',
    });
    expect(inFile('js/moment-2.18.1.js', 'x')).toEqual({ found: [{ library: 'moment.js', version: '2.18.1' }], how: 'file name' });
    expect(inFile('js\\jquery-3.4.1.min.js', 'x')).toEqual({ found: [{ library: 'jquery', version: '3.4.1' }], how: 'file name' });
    expect(inFile('js/jquery-0a1b2c3d4e5f.js', 'x')).toEqual({ found: [] });
    expect(inFile('src/app.js', 'import $ from "jquery";\n')).toEqual({ found: [] });
  });

  it("in a page's script URLs: a CDN's path or its file name; relative ones are the repository's own files", () => {
    const page = [
      '<html><head>',
      '<script src="https://code.jquery.com/jquery-1.11.0.min.js"></script>',
      "<script type='text/javascript' src='//cdnjs.cloudflare.com/ajax/libs/angular.js/1.4.9/angular.min.js?v=2'></script>",
      '<script src="/js/site.js"></script>',
      '<script src=https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js integrity="sha384-x"></script>',
      '<script src="https://unpkg.com/moment@2.18.1"></script><script src="https://unpkg.com/jquery@3"></script>',
      '</head></html>',
    ].join('\n');
    const urls = scriptUrls(page);
    expect(urls).toEqual([
      { url: 'https://code.jquery.com/jquery-1.11.0.min.js', line: 2 },
      { url: '//cdnjs.cloudflare.com/ajax/libs/angular.js/1.4.9/angular.min.js?v=2', line: 3 },
      { url: 'https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js', line: 5 },
      { url: 'https://unpkg.com/moment@2.18.1', line: 6 },
      { url: 'https://unpkg.com/jquery@3', line: 6 },
    ]);
    // the npm CDNs' paths name the package (moment, not moment.js) and its version; a range (@3) is no version
    expect(urls.map((u) => versions(detectInUrl(u.url, compiled)))).toEqual([
      ['jquery@1.11.0'],
      ['angularjs@1.4.9'],
      ['bootstrap@5.3.3'],
      ['moment.js@2.18.1'],
      [],
    ]);
    expect(versions(detectInUrl('https://cdn.jsdelivr.net/npm/angular@1.8.2/angular.min.js', compiled))).toEqual(['angularjs@1.8.2']);
  });
});

describe('versions and ranges', () => {
  it("retire.js's comparison: numbers as numbers, a number above a word", () => {
    expect(isAtOrAbove('3.10.0', '3.5.0')).toBe(true);
    expect(isAtOrAbove('3.5.0', '3.10.0')).toBe(false);
    expect(isAtOrAbove('1.0.0', '1.0.0-rc1')).toBe(true);
    expect(isAtOrAbove('1.0.0-rc1', '1.0.0')).toBe(false);
    expect(isAtOrAbove('3.0.0-rc.1', '3.0.0-beta1')).toBe(true);
    expect(isAtOrAbove('1.9', '1.9.0')).toBe(true);
  });

  it('the ranges a version is in, but those that exclude it', () => {
    const rules = (library: string, version: string) =>
      vulnerabilitiesOf({ library, version }, signatures).map((v) => v.identifiers?.githubID ?? v.identifiers?.summary?.slice(0, 20));
    expect(rules('jquery', '1.12.4')).toEqual([
      'parseHTML() executes',
      'jQuery 1.x and 2.x a',
      'GHSA-rmxg-73gg-4p98',
      'GHSA-6c3j-c64m-qhgq',
      'GHSA-jpcq-cgw6-v4j6',
      'GHSA-gxr4-xjj5-5px2',
    ]);
    expect(rules('jquery', '3.7.1')).toEqual([]);
    expect(rules('nope', '1.0.0')).toEqual([]);
    const excluded: Signatures = {
      fetchedAt: 1,
      libraries: { x: { vulnerabilities: [{ below: '2.0.0', excludes: ['1.5.0'] }], extractors: {} } },
    };
    expect(vulnerabilitiesOf({ library: 'x', version: '1.5.0' }, excluded)).toEqual([]);
    expect(vulnerabilitiesOf({ library: 'x', version: '1.6.0' }, excluded)).toHaveLength(1);
  });

  it('the fixed version: the end of the range, "the next major" and "none yet" as the signatures say them', () => {
    expect(retireFixed('3.5.0')).toBe('3.5.0');
    expect(retireFixed('2.999.999')).toBe('3.0.0');
    expect(retireFixed('1.999')).toBe('2.0');
    expect(retireFixed('999.999.999')).toBeUndefined();
    expect(retireFixed(undefined)).toBeUndefined();
  });
});

describe('the scan', () => {
  it('scripts read for their content, pages for their script tags; others left alone; too large: counted, not read', async () => {
    const scan = await scanOf({
      'wwwroot/lib/jquery/jquery.min.js': '/*! jQuery v3.7.1 | (c) OpenJS Foundation */',
      'Views/Shared/_Layout.cshtml': '<script src="https://code.jquery.com/jquery-1.11.0.min.js"></script>',
      'README.md': '<script src="https://code.jquery.com/jquery-1.4.2.min.js"></script>',
      'dist/huge.js': 20_000_000,
      'src/app.ts': '/*! jQuery v1.4.2 */',
    });
    expect(scan.scripts).toBe(1);
    expect(scan.pages).toBe(1);
    expect(scan.tooLarge).toEqual(['dist/huge.js']);
    expect(scan.found.map((d) => [d.file, d.library, d.version, d.how, d.line, d.vulnerabilities.length])).toEqual([
      ['wwwroot/lib/jquery/jquery.min.js', 'jquery', '3.7.1', 'content', undefined, 0],
      ['Views/Shared/_Layout.cshtml', 'jquery', '1.11.0', 'URL', 1, 5],
    ]);
  });
});

describe('the findings', () => {
  const found = async (files: Record<string, string>) => (await scanOf(files)).found;
  const copy = { 'wwwroot/lib/jquery/dist/jquery.min.js': '/*! jQuery v1.12.4 */' };

  it('one per advisory of each copy, with the version that clears them all; a known end of life as a low finding', async () => {
    const findings = fromLibraries(await found(copy));
    expect(findings.map((f) => [f.rule, f.severity, f.package?.fixedIn])).toEqual([
      ['retire/jquery/issue-11974', 'medium', '2.2.0'],
      ['retire/jquery/issue-162', 'low', '3.0.0'],
      ['GHSA-rmxg-73gg-4p98', 'medium', '3.0.0-beta1'],
      ['GHSA-6c3j-c64m-qhgq', 'medium', '3.4.0'],
      ['GHSA-jpcq-cgw6-v4j6', 'medium', '3.5.0'],
      ['GHSA-gxr4-xjj5-5px2', 'medium', '3.5.0'],
    ]);
    expect(findings[3]).toEqual({
      id: 'libraries-ca47fda3',
      check: 'libraries',
      severity: 'medium',
      area: 'prod-dependency',
      rule: 'GHSA-6c3j-c64m-qhgq',
      title:
        'jquery 1.12.4: jQuery before 3.4.0, as used in Drupal, Backdrop CMS, and other products, mishandles jQuery.extend(true, {}, ...) because of…',
      location: 'wwwroot/lib/jquery/dist/jquery.min.js',
      file: 'wwwroot/lib/jquery/dist/jquery.min.js',
      package: { name: 'jquery', version: '1.12.4', ecosystem: 'npm', fixedIn: '3.4.0' },
      fix: "Replace wwwroot/lib/jquery/dist/jquery.min.js with jquery 3.5.0 or later (the same build: minified or not, the same plugins), from the library's release or npm, then test the pages that load it.",
      fixable: true,
      url: 'https://github.com/advisories/GHSA-6c3j-c64m-qhgq',
      cwe: ['CWE-1321', 'CWE-79'],
      cve: ['CVE-2019-11358'],
      details:
        'jQuery before 3.4.0, as used in Drupal, Backdrop CMS, and other products, mishandles jQuery.extend(true, {}, ...) because of Object.prototype pollution · recognised by its content · vulnerable from 1.1.4 below 3.4.0',
    });
    // a known vulnerable component: OWASP A03:2025, as audit's
    expect(owaspOf(findings[3])).toBe('A03:2025');
    // the advisory's page when it has no GHSA
    expect(findings[1].url).toBe('https://github.com/jquery/jquery.com/issues/162');
  });

  it('a CDN script: one finding per advisory however many pages load it, http or https; each copy: its own', async () => {
    const tag = (scheme: string) => `<p>\n<script src="${scheme}//code.jquery.com/jquery-3.4.1.min.js"></script>`;
    const findings = fromLibraries(
      await found({
        'Views/Home/Index.cshtml': tag('https:'),
        'Views/Home/About.cshtml': tag('http:'),
        'Views/Shared/_Partial.cshtml': tag(''),
        'wwwroot/lib/a/jquery-3.4.1.js': '',
        'wwwroot/lib/b/jquery-3.4.1.js': '',
      }),
    );
    const cdn = findings.filter((f) => f.file?.endsWith('.cshtml'));
    expect(cdn.map((f) => f.rule)).toEqual(['GHSA-jpcq-cgw6-v4j6', 'GHSA-gxr4-xjj5-5px2']);
    expect(cdn[0]).toMatchObject({
      location: 'Views/Home/About.cshtml:2',
      line: 2,
      fix: 'Point the script tag at jquery 3.5.0 or later (now http://code.jquery.com/jquery-3.4.1.min.js), with its integrity hash updated when it has one, then test the pages that load it.',
      details: expect.stringMatching(
        / · loaded by 3 pages: Views\/Home\/About\.cshtml, Views\/Home\/Index\.cshtml, Views\/Shared\/_Partial\.cshtml$/,
      ),
    });
    expect(findings.filter((f) => f.file?.endsWith('.js')).map((f) => f.file)).toEqual([
      'wwwroot/lib/a/jquery-3.4.1.js',
      'wwwroot/lib/a/jquery-3.4.1.js',
      'wwwroot/lib/b/jquery-3.4.1.js',
      'wwwroot/lib/b/jquery-3.4.1.js',
    ]);
    expect(new Set(findings.map((f) => f.id)).size).toBe(findings.length);
  });

  it('the area: a copy in the tests or the scripts is theirs; the npm name in the package; no fix known: said so', async () => {
    const findings = fromLibraries(
      await found({
        'test/fixtures/moment-2.29.2.js': '',
        'scripts/tools/angular-1.8.2.js': '/**\n * @license AngularJS v1.8.2\n */',
      }),
    );
    const [angular, moment] = [findings.filter((f) => f.file?.startsWith('scripts/')), findings.filter((f) => f.file?.startsWith('test/'))];
    expect(angular).toHaveLength(13);
    expect(new Set(angular.map((f) => `${f.area} ${f.package?.name}`))).toEqual(new Set(['scripts angular']));
    expect(moment.map((f) => [f.area, f.package?.name, f.rule, f.package?.fixedIn, f.details])).toEqual([
      ['tests', 'moment', 'GHSA-wc69-rhjr-hc9g', '2.29.4', 'recognised by its file name · vulnerable from 2.18.0 below 2.29.4'],
      ['tests', 'moment', 'GHSA-4p3w-j4w9-5jqw', '2.31.0', 'recognised by its file name · vulnerable from 2.29.2 below 2.31.0'],
    ]);
    // a range from 0 is every version below its end
    expect(angular.find((f) => f.rule === 'GHSA-hfff-63hg-f47j')?.details).toMatch(/ · vulnerable below 1\.9\.9$/);
    const none = angular.find((f) => f.rule === 'GHSA-m2h2-264f-f486')!;
    expect(none).toMatchObject({ fixable: false, package: { name: 'angular', version: '1.8.2', ecosystem: 'npm' } });
    expect(none.package).not.toHaveProperty('fixedIn');
    expect(none.details).toMatch(/ · vulnerable from 1\.7\.0 in every version so far$/);
    expect(none.fix).toBe(
      'No fixed version of angularjs is known for this one: replace or remove the library, or accept the risk with a reason.',
    );
    // with one advisory unfixed, each fixed one names its own end
    expect(angular.find((f) => f.rule === 'GHSA-2qqx-w9hr-q5gx')?.fix).toMatch(/ with angularjs 1\.8\.4 or later /);
  });

  // finding IDs are a public API (suppressions refer to them): a copy by its file, a script by its URL without the scheme
  it('IDs stay as 0.11.0 computes them', async () => {
    const findings = fromLibraries(
      await found({ ...copy, 'Views/Home/Index.cshtml': '<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>' }),
    );
    expect(findings.map((f) => `${f.id} ${f.rule} ${f.location}`)).toMatchInlineSnapshot(`
      [
        "libraries-0cb42ceb GHSA-jpcq-cgw6-v4j6 Views/Home/Index.cshtml:1",
        "libraries-dc7118ea GHSA-gxr4-xjj5-5px2 Views/Home/Index.cshtml:1",
        "libraries-b1d3e892 retire/jquery/issue-11974 wwwroot/lib/jquery/dist/jquery.min.js",
        "libraries-185ff531 retire/jquery/issue-162 wwwroot/lib/jquery/dist/jquery.min.js",
        "libraries-6158e689 GHSA-rmxg-73gg-4p98 wwwroot/lib/jquery/dist/jquery.min.js",
        "libraries-ca47fda3 GHSA-6c3j-c64m-qhgq wwwroot/lib/jquery/dist/jquery.min.js",
        "libraries-bd1ecd37 GHSA-jpcq-cgw6-v4j6 wwwroot/lib/jquery/dist/jquery.min.js",
        "libraries-20b95af7 GHSA-gxr4-xjj5-5px2 wwwroot/lib/jquery/dist/jquery.min.js",
      ]
    `);
  });
});
