/**
 * `scanboard sbom` (src/sbom.mts): syft 1.57's CycloneDX 1.6 output, recorded with the flags sbom-run.mts passes, for
 * the node-yarn-berry, python-uv and php-composer samples (test/samples/syft-*.cdx.json), and `dotnet list package
 * --include-transitive --format json` for the mixed sample's API (dotnet-list-all.json) and uv's production export for
 * python-uv (uv-export-python-uv-prod.txt), made into each project's SBOM. Every SBOM these make was also checked with
 * the CycloneDX CLI (`cyclonedx validate --input-version v1_6`).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { DotnetListReport } from '../src/dotnet.mjs';
import { isDevRequirements, normalizeName, parsePinned } from '../src/python.mjs';
import {
  checkBom,
  dotnetBom,
  finishBom,
  locationsOf,
  purlOf,
  subjectOf,
  SYFT_IMAGE,
  wordpressBom,
  type CdxBom,
  type CdxComponent,
} from '../src/sbom.mjs';

const text = (...path: string[]) => readFileSync(join(import.meta.dirname, ...path), 'utf8');
const syft = (sample: string) => checkBom(JSON.parse(text('samples', `syft-${sample}.cdx.json`))) as CdxBom;
const opts = { scanboardVersion: '0.6.0', now: new Date('2026-12-02T10:00:00.123Z') };
const names = (bom: CdxBom) => (bom.components ?? []).map((c) => c.name);

describe('the subject', () => {
  it("from the project's manifest: name, version, direct production dependencies", () => {
    expect(subjectOf('node', text('fixtures', 'node-yarn-berry', 'package.json.fixture'), 'x')).toEqual({
      type: 'node',
      name: 'shop-api',
      version: '0.1.0',
      direct: ['express'], // lodash is a dev dependency
    });
    const php = subjectOf('php', text('fixtures', 'php-composer', 'composer.json.fixture'), 'folder');
    expect(php.direct).toContain('guzzlehttp/guzzle');
    expect(php.direct.some((d) => d === 'php' || d.startsWith('ext-'))).toBe(false);
    const py = subjectOf('python', text('fixtures', 'python-uv', 'pyproject.toml.fixture'), 'folder');
    expect(py).toMatchObject({ name: 'shop', version: '0.1.0' });
    expect(py.direct).toEqual(expect.arrayContaining(['fastapi', 'requests', 'uvicorn']));
    expect(py.direct).not.toContain('pyyaml'); // a dev group's
  });

  it("the folder's name when the manifest has none, or can't be read", () => {
    expect(subjectOf('node', '{', 'web')).toEqual({ type: 'node', name: 'web', version: undefined, direct: [] });
    expect(subjectOf('dotnet', undefined, 'Shop')).toMatchObject({ name: 'Shop', direct: [] });
  });

  it('package URLs by ecosystem', () => {
    expect(purlOf('node', '@scope/pkg', '1.0.0')).toBe('pkg:npm/%40scope/pkg@1.0.0');
    expect(purlOf('php', 'vendor/name')).toBe('pkg:composer/vendor/name');
    expect(purlOf('python', 'Typing_Extensions', '4.0')).toBe('pkg:pypi/typing-extensions@4.0');
    expect(purlOf('dotnet', 'Newtonsoft.Json', '12.0.1')).toBe('pkg:nuget/Newtonsoft.Json@12.0.1');
  });
});

describe("syft's SBOM as the project's", () => {
  const subject = subjectOf('node', text('fixtures', 'node-yarn-berry', 'package.json.fixture'), 'x');
  const raw = syft('node-yarn-berry');
  const bom = finishBom(raw, subject, opts);

  it('the project as its subject, scanboard among the tools, a new serial number', () => {
    expect(raw.metadata?.component).toMatchObject({ type: 'file', name: '/src' });
    expect(bom.metadata?.component).toEqual({
      'bom-ref': 'project',
      type: 'application',
      name: 'shop-api',
      version: '0.1.0',
      purl: 'pkg:npm/shop-api@0.1.0',
    });
    expect(bom.metadata?.tools?.components?.map((t) => t.name)).toEqual(['syft', 'scanboard']);
    expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 });
    expect(bom.metadata?.timestamp).toBe('2026-12-02T10:00:00Z');
  });

  it("syft's lockfile record and the project itself (yarn 4's 0.0.0-use.local) out", () => {
    expect(raw.components?.filter((c) => c.type === 'file')).toHaveLength(1);
    expect(names(raw)).toContain('shop-api');
    expect(names(bom)).not.toContain('shop-api');
    expect(bom.components?.some((c) => c.type === 'file')).toBe(false);
    // a direct dev dependency, which syft drops itself; what dev dependencies pull in: node-lock.test.ts
    expect(names(bom)).not.toContain('lodash');
    expect(names(bom)).toEqual(expect.arrayContaining(['express', 'qs', 'body-parser']));
    expect(bom.components).toHaveLength(raw.components!.length - 2);
  });

  it('the graph starts at the direct dependencies, and points only at components still there', () => {
    const [root, ...rest] = bom.dependencies!;
    expect(root.ref).toBe('project');
    expect(root.dependsOn).toEqual([bom.components!.find((c) => c.name === 'express')!['bom-ref']]);
    const refs = new Set(bom.components!.map((c) => c['bom-ref']));
    for (const d of rest) {
      expect(refs.has(d.ref)).toBe(true);
      for (const r of d.dependsOn ?? []) expect(refs.has(r)).toBe(true);
    }
  });

  it('PHP: dev packages already out, the direct ones found by vendor/name', () => {
    const php = finishBom(syft('php-composer'), subjectOf('php', text('fixtures', 'php-composer', 'composer.json.fixture'), 'x'), opts);
    expect(names(php)).not.toContain('twig/twig');
    const direct = php.dependencies![0].dependsOn!;
    expect(direct.some((r) => r.startsWith('pkg:composer/guzzlehttp/guzzle@'))).toBe(true);
  });
});

describe('Python: production only', () => {
  const raw = syft('python-uv');
  const subject = subjectOf('python', text('fixtures', 'python-uv', 'pyproject.toml.fixture'), 'x');

  it("syft keeps the dev group (pyyaml) and the project itself (shop): uv's production export leaves them out", () => {
    expect(names(raw)).toEqual(expect.arrayContaining(['pyyaml', 'shop']));
    const prod = new Set(parsePinned(text('samples', 'uv-export-python-uv-prod.txt')).map((p) => normalizeName(p.name)));
    const bom = finishBom(raw, subject, { ...opts, keep: (c) => prod.has(normalizeName(c.name)) });
    expect(names(bom)).not.toContain('pyyaml');
    expect(names(bom)).not.toContain('shop');
    expect(names(bom)).toEqual(expect.arrayContaining(['fastapi', 'uvicorn', 'starlette']));
    expect(bom.dependencies![0].dependsOn).toHaveLength(3); // fastapi, requests, uvicorn
  });

  it('requirements files: what only dev ones list is out', () => {
    const at = (...paths: string[]): CdxComponent => ({
      type: 'library',
      name: 'x',
      properties: paths.map((value, i) => ({ name: `syft:location:${i}:path`, value })),
    });
    const keep = (c: CdxComponent) => locationsOf(c).some((l) => !isDevRequirements(l));
    expect(keep(at('/requirements.txt'))).toBe(true);
    expect(keep(at('/requirements-dev.txt'))).toBe(false);
    expect(keep(at('/requirements/test.txt', '/requirements.txt'))).toBe(true);
    expect(locationsOf(at('/a/requirements.txt'))).toEqual(['a/requirements.txt']);
  });
});

describe('.NET', () => {
  const report = JSON.parse(text('samples', 'dotnet-list-all.json')) as DotnetListReport;
  const bom = dotnetBom(report, (file) => /Tests\.csproj$/.test(file), subjectOf('dotnet', undefined, 'Shop'), opts);

  it('every package the restore resolved, once per version, test projects left out', () => {
    const stj = bom.components!.filter((c) => c.name === 'System.Text.Json');
    // 4.7.2 through the API's Microsoft.Data.SqlClient; the tests' own 8.0.0 left out
    expect(stj.map((c) => c.version)).toEqual(['4.7.2']);
    expect(names(bom)).not.toContain('Microsoft.NET.Test.Sdk');
    expect(bom.components!.every((c) => c.purl === `pkg:nuget/${c.name}@${c.version}` && c['bom-ref'] === c.purl)).toBe(true);
    expect(new Set(bom.components!.map((c) => c.purl)).size).toBe(bom.components!.length);
  });

  it('the graph: the project and its direct packages', () => {
    expect(bom.metadata?.component).toMatchObject({ name: 'Shop', purl: 'pkg:nuget/Shop', type: 'application' });
    expect(bom.dependencies).toEqual([
      { ref: 'project', dependsOn: ['pkg:nuget/Microsoft.Data.SqlClient@5.1.0', 'pkg:nuget/Newtonsoft.Json@12.0.1'] },
    ]);
  });
});

describe('WordPress', () => {
  const site = {
    content: 'wp-content',
    core: { version: '6.8.2', file: 'wp-includes/version.php', line: 19 },
    extensions: [
      {
        kind: 'plugin' as const,
        slug: 'akismet',
        name: 'Akismet Anti-spam: Spam Protection',
        version: '5.5',
        line: 9,
        file: 'wp-content/plugins/akismet/akismet.php',
      },
      { kind: 'mu-plugin' as const, slug: 'acme-loader', name: 'acme-loader', file: 'wp-content/mu-plugins/acme-loader.php' },
    ],
  };
  const bom = wordpressBom(site, subjectOf('wordpress', undefined, 'acme-site'), opts);

  it("core by WordPress's CPE, plugins and themes by slug with their kind and file; the site has no purl", () => {
    expect(bom.metadata?.component).toEqual({ 'bom-ref': 'project', type: 'application', name: 'acme-site' });
    expect(bom.components).toEqual([
      {
        'bom-ref': 'wordpress',
        type: 'framework',
        name: 'wordpress',
        version: '6.8.2',
        cpe: 'cpe:2.3:a:wordpress:wordpress:6.8.2:*:*:*:*:*:*:*',
        purl: 'pkg:generic/wordpress@6.8.2',
      },
      {
        'bom-ref': 'wordpress-plugin:akismet',
        type: 'library',
        name: 'akismet',
        version: '5.5',
        description: 'Akismet Anti-spam: Spam Protection',
        properties: [
          { name: 'scanboard:wordpress:kind', value: 'plugin' },
          { name: 'scanboard:wordpress:file', value: 'wp-content/plugins/akismet/akismet.php' },
        ],
      },
      {
        'bom-ref': 'wordpress-mu-plugin:acme-loader',
        type: 'library',
        name: 'acme-loader',
        properties: [
          { name: 'scanboard:wordpress:kind', value: 'mu-plugin' },
          { name: 'scanboard:wordpress:file', value: 'wp-content/mu-plugins/acme-loader.php' },
        ],
      },
    ]);
    // WordPress loads them all itself: each a direct dependency
    expect(bom.dependencies).toEqual([
      { ref: 'project', dependsOn: ['wordpress', 'wordpress-plugin:akismet', 'wordpress-mu-plugin:acme-loader'] },
    ]);
    // a site in a folder named wordpress, as many are: its core is still listed
    expect(names(wordpressBom(site, subjectOf('wordpress', undefined, 'wordpress'), opts))).toEqual([
      'wordpress',
      'akismet',
      'acme-loader',
    ]);
  });
});

describe('the syft image', () => {
  it('a release pinned by digest', () => {
    expect(SYFT_IMAGE).toMatch(/^anchore\/syft:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/);
  });
  it('only a CycloneDX document is an SBOM', () => {
    expect(checkBom({ bomFormat: 'SPDX' })).toMatch(/expected CycloneDX/);
    expect(checkBom({ bomFormat: 'CycloneDX', components: {} })).toMatch(/not a list/);
    expect(checkBom(null)).toMatch(/not a JSON object/);
  });
});
