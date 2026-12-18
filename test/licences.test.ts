/**
 * The licence policy (src/licences.mts), the sources of each licence (src/licence-sources.mts) and its findings
 * (fromLicences): SPDX expressions judged, what each lockfile, installed package and registry records, the registries
 * answered by a fake fetch.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fromLicences } from '../src/findings.mjs';
import {
  dotnetProduction,
  fromInstalled,
  fromRegistries,
  nodeProduction,
  npmRegistries,
  phpProduction,
  pythonProduction,
} from '../src/licence-sources.mjs';
import {
  composerLicence,
  judge,
  normalizeLicence,
  npmLicence,
  nuspecLicence,
  parseMetadata,
  parseSpdx,
  pythonLicence,
  type PackageLicence,
} from '../src/licences.mjs';
import { tempDir } from './harness.mjs';
import { sample } from './run-helpers.mjs';

const DENY = ['GPL-*', 'AGPL-*'];

describe('SPDX expressions against the policy', () => {
  it.each([
    ['MIT', 'allowed'],
    ['MIT OR GPL-3.0-only', 'allowed'],
    ['mit or gpl-3.0-only', 'allowed'],
    ['(MIT)', 'allowed'],
    ['BSD-3-Clause AND (MIT OR GPL-3.0-or-later)', 'allowed'],
    ['LGPL-2.1-only', 'allowed'],
    ['Apache 2.0', 'allowed'],
    ['MIT AND GPL-3.0-only', 'denied GPL-3.0-only'],
    ['(MIT OR GPL-2.0) AND AGPL-3.0-only', 'denied AGPL-3.0-only'],
    ['GPL-2.0-only OR AGPL-3.0-or-later', 'denied GPL-2.0-only, AGPL-3.0-or-later'],
    ['GPL-2.0-only WITH Classpath-exception-2.0', 'denied GPL-2.0-only'],
    ['gpl-2.0+', 'denied gpl-2.0+'],
  ])('%s: %s', (expression, expected) => {
    const v = judge(expression, DENY);
    expect(v.verdict === 'denied' ? `denied ${v.denied.join(', ')}` : v.verdict).toBe(expected);
  });

  it('not an expression, or none: unknown, with why, never allowed', () => {
    expect(judge(undefined, DENY)).toEqual({ verdict: 'unknown', why: 'no licence recorded' });
    expect(judge('MIT OR', DENY)).toEqual({
      verdict: 'unknown',
      why: '"MIT OR" isn\'t an SPDX expression (it ends where a licence is expected)',
    });
    expect(judge('(MIT', DENY)).toMatchObject({ verdict: 'unknown', why: expect.stringMatching(/a parenthesis left open/) });
    expect(judge('MIT WITH', DENY)).toMatchObject({ verdict: 'unknown', why: expect.stringMatching(/WITH without an exception/) });
    expect(judge('Copyright (c) 2019 Someone. Permission is hereby granted, free of charge, to any person…', DENY)).toMatchObject({
      verdict: 'unknown',
      why: '"Copyright (c) 2019 Someone. Permission is hereby granted,…" isn\'t an SPDX expression ("(" after a complete expression)',
    });
    expect(parseSpdx('')).toBe('empty');
  });

  it('patterns: case-insensitive, * for any run; an unversioned GPL only by a pattern that allows it', () => {
    expect(judge('GPL', DENY).verdict).toBe('allowed');
    expect(judge('GPL', ['*GPL*']).verdict).toBe('denied');
    expect(judge('LGPL-3.0-only', ['*GPL*']).verdict).toBe('denied');
    expect(judge('SSPL-1.0', ['sspl-*']).verdict).toBe('denied');
  });

  it('common spellings read as the identifiers they stand for; anything else as it is', () => {
    expect(
      ['MIT License', 'the MIT license', 'Apache License, Version 2.0', 'Apache 2', 'ISC License', 'New BSD License', 'MPL 2.0'].map(
        normalizeLicence,
      ),
    ).toEqual(['MIT', 'MIT', 'Apache-2.0', 'Apache-2.0', 'ISC', 'BSD-3-Clause', 'MPL-2.0']);
    expect(normalizeLicence('(MIT OR Apache-2.0)')).toBe('MIT OR Apache-2.0');
    expect(normalizeLicence('Beerware')).toBe('Beerware');
  });
});

describe('what each source records', () => {
  it('npm: license, the old { type } and licenses list; a licence file is none', () => {
    expect(npmLicence({ license: 'MIT' })).toEqual({ licence: 'MIT' });
    expect(npmLicence({ license: { type: 'BSD-2-Clause' } })).toEqual({ licence: 'BSD-2-Clause' });
    expect(npmLicence({ licenses: [{ type: 'MIT' }, { type: 'Apache 2.0' }] })).toEqual({ licence: 'MIT OR (Apache 2.0)' });
    expect(npmLicence({ license: 'SEE LICENSE IN LICENSE.md' })).toEqual({
      missing: 'a licence file, not an expression (SEE LICENSE IN LICENSE.md)',
    });
    expect(npmLicence({})).toEqual({ missing: 'no licence in its package.json' });
  });

  it('composer.lock: any of the listed licences', () => {
    expect(composerLicence(['GPL-2.0-or-later', 'MIT'])).toEqual({ licence: 'GPL-2.0-or-later OR MIT' });
    expect(judge(composerLicence(['GPL-2.0-or-later', 'MIT']).licence, DENY).verdict).toBe('allowed');
    expect(composerLicence([])).toEqual({ missing: 'no licence in composer.lock' });
  });

  it("Python: License-Expression, a License that is an expression, then the classifiers; a licence's text is unknown", () => {
    const metadata = parseMetadata(
      [
        'Metadata-Version: 2.1',
        'Name: example',
        'License: Copyright (c) 2020 Someone',
        '        Permission is hereby granted…',
        'Classifier: Programming Language :: Python :: 3',
        'Classifier: License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)',
        '',
        'The description: License-Expression: MIT is not a header here',
      ].join('\n'),
    );
    expect(metadata).toEqual({
      expression: undefined,
      license: 'Copyright (c) 2020 Someone\nPermission is hereby granted…',
      classifiers: ['Programming Language :: Python :: 3', 'License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)'],
    });
    expect(pythonLicence(metadata)).toEqual({ licence: 'GPL-3.0-or-later' });
    expect(pythonLicence({ expression: 'Apache-2.0 OR BSD-3-Clause', license: 'BSD', classifiers: [] })).toEqual({
      licence: 'Apache-2.0 OR BSD-3-Clause',
    });
    expect(pythonLicence({ license: 'BSD-3-Clause', classifiers: ['License :: OSI Approved :: MIT License'] })).toEqual({
      licence: 'BSD-3-Clause',
    });
    expect(pythonLicence({ license: 'Dual License', classifiers: [] })).toEqual({ licence: 'Dual License' });
    expect(pythonLicence({ classifiers: [] })).toEqual({ missing: 'no licence in its metadata' });
  });

  it('a .nuspec: the expression, a licenseUrl that names one; a licence file or any other URL is none', () => {
    expect(nuspecLicence('<metadata><license type="expression">MIT OR Apache-2.0</license></metadata>')).toEqual({
      licence: 'MIT OR Apache-2.0',
    });
    expect(nuspecLicence('<licenseUrl>https://licenses.nuget.org/Apache-2.0</licenseUrl>')).toEqual({ licence: 'Apache-2.0' });
    expect(nuspecLicence('<licenseUrl>https://opensource.org/licenses/MIT</licenseUrl>')).toEqual({ licence: 'MIT' });
    expect(nuspecLicence('<licenseUrl>http://www.apache.org/licenses/LICENSE-2.0.html</licenseUrl>')).toEqual({ licence: 'Apache-2.0' });
    expect(nuspecLicence('<license type="file">LICENSE.txt</license>')).toEqual({
      missing: 'a licence file in the package (LICENSE.txt), not an expression',
    });
    expect(nuspecLicence('<licenseUrl>https://go.microsoft.com/fwlink/?LinkId=329770</licenseUrl>')).toEqual({
      missing: 'only a licence URL (https://go.microsoft.com/fwlink/?LinkId=329770), not an expression',
    });
  });
});

describe('the findings', () => {
  const pkg = (name: string, version: string, licence?: string, ecosystem: PackageLicence['ecosystem'] = 'npm'): PackageLicence => ({
    ecosystem,
    name,
    version,
    ...(licence ? { licence, source: 'package-lock.json' } : { missing: 'not in registry.npmjs.org (a private package?)' }),
  });

  it('denied (high), unknown (low), allowed (none); one per package, its versions together; IDs pinned', () => {
    const findings = fromLicences(
      [
        pkg('left-pad', '1.3.0', 'MIT'),
        pkg('copyleft', '2.0.0', 'GPL-3.0-only'),
        pkg('copyleft', '1.0.0', 'MIT AND GPL-2.0-only'),
        pkg('mystery', '0.1.0'),
        pkg('dual', '1.0.0', 'MIT OR GPL-3.0-only'),
      ],
      { deny: DENY, packages: {} },
      'node web',
    );
    expect(findings).toEqual([
      {
        id: 'audit-658f8f32',
        check: 'audit',
        severity: 'high',
        area: 'prod-dependency',
        rule: 'licence/denied',
        title: 'copyleft 2.0.0, 1.0.0: GPL-3.0-only, denied by the licence policy (GPL-3.0-only, GPL-2.0-only)',
        location: 'copyleft@2.0.0, 1.0.0',
        package: { name: 'copyleft', version: '2.0.0, 1.0.0', ecosystem: 'npm' },
        fix: 'A production dependency under GPL-3.0-only and GPL-2.0-only, which "licences.deny" in scanboard.json denies: replace copyleft, get it under another licence (some are dual-licensed commercially), or accept it in "licences.packages" with why.',
        details: 'read from package-lock.json · node web',
        licence: true,
      },
      {
        id: 'audit-b2a7617d',
        check: 'audit',
        severity: 'low',
        area: 'prod-dependency',
        rule: 'licence/unknown',
        title: 'mystery 0.1.0: licence unknown (not in registry.npmjs.org (a private package?))',
        location: 'mystery@0.1.0',
        package: { name: 'mystery', version: '0.1.0', ecosystem: 'npm' },
        fix: 'Find mystery\'s licence (its repository, the files it ships): acceptable, add it to "licences.packages" with the licence and why; not, replace it.',
        details: 'node web',
        licence: true,
      },
    ]);
  });

  it('packages accepted by name or pattern: no finding (NuGet and PyPI names caseless, npm and Composer exact)', () => {
    const policy = {
      deny: DENY,
      packages: { mystery: 'our own, internal', '@acme/*': 'our own packages', 'Acme.*': 'our own NuGet packages' },
    };
    expect(
      fromLicences(
        [pkg('mystery', '0.1.0'), pkg('@acme/ui', '1.0.0'), pkg('acme.core', '2.0.0', undefined, 'nuget'), pkg('Mystery', '1.0.0')],
        policy,
        'x',
      ).map((f) => f.location),
    ).toEqual(['Mystery@1.0.0']);
  });
});

describe('the sources', () => {
  afterEach(() => vi.unstubAllEnvs());

  it("node: the production packages from each lockfile; package-lock.json's licences with them", () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'package.json'), sample('devdep/package.json.sample'));
    writeFileSync(join(dir, 'package-lock.json'), sample('devdep/package-lock.json.sample'));
    const npm = nodeProduction(dir, () => []);
    if (typeof npm === 'string') throw new Error(npm);
    expect(npm.lockfile).toBe('package-lock.json');
    expect(npm.packages.find((p) => p.name === 'qs')).toEqual({
      ecosystem: 'npm',
      name: 'qs',
      version: '6.7.0',
      licence: 'BSD-3-Clause',
      source: 'package-lock.json',
    });
    // debug 4.3.4 is a dev dependency; the 2.6.9 express pulls in is a production one
    expect(npm.packages.filter((p) => p.name === 'debug').map((p) => p.version)).toEqual(['2.6.9']);

    const pnpmDir = tempDir();
    writeFileSync(join(pnpmDir, 'pnpm-lock.yaml'), sample('devdep/pnpm-lock.yaml.sample'));
    const pnpm = nodeProduction(pnpmDir, () => []);
    if (typeof pnpm === 'string') throw new Error(pnpm);
    expect(pnpm.packages.length).toBeGreaterThan(20);
    expect(pnpm.packages.every((p) => !p.licence)).toBe(true);

    expect(nodeProduction(tempDir(), () => [])).toBe('no lockfile, so the production dependencies are unknown');
    const bunb = tempDir();
    writeFileSync(join(bunb, 'bun.lockb'), '');
    expect(nodeProduction(bunb, () => [])).toMatch(/^bun\.lockb is binary/);
  });

  it("installed: node_modules hoisted or in pnpm's store, at the same version; a venv's dist-info; NuGet's folder", () => {
    const root = tempDir();
    const dir = join(root, 'web');
    const write = (path: string, text: string) => {
      mkdirSync(join(path, '..'), { recursive: true });
      writeFileSync(path, text);
    };
    write(join(root, 'node_modules', 'hoisted', 'package.json'), JSON.stringify({ version: '1.0.0', license: 'ISC' }));
    write(join(root, 'node_modules', 'stale', 'package.json'), JSON.stringify({ version: '9.9.9', license: 'MIT' }));
    write(
      join(dir, 'node_modules', '.pnpm', '@scope+stored@2.0.0_react@19.0.0', 'node_modules', '@scope', 'stored', 'package.json'),
      JSON.stringify({ version: '2.0.0', license: 'GPL-3.0-only' }),
    );
    write(
      join(dir, '.venv', 'Lib', 'site-packages', 'Some_Pkg-1.2.dist-info', 'METADATA'),
      'Name: Some_Pkg\nLicense-Expression: MPL-2.0\n',
    );
    write(join(root, 'nuget', 'newtonsoft.json', '13.0.3', 'newtonsoft.json.nuspec'), '<license type="expression">MIT</license>');
    vi.stubEnv('NUGET_PACKAGES', join(root, 'nuget'));
    const packages: PackageLicence[] = [
      { ecosystem: 'npm', name: 'hoisted', version: '1.0.0' },
      { ecosystem: 'npm', name: 'stale', version: '1.0.0' },
      { ecosystem: 'npm', name: '@scope/stored', version: '2.0.0' },
      { ecosystem: 'pypi', name: 'some-pkg', version: '1.2' },
      { ecosystem: 'nuget', name: 'Newtonsoft.Json', version: '13.0.3' },
      { ecosystem: 'npm', name: 'locked', version: '1.0.0', licence: 'MIT', source: 'package-lock.json' },
    ];
    fromInstalled(packages, dir, root);
    expect(packages.map((p) => [p.name, p.licence, p.source])).toEqual([
      ['hoisted', 'ISC', 'node_modules'],
      ['stale', undefined, undefined],
      ['@scope/stored', 'GPL-3.0-only', 'node_modules'],
      ['some-pkg', 'MPL-2.0', 'the virtual environment'],
      ['Newtonsoft.Json', 'MIT', 'the NuGet packages folder'],
      ['locked', 'MIT', 'package-lock.json'],
    ]);
  });

  it("php: composer.lock's packages, not packages-dev; python: the pins, once each; dotnet: the projects but tests", () => {
    const dir = tempDir();
    writeFileSync(
      join(dir, 'composer.lock'),
      JSON.stringify({
        packages: [
          { name: 'monolog/monolog', version: '3.5.0', license: ['MIT'] },
          { name: 'acme/private', version: '1.0.0' },
        ],
        'packages-dev': [{ name: 'phpunit/phpunit', version: '11.0.0', license: ['BSD-3-Clause'] }],
      }),
    );
    expect(phpProduction(dir)).toEqual([
      { ecosystem: 'composer', name: 'monolog/monolog', version: '3.5.0', licence: 'MIT', source: 'composer.lock' },
      { ecosystem: 'composer', name: 'acme/private', version: '1.0.0', missing: 'no licence in composer.lock' },
    ]);
    expect(phpProduction(tempDir())).toBe('no composer.lock, so the production dependencies are unknown');
    expect(
      pythonProduction([
        { name: 'Django', version: '5.2' },
        { name: 'django', version: '5.2' },
      ]),
    ).toEqual([{ ecosystem: 'pypi', name: 'django', version: '5.2' }]);
    const report = JSON.parse(sample('dotnet-list-all.json'));
    const all = dotnetProduction(report, () => false);
    const noTests = dotnetProduction(report, (f) => /test/i.test(f));
    expect(all.length).toBeGreaterThan(0);
    expect(noTests.length).toBeLessThanOrEqual(all.length);
    expect(all.every((p) => p.ecosystem === 'nuget' && p.version)).toBe(true);
  });

  it(".npmrc's registries: the project's over the root's, by scope; npm's own without", () => {
    const root = tempDir();
    const dir = join(root, 'web');
    mkdirSync(dir);
    writeFileSync(join(root, '.npmrc'), 'registry=https://mirror.example.test/npm/\n@acme:registry=https://npm.acme.test\n');
    writeFileSync(join(dir, '.npmrc'), '@acme:registry=https://pkgs.acme.test/npm/\n//pkgs.acme.test/:_authToken=${NPM_TOKEN}\n');
    const of = npmRegistries(dir, root);
    expect([of('left-pad'), of('@acme/ui'), of('@other/x')]).toEqual([
      'https://mirror.example.test/npm',
      'https://pkgs.acme.test/npm',
      'https://mirror.example.test/npm',
    ]);
    expect(npmRegistries(tempDir(), tempDir())('x')).toBe('https://registry.npmjs.org');
  });

  it('the registries: the version document, cached for good; unknown to the registry: missing; unreachable: a problem, not judged', async () => {
    const cacheFile = join(tempDir(), 'licences-cache.json');
    const asked: string[] = [];
    const fetchImpl = (async (input: string | URL) => {
      const url = String(input);
      asked.push(url);
      if (url === 'https://registry.npmjs.org/@scope%2Fpkg/1.0.0') return Response.json({ license: 'Apache-2.0' });
      if (url === 'https://registry.npmjs.org/plain/2.0.0') return Response.json({ name: 'plain' });
      if (url === 'https://pypi.org/pypi/requests/2.32.3/json')
        return Response.json({
          info: { license_expression: null, license: '', classifiers: ['License :: OSI Approved :: Apache Software License'] },
        });
      if (url.startsWith('https://registry.npmjs.org/')) return new Response('{}', { status: 404 });
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
    }) as typeof fetch;
    const list = (): PackageLicence[] => [
      { ecosystem: 'npm', name: '@scope/pkg', version: '1.0.0' },
      { ecosystem: 'npm', name: 'plain', version: '2.0.0' },
      { ecosystem: 'npm', name: 'private', version: '1.0.0' },
      { ecosystem: 'pypi', name: 'requests', version: '2.32.3' },
      { ecosystem: 'npm', name: 'offline', version: '1.0.0' },
      { ecosystem: 'npm', name: 'known', version: '1.0.0', licence: 'MIT', source: 'package-lock.json' },
    ];
    const registry = (name: string) => (name === 'offline' ? 'https://down.example.test' : 'https://registry.npmjs.org');
    const first = list();
    const r = await fromRegistries(first, { cacheFile, npmRegistry: registry, fetchImpl });
    expect(first.map((p) => [p.name, p.licence, p.source ?? p.missing])).toEqual([
      ['@scope/pkg', 'Apache-2.0', 'the npm registry'],
      ['plain', undefined, 'no licence in its package.json'],
      ['private', undefined, 'not in registry.npmjs.org (a private package?)'],
      ['requests', 'Apache-2.0', 'PyPI'],
      ['offline', undefined, undefined],
      ['known', 'MIT', 'package-lock.json'],
    ]);
    expect(r.unreachable.map((p) => p.name)).toEqual(['offline']);
    expect(r.problem).toBe('down.example.test unreachable (ENOTFOUND): the licences of 1 package(s) not checked');
    expect(asked).toHaveLength(5);

    // the next run: the answers that were licences, or none, from the cache; the rest asked again
    asked.length = 0;
    const second = list();
    await fromRegistries(second, { cacheFile, npmRegistry: registry, fetchImpl });
    expect(asked).toEqual(['https://registry.npmjs.org/private/1.0.0', 'https://down.example.test/offline/1.0.0']);
    expect(second.map((p) => p.licence ?? p.missing)).toEqual(first.map((p) => p.licence ?? p.missing));
    expect(Object.keys(JSON.parse(readFileSync(cacheFile, 'utf8')) as object)).toEqual([
      'npm:@scope/pkg@1.0.0',
      'npm:plain@2.0.0',
      'pypi:requests@2.32.3',
    ]);
  });
});
