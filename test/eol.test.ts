/**
 * Runtimes, frameworks and base images past their end of life (src/eol.mts, fromEol in src/findings.mts), against a
 * part of endoflife.date's real catalogue (test/samples/eol-catalogue.json: 20 products, as of 2026-12-02; PostgreSQL, Redis and MongoDB of 2026-12-18), on that
 * day: Node 18, PHP 7.4, .NET 6 and 8, Laravel 8, Debian 11 past their end of life; PHP 8.2 and Drupal 11.3 ending
 * within 90 days.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { ProjectSpec } from '../src/config.mjs';
import {
  collectPins,
  composePins,
  composeServices,
  dockerPins,
  helmImages,
  kubernetesImages,
  kubernetesPins,
  evaluatePins,
  frameworkRuntime,
  loadCatalogue,
  nodeWorkspaces,
  packageProducts,
  parseRange,
  pnpmDirectVersions,
  pythonManifest,
  releaseFor,
  satisfies,
  statusOf,
  targetsFor,
  trimCatalogue,
  type EolCatalogue,
  type Pin,
} from '../src/eol.mjs';
import { fromEol } from '../src/findings.mjs';

const catalogue = JSON.parse(readFileSync(join(import.meta.dirname, 'samples', 'eol-catalogue.json'), 'utf8')) as EolCatalogue;
const TODAY = '2026-12-02';
const product = (name: string) => catalogue.products.find((p) => p.name === name)!;
const release = (name: string, version: string) => releaseFor(product(name), version)?.name;
const allows = (range: string, dialect: 'npm' | 'composer' | 'pep440', version: number[]) =>
  satisfies(version, parseRange(range, dialect)!);

describe('the catalogue', () => {
  it("endoflife.date's answer trimmed to what's used; anything else is an error", () => {
    const trimmed = trimCatalogue(
      {
        result: [
          {
            name: 'angular',
            label: 'Angular',
            identifiers: [
              { type: 'purl', id: 'pkg:npm/%40angular/core' },
              { type: 'cpe', id: 'cpe:x' },
            ],
            releases: [{ name: '17', isLts: true, eolFrom: '2025-05-15', isEol: true, latest: { name: '17.3.12' }, codename: null }],
          },
        ],
      },
      1,
    );
    expect(trimmed).toEqual({
      fetchedAt: 1,
      products: [
        {
          name: 'angular',
          label: 'Angular',
          purls: ['pkg:npm/@angular/core'],
          releases: [
            { name: '17', codename: undefined, isLts: true, releaseDate: undefined, eolFrom: '2025-05-15', isEol: true, latest: '17.3.12' },
          ],
        },
      ],
    });
    expect(trimCatalogue({ error: 'x' }, 1)).toMatch(/no "result"/);
    expect(trimCatalogue({ result: [] }, 1)).toMatch(/no products/);
  });

  it('cached for 7 days; unreachable: the older copy, said so; none at all: an error', async () => {
    const dir = join(import.meta.dirname, '..', 'node_modules', '.eol-test');
    const { mkdirSync, rmSync, writeFileSync } = await import('node:fs');
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const cache = join(dir, 'eol-catalogue.json');
    const down = (() => Promise.reject(new Error('offline'))) as unknown as typeof fetch;
    expect(await loadCatalogue(cache, down, 10)).toMatch(/unreachable \(offline\)/);
    writeFileSync(cache, JSON.stringify(catalogue));
    const fresh = await loadCatalogue(cache, down, catalogue.fetchedAt + 86_400_000);
    expect(fresh).toMatchObject({ catalogue: { fetchedAt: catalogue.fetchedAt } });
    expect(fresh).not.toHaveProperty('note');
    const stale = await loadCatalogue(cache, down, catalogue.fetchedAt + 8 * 86_400_000);
    expect(stale).toMatchObject({ note: expect.stringMatching(/unreachable.*using the copy of 2026-12-02/) });
    const served = (() =>
      Promise.resolve(new Response(JSON.stringify({ result: [{ name: 'php', label: 'PHP', releases: [] }] })))) as unknown as typeof fetch;
    const refreshed = await loadCatalogue(cache, served, catalogue.fetchedAt + 8 * 86_400_000);
    expect(refreshed).toMatchObject({ catalogue: { products: [{ name: 'php' }] } });
    rmSync(dir, { recursive: true, force: true });
  });

  it('packages to products: the catalogue identifiers, then the metapackages it lacks', () => {
    const map = packageProducts(catalogue);
    expect(map.get('npm:next')).toBe('nextjs');
    expect(map.get('composer:laravel/framework')).toBe('laravel');
    expect(map.get('composer:drupal/core-recommended')).toBe('drupal');
    expect(map.get('composer:symfony/framework-bundle')).toBe('symfony');
    expect(map.get('pypi:django')).toBe('django');
    expect(map.get('nuget:umbraco.cms')).toBe('umbraco');
    // a product the catalogue doesn't have is never mapped
    expect(map.get('composer:typo3/cms-core')).toBeUndefined();
  });
});

describe('versions, release lines and ranges', () => {
  it('the release line: the longest release name the version starts with, or a codename', () => {
    expect(release('nodejs', 'v18.17.0')).toBe('18');
    expect(release('dotnet', '8.0')).toBe('8');
    expect(release('dotnet', '3.1')).toBe('3.1');
    expect(release('python', '3.12.4')).toBe('3.12');
    expect(release('python', '3.1.5')).toBe('3.1');
    expect(release('drupal', '10.6.3')).toBe('10.6');
    expect(release('debian', 'bullseye')).toBe('11');
    expect(release('ubuntu', 'jammy')).toBe('22.04');
    expect(release('nodejs', 'lts')).toBeUndefined();
  });

  it("ranges as each package manager reads them: npm's and Composer's ~ differ, a bare 16 is all of 16", () => {
    expect(allows('^16.14', 'npm', [16, 20])).toBe(true);
    expect(allows('^16.14', 'npm', [17])).toBe(false);
    expect(allows('16.x', 'npm', [16, 9])).toBe(true);
    expect(allows('16', 'npm', [17])).toBe(false);
    expect(allows('>= 18', 'npm', [26])).toBe(true);
    expect(allows('14 - 16', 'npm', [16, 2])).toBe(true);
    expect(allows('^14 || ^16', 'npm', [16, 3])).toBe(true);
    expect(allows('^14 || ^16', 'npm', [15])).toBe(false);
    expect(allows('~7.4', 'npm', [7, 5])).toBe(false);
    expect(allows('~7.4', 'composer', [7, 5])).toBe(true);
    expect(allows('~7.4.0', 'composer', [7, 5])).toBe(false);
    expect(allows('^7.3|^8.0', 'composer', [8, 6])).toBe(true);
    expect(allows('>=7.4 <8.0', 'composer', [8, 0])).toBe(false);
    expect(allows('~=3.8', 'pep440', [3, 13])).toBe(true);
    expect(allows('~=3.8.0', 'pep440', [3, 9])).toBe(false);
    expect(allows('>=3.8,<3.11', 'pep440', [3, 11])).toBe(false);
    expect(allows('==3.8.*', 'pep440', [3, 8, 18])).toBe(true);
    expect(allows('==3.8', 'pep440', [3, 8, 18])).toBe(false);
    expect(parseRange('>=banana', 'npm')).toBeUndefined();
  });

  it('status on a day: ended, ending within 90 days, supported; where to go: the LTS lines when there are any', () => {
    expect(
      statusOf(
        product('php').releases.find((r) => r.name === '7.4')!,
        TODAY,
      ),
    ).toBe('ended');
    expect(
      statusOf(
        product('php').releases.find((r) => r.name === '8.2')!,
        TODAY,
      ),
    ).toBe('ending');
    expect(
      statusOf(
        product('php').releases.find((r) => r.name === '8.3')!,
        TODAY,
      ),
    ).toBe('supported');
    const node = targetsFor(
      product('nodejs'),
      product('nodejs').releases.find((r) => r.name === '18'),
      TODAY,
    );
    expect([node.step?.name, node.latest?.name]).toEqual(['22', '26']);
    const php = targetsFor(
      product('php'),
      product('php').releases.find((r) => r.name === '7.4'),
      TODAY,
    );
    expect([php.step?.name, php.latest?.name]).toEqual(['8.3', '8.6']);
  });

  it('target frameworks: .NET, .NET Core, .NET Framework; not netstandard', () => {
    expect(frameworkRuntime('net8.0')).toEqual({ product: 'dotnet', version: '8.0' });
    expect(frameworkRuntime('net6.0-windows')).toEqual({ product: 'dotnet', version: '6.0' });
    expect(frameworkRuntime('netcoreapp3.1')).toEqual({ product: 'dotnet', version: '3.1' });
    expect(frameworkRuntime('net48')).toEqual({ product: 'dotnetfx', version: '4.8' });
    expect(frameworkRuntime('net462')).toEqual({ product: 'dotnetfx', version: '4.6.2' });
    expect(frameworkRuntime('netstandard2.0')).toBeUndefined();
  });
});

describe('reading the files', () => {
  it("pnpm-lock.yaml: the root importer's direct dependencies (v9), or v5's top level", () => {
    const v9 = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      "      '@angular/core':",
      '        specifier: ^17.0.0',
      '        version: 17.3.12(rxjs@7.8.1)',
      '      next:',
      '        specifier: ^13.5.0',
      '        version: 13.5.6(react-dom@18.2.0(react@18.2.0))(react@18.2.0)',
      '  packages/ui:',
      '    dependencies:',
      '      vue:',
      '        version: 3.4.0',
      'packages:',
    ].join('\n');
    expect([...pnpmDirectVersions(v9)]).toEqual([
      ['@angular/core', '17.3.12'],
      ['next', '13.5.6'],
    ]);
    expect([...pnpmDirectVersions('lockfileVersion: 5.4\ndependencies:\n  next: 12.3.4_react@18.2.0\n')]).toEqual([['next', '12.3.4']]);
  });

  it('pyproject.toml, Poetry and Pipfile: direct dependencies and the Python they require', () => {
    const pep621 = pythonManifest(
      '[project]\nname = "w"\nrequires-python = ">=3.8"\ndependencies = [\n  "django>=3.2,<4",  # web\n  "requests",\n]\n\n[dependency-groups]\ndev = ["pytest", "ruff"]\n',
    );
    expect(pep621).toEqual({
      prod: ['django', 'requests'],
      dev: ['pytest', 'ruff'],
      python: { text: '>=3.8', line: 3, dialect: 'pep440', exact: false, what: 'requires-python' },
    });
    const poetry = pythonManifest(
      '[tool.poetry.dependencies]\npython = "^3.8"\nDjango = "^3.2"\n\n[tool.poetry.group.dev.dependencies]\npytest = "*"\n',
    );
    expect(poetry).toMatchObject({ prod: ['Django'], dev: ['pytest'], python: { text: '^3.8', dialect: 'npm' } });
    const pipfile = pythonManifest(
      '[packages]\ndjango = "==3.2.25"\n\n[dev-packages]\npytest = "*"\n\n[requires]\npython_version = "3.8"\n',
    );
    expect(pipfile).toMatchObject({ prod: ['django'], dev: ['pytest'], python: { text: '3.8', exact: true, line: 8 } });
  });

  it("Dockerfiles: each FROM's image and the OS its tag names; ARGs filled in; stages before the last are secondary", () => {
    const text = [
      'ARG NODE=18',
      'FROM --platform=linux/amd64 node:${NODE}-bullseye AS build',
      'RUN npm ci',
      'FROM build AS test',
      'FROM mcr.microsoft.com/dotnet/aspnet:6.0 AS dotnet',
      'FROM nginx:1.25-alpine3.17@sha256:0123abcd',
      'FROM scratch',
      'FROM node:lts-alpine',
    ].join('\n');
    const pins = dockerPins(text, 'web/Dockerfile', catalogue).map((p) => [p.product, p.version, p.line, p.secondary]);
    expect(pins).toEqual([
      ['nodejs', '18', 2, true],
      ['debian', 'bullseye', 2, true],
      ['dotnet', '6.0', 5, true],
      ['nginx', '1.25', 6, true],
      ['alpine-linux', '3.17', 6, true],
      // node:lts-alpine: no version to check, and alpine without one
    ]);
  });
});

describe('Compose files', () => {
  const compose = [
    'x-defaults: &defaults',
    '  image: node:16-alpine # an anchor: not a service',
    'services:',
    '  web:',
    '    build: .',
    '    image: shop/web:1.0 # what the build tags, not pulled',
    '  db:',
    '    image: "postgres:14.12-bookworm"',
    '    environment:',
    '      image: not-a-key-of-the-service',
    '  cache:',
    "    image: 'redis:${REDIS_TAG:-6.0-alpine3.17}'",
    '  queue:',
    '    image: rabbitmq:${RABBIT}',
    '  mongo:',
    '    <<: *defaults',
    '  search:',
    '    image: docker.io/library/mongo:6.0@sha256:0123abcd',
    '  proxy:',
    '    image: nginx',
    'volumes:',
    '  data:',
    '    image: not-a-service',
  ].join('\n');

  it("the services: name, line, image with a variable's default filled in, build; not anchors, nested keys or other blocks", () => {
    expect(composeServices(compose)).toEqual([
      { name: 'web', line: 4, image: 'shop/web:1.0', imageLine: 6, built: true },
      { name: 'db', line: 7, image: 'postgres:14.12-bookworm', imageLine: 8, built: false },
      { name: 'cache', line: 11, image: 'redis:6.0-alpine3.17', imageLine: 12, built: false },
      // a variable without a default: its tag is unknown
      { name: 'queue', line: 13, built: false },
      { name: 'mongo', line: 15, built: false },
      { name: 'search', line: 17, image: 'docker.io/library/mongo:6.0@sha256:0123abcd', imageLine: 18, built: false },
      { name: 'proxy', line: 19, image: 'nginx', imageLine: 20, built: false },
    ]);
  });

  it("each image pulled as it is: its product and the OS its tag names; a built one isn't; a dev file's are secondary", () => {
    const pins = (file: string) =>
      composePins(compose, file, catalogue).map((p) => [p.product, p.version, p.line, p.runs?.name, p.secondary]);
    expect(pins('deploy/compose.yaml')).toEqual([
      ['postgresql', '14.12', 8, 'db', false],
      ['debian', 'bookworm', 8, 'db', false],
      ['redis', '6.0', 12, 'cache', false],
      ['alpine-linux', '3.17', 12, 'cache', false],
      ['mongodb', '6.0', 18, 'search', false],
    ]);
    expect(pins('docker-compose.dev.yml').every(([, , , , secondary]) => secondary)).toBe(true);
    expect(pins('compose.override.yaml').some(([, , , , secondary]) => secondary)).toBe(false);
  });

  it('a tag coarser than the lines (redis:7): a finding only when every line it covers is past its end of life', () => {
    const text = ['redis:7', 'redis:6', 'redis:5', 'mongo:7', 'mongo:6', 'postgres:9-alpine', 'postgres:4']
      .map((image, i) => `  s${i}:\n    image: ${image}`)
      .join('\n');
    const hits = evaluatePins(composePins(`services:\n${text}\n`, 'compose.yaml', catalogue), catalogue, TODAY);
    expect(hits.map((h) => [h.pin.what, h.release.name, h.status])).toEqual([
      // redis:7 has 7.2 and 7.4, redis:6 has 6.2, mongo:7 has 7.0: supported lines, no finding
      ['image redis:5', '5.0', 'ended'],
      // the line whose end of life comes last: 6.0 (2025), not the rapid 6.3 (2023)
      ['image mongo:6', '6.0', 'ended'],
      ['image postgres:9-alpine', '9.6', 'ended'],
      // postgres:4 covers no line: skipped, as before
    ]);
    expect(fromEol(hits).map((f) => f.title)).toContain('MongoDB Server 6.0 reached its end of life on 2025-07-31');
  });

  it('in a repository: every Compose file but a fixture; the finding names the service and says to pull', () => {
    const files: Record<string, string> = {
      'compose.yaml': 'services:\n  db:\n    image: postgres:14\n',
      'docker-compose.test.yml': 'services:\n  db:\n    image: postgres:13\n',
      'test/fixtures/iac/docker-compose.yml.fixture': 'services:\n  db:\n    image: postgres:9.6\n',
      'docs/compose.md': 'services:\n  db:\n    image: postgres:9.5\n',
    };
    const found = fromEol(
      evaluatePins(
        collectPins([], Object.keys(files), (f) => files[f], catalogue),
        catalogue,
        TODAY,
      ),
    );
    expect(found.map((f) => [f.location, f.severity, f.area, f.title])).toEqual([
      ['compose.yaml:3', 'high', 'image', 'PostgreSQL 14 reached its end of life on 2026-11-12'],
      ['docker-compose.test.yml:3', 'medium', 'image', 'PostgreSQL 13 reached its end of life on 2025-11-13'],
    ]);
    expect(found[0].fix).toBe(
      "Move service db's image to PostgreSQL 15 (until 2027-11-11), the smallest step, or 19 (until 2031-11-19), the latest (image postgres:14 in compose.yaml), then pull it (docker compose pull) and run the tests: what keeps data (a database) may need it upgraded first, as PostgreSQL's upgrade guide says.",
    );
    expect(found[0].details).toBe('image postgres:14 14 · Compose service db');
    expect(found[1].details).toBe('image postgres:13 13 · Compose service db · a development or test Compose file');
  });
});

describe('Kubernetes manifests and Helm values', () => {
  const manifest = [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: web',
    '  labels: {app: web}',
    'spec:',
    '  template:',
    '    spec:',
    '      initContainers:',
    '        - name: migrate',
    '          image: "shop/migrate:{{ .Values.tag }}"',
    '      containers:',
    '        - name: app',
    '          image: shop/web:1.4',
    '          imagePullPolicy: Always',
    '        - image: redis:6.0-alpine3.17',
    '          name: cache',
    '---',
    '# a second document',
    'apiVersion: batch/v1',
    'kind: CronJob',
    'metadata:',
    '  name: backup',
    'spec:',
    '  jobTemplate:',
    '    spec:',
    '      template:',
    '        spec:',
    '          containers:',
    '            - name: dump',
    '              image: postgres:14',
    '---',
    'kind: NotAManifest',
    'image: mongo:6.0',
  ].join('\n');

  it("a manifest's images: every document with apiVersion and kind, at any depth, with the workload; templated ones too", () => {
    expect(kubernetesImages(manifest)).toEqual([
      { workload: 'Deployment web', image: 'shop/migrate:{{ .Values.tag }}', line: 11 },
      { workload: 'Deployment web', image: 'shop/web:1.4', line: 14 },
      { workload: 'Deployment web', image: 'redis:6.0-alpine3.17', line: 16 },
      { workload: 'CronJob backup', image: 'postgres:14', line: 31 },
    ]);
    // pinned: a templated image isn't (its tag is unknown), nor one the catalogue doesn't know
    const pins = kubernetesPins(manifest, 'deploy/k8s/web.yaml', catalogue).map((p) => [p.product, p.version, p.line, p.runs?.name]);
    expect(pins).toEqual([
      ['redis', '6.0', 16, 'Deployment web'],
      ['alpine-linux', '3.17', 16, 'Deployment web'],
      ['postgresql', '14', 31, 'CronJob backup'],
    ]);
  });

  const values = [
    'replicaCount: 2',
    'image:',
    '  repository: shop/web',
    '  tag: ""  # the chart\'s appVersion',
    'postgresql:',
    '  enabled: true',
    '  image:',
    '    registry: docker.io',
    '    repository: bitnami/postgresql',
    '    tag: 13.4.0-debian-11-r0',
    'redis:',
    '  image: redis:6.0',
    'mongo:',
    '  image:',
    '    tag: "{{ .Chart.AppVersion }}"',
    '    repository: mongo',
  ].join('\n');

  it("a chart's values: each repository and tag (with a registry), or a whole reference; not an empty or templated tag", () => {
    expect(helmImages(values)).toEqual([
      { path: 'postgresql.image', image: 'docker.io/bitnami/postgresql:13.4.0-debian-11-r0', line: 10 },
      { path: 'redis.image', image: 'redis:6.0', line: 12 },
      { path: 'mongo.image', image: 'mongo:{{ .Chart.AppVersion }}', line: 15 },
    ]);
  });

  it('in a repository: manifests outside charts, values beside a Chart.yaml (a subchart its own), not templates', () => {
    const files: Record<string, string> = {
      'deploy/k8s/web.yaml': manifest,
      'deploy/k8s/overlays/dev/db.yaml':
        'apiVersion: v1\nkind: Pod\nmetadata:\n  name: db\nspec:\n  containers:\n    - image: postgres:13\n',
      'charts/shop/Chart.yaml': 'apiVersion: v2\nname: shop\nversion: 1.0.0\n',
      'charts/shop/values.yaml': values,
      'charts/shop/values-test.yaml': 'redis:\n  image: redis:5.0\n',
      'charts/shop/templates/deployment.yaml':
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  containers:\n    - image: postgres:9.6\n',
      'charts/shop/charts/cache/Chart.yaml': 'apiVersion: v2\nname: cache\nversion: 1.0.0\n',
      'charts/shop/charts/cache/values.yaml': 'image:\n  repository: redis\n  tag: 5.0.14\n',
      '.github/workflows/ci.yml': 'jobs:\n  test:\n    services:\n      db:\n        image: postgres:9.6\n',
    };
    const found = fromEol(
      evaluatePins(
        collectPins([], Object.keys(files), (f) => files[f], catalogue),
        catalogue,
        TODAY,
      ),
    );
    expect(found.map((f) => [f.location, f.severity, f.title])).toEqual([
      ['deploy/k8s/web.yaml:16', 'high', 'Redis 6.0 reached its end of life on 2022-05-31'],
      ['deploy/k8s/web.yaml:16', 'high', 'Alpine Linux 3.17 reached its end of life on 2024-11-22'],
      ['deploy/k8s/web.yaml:31', 'high', 'PostgreSQL 14 reached its end of life on 2026-11-12'],
      ['deploy/k8s/overlays/dev/db.yaml:7', 'medium', 'PostgreSQL 13 reached its end of life on 2025-11-13'],
      // Bitnami's image, and the Debian its tag names
      ['charts/shop/values.yaml:10', 'high', 'PostgreSQL 13 reached its end of life on 2025-11-13'],
      ['charts/shop/values.yaml:10', 'high', 'Debian 11 (Bullseye) reached its end of life on 2026-08-31'],
      ['charts/shop/values.yaml:12', 'high', 'Redis 6.0 reached its end of life on 2022-05-31'],
      ['charts/shop/values-test.yaml:2', 'medium', 'Redis 5.0 reached its end of life on 2022-04-27'],
      ['charts/shop/charts/cache/values.yaml:3', 'high', 'Redis 5.0 reached its end of life on 2022-04-27'],
    ]);
    const [, , backup, dev, bitnami] = found;
    expect(backup.fix).toMatch(
      /^Move CronJob backup's image to PostgreSQL 15 .*\(image postgres:14 in deploy\/k8s\/web\.yaml\), roll it out \(kubectl apply, or the pipeline that deploys it\) and run the tests: what keeps data/,
    );
    expect(backup.details).toBe('image postgres:14 14 · Kubernetes CronJob backup');
    expect(dev.details).toBe('image postgres:13 13 · Kubernetes Pod db · a development or test manifest');
    expect(bitnami.fix).toMatch(/^Move postgresql\.image to PostgreSQL 15 .*, upgrade the release \(helm upgrade\) and run the tests/);
    expect(bitnami.details).toBe('image docker.io/bitnami/postgresql:13.4.0-debian-11-r0 13.4.0 · Helm values postgresql.image');
  });
});

/** A repository with one project of each type, read from memory. */
const repo: Record<string, string> = {
  'web/package.json': JSON.stringify(
    {
      name: 'web',
      engines: { node: '16.x' },
      dependencies: { next: '^13.5.0', react: '18.2.0' },
      devDependencies: { typescript: '5.0.0' },
    },
    null,
    2,
  ),
  'web/package-lock.json': JSON.stringify({
    packages: { '': {}, 'node_modules/next': { version: '13.5.6' }, 'node_modules/react': { version: '18.2.0' } },
  }),
  'web/.nvmrc': 'lts/hydrogen\n',
  'web/Dockerfile': 'ARG NODE=18\nFROM node:${NODE}-bullseye AS build\nRUN npm ci\nFROM nginx:1.25-alpine3.17\n',
  // a sample's stored copy (test/fixtures/), which nothing builds: not a pin
  'test/fixtures/web/Dockerfile.fixture': 'FROM node:16-alpine\n',
  'api/composer.json': JSON.stringify(
    {
      require: { php: '^7.4', 'laravel/framework': '^8.75' },
      'require-dev': { 'phpunit/phpunit': '^9.5' },
      config: { platform: { php: '7.4.33' } },
    },
    null,
    2,
  ),
  'api/composer.lock': JSON.stringify({
    packages: [{ name: 'laravel/framework', version: 'v8.83.27' }],
    'packages-dev': [{ name: 'phpunit/phpunit', version: '9.6.0' }],
  }),
  'worker/pyproject.toml': '[project]\nname = "worker"\nrequires-python = ">=3.8"\ndependencies = [\n  "django>=3.2,<4",\n]\n',
  'worker/uv.lock': 'version = 1\n\n[[package]]\nname = "django"\nversion = "3.2.25"\n\n[[package]]\nname = "asgiref"\nversion = "3.8.1"\n',
  'worker/.python-version': '3.8.18\n',
  'legacy/Legacy.csproj':
    '<Project Sdk="Microsoft.NET.Sdk.Web">\n  <PropertyGroup>\n    <TargetFramework>net6.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include="Umbraco.Cms" Version="10.4.0" />\n  </ItemGroup>\n</Project>\n',
};
const projects: ProjectSpec[] = [
  { type: 'dotnet', path: 'legacy/Legacy.csproj' },
  { type: 'php', path: 'api' },
  { type: 'node', path: 'web' },
  { type: 'python', path: 'worker' },
];
const pins = collectPins(projects, Object.keys(repo), (f) => repo[f], catalogue);
const hits = evaluatePins(pins, catalogue, TODAY);
const findings = fromEol(hits);
const find = (rule: string, file: string) => findings.filter((f) => f.rule === rule && f.file === file);

describe('a repository checked', () => {
  it('every pin: runtimes, frameworks at their locked version, base images', () => {
    const summary = (p: Pin) => `${p.product} ${p.version ?? p.range?.text} ${p.file}:${p.line ?? ''} ${p.what}`;
    expect(pins.map(summary)).toEqual([
      'dotnet 6.0 legacy/Legacy.csproj:3 TargetFramework net6.0',
      'umbraco 10.4.0 legacy/Legacy.csproj:6 Umbraco.Cms',
      'php ^7.4 api/composer.json:3 require.php',
      'php 7.4.33 api/composer.json:11 config.platform.php',
      'laravel v8.83.27 api/composer.json:4 laravel/framework',
      'nodejs 18 web/.nvmrc:1 .nvmrc',
      'nodejs 16.x web/package.json:4 engines.node',
      'nextjs 13.5.6 web/package.json:7 next',
      'python 3.8.18 worker/.python-version:1 .python-version',
      'python >=3.8 worker/pyproject.toml:3 requires-python',
      'django 3.2.25 worker/pyproject.toml:5 django',
      'nodejs 18 web/Dockerfile:2 FROM node:18-bullseye',
      'debian bullseye web/Dockerfile:2 FROM node:18-bullseye',
      'nginx 1.25 web/Dockerfile:4 FROM nginx:1.25-alpine3.17',
      'alpine-linux 3.17 web/Dockerfile:4 FROM nginx:1.25-alpine3.17',
    ]);
  });

  it('what is past its end of life; ">=3.8" allows supported releases, so it is not', () => {
    expect(hits.map((h) => `${h.pin.product} ${h.release.name} ${h.status}`)).toEqual([
      'dotnet 6 ended',
      'umbraco 10 ended',
      'php 7.4 ended',
      'php 7.4 ended',
      'laravel 8 ended',
      'nodejs 18 ended',
      'nodejs 16 ended',
      'nextjs 13 ended',
      'python 3.8 ended',
      'django 3.2 ended',
      'nodejs 18 ended',
      'debian 11 ended',
      'nginx 1.25 ended',
      'alpine-linux 3.17 ended',
    ]);
  });

  it('findings: one per product, release line and file; severity and area by what sets it', () => {
    expect(findings).toHaveLength(13);
    const [nvmrc] = find('eol/nodejs', 'web/.nvmrc');
    expect(nvmrc).toMatchObject({
      check: 'eol',
      severity: 'high',
      area: 'prod-dependency',
      title: 'Node.js 18 reached its end of life on 2025-04-30',
      location: 'web/.nvmrc:1',
      line: 1,
      fixable: false,
      url: 'https://endoflife.date/nodejs',
      details: '.nvmrc 18 · node web',
    });
    expect(nvmrc.fix).toBe(
      'Move to Node.js 22 (until 2027-04-30), the smallest step, or 26 (until 2029-04-30), the latest: change .nvmrc in web/.nvmrc, and wherever else the version is set (CI, Dockerfile, hosting), then run the tests.',
    );
    const [engines] = find('eol/nodejs', 'web/package.json');
    expect(engines.title).toBe('Node.js 16 reached its end of life on 2023-09-11');
    expect(engines.fix).toMatch(/^Allow Node\.js 22 .*: widen engines\.node in web\/package\.json \("16\.x"\)/);
    // a build stage: one step lower; the image that ships: high
    expect(find('eol/nodejs', 'web/Dockerfile')[0]).toMatchObject({ severity: 'medium', area: 'image' });
    expect(find('eol/debian', 'web/Dockerfile')[0]).toMatchObject({
      severity: 'medium',
      title: 'Debian 11 (Bullseye) reached its end of life on 2026-08-31',
    });
    expect(find('eol/nginx', 'web/Dockerfile')[0]).toMatchObject({ severity: 'high', area: 'image' });
    // frameworks: the package, the version to move to
    const [laravel] = find('eol/laravel', 'api/composer.json');
    expect(laravel).toMatchObject({
      severity: 'high',
      area: 'prod-dependency',
      location: 'api/composer.json:4',
      package: { name: 'laravel/framework', version: '8.83.27', ecosystem: 'packagist', fixedIn: '13.45.0' },
    });
    // Laravel 12 ends within 90 days: not a target
    expect(laravel.fix).toBe(
      "Upgrade laravel/framework to Laravel 13 (until 2028-03-17): a major upgrade, so follow Laravel's upgrade guide one release at a time, then run the tests.",
    );
    // require.php and config.platform.php: one finding for PHP 7.4 in composer.json, both named
    const php = find('eol/php', 'api/composer.json');
    expect(php).toHaveLength(1);
    expect(php[0].details).toMatch(/config\.platform\.php · require\.php "\^7\.4" allows only/);
  });

  it('stable IDs: product, release line and file', () => {
    expect(find('eol/nodejs', 'web/.nvmrc')[0].id).toBe(findings.find((f) => f.location === 'web/.nvmrc:1')!.id);
    const again = fromEol(
      evaluatePins(
        collectPins(projects, Object.keys(repo), (f) => repo[f], catalogue),
        catalogue,
        TODAY,
      ),
    );
    expect(again.map((f) => f.id)).toEqual(findings.map((f) => f.id));
    expect(new Set(findings.map((f) => f.id)).size).toBe(13);
  });

  it('within 90 days of the end: low; a dev dependency one step lower; supported: nothing', () => {
    const near = evaluatePins(
      [
        { product: 'php', version: '8.2.20', file: 'a/composer.json', what: 'config.platform.php', kind: 'runtime', secondary: false },
        {
          product: 'drupal',
          version: '11.3.4',
          file: 'b/composer.json',
          what: 'drupal/core-recommended',
          kind: 'framework',
          secondary: true,
        },
        { product: 'php', version: '8.4.1', file: 'c/composer.json', what: 'config.platform.php', kind: 'runtime', secondary: false },
      ],
      catalogue,
      TODAY,
    );
    expect(fromEol(near).map((f) => [f.rule, f.severity, f.title])).toEqual([
      ['eol/php', 'low', 'PHP 8.2 reaches its end of life on 2026-12-31'],
      ['eol/drupal', 'note', 'Drupal 11.3 reaches its end of life on 2026-12-09'],
    ]);
  });
});

describe('workspace packages', () => {
  const json = (v: unknown) => JSON.stringify(v, null, 2);
  const read = (files: Record<string, string>) => (f: string) => files[f];
  const frameworks = (pins: Pin[]) =>
    pins.filter((p) => p.kind === 'framework').map((p) => `${p.product} ${p.version} ${p.file}:${p.line}`);

  it("which folders: the patterns of package.json's workspaces or pnpm-workspace.yaml, less the ! ones", () => {
    const files = [
      'package.json',
      'apps/web/package.json',
      'apps/docs/package.json',
      'packages/ui/package.json',
      'packages/legacy/package.json',
      'tools/deep/cli/package.json',
      'examples/demo/package.json',
    ];
    const npm = { 'package.json': json({ workspaces: ['apps/*', './packages/*', 'tools/**', '!packages/legacy'] }) };
    expect(nodeWorkspaces('.', files, read(npm))).toEqual(['apps/docs', 'apps/web', 'packages/ui', 'tools/deep/cli']);
    // yarn's object form
    const yarn = { 'package.json': json({ workspaces: { packages: ['apps/web'] } }) };
    expect(nodeWorkspaces('.', files, read(yarn))).toEqual(['apps/web']);
    const pnpm = {
      'package.json': json({ name: 'root' }),
      'pnpm-workspace.yaml': 'packages:\n  - \'apps/*\'   # the apps\n  - "!apps/docs"\ncatalog:\n  next: ^16.0.0\n',
    };
    expect(nodeWorkspaces('.', files, read(pnpm))).toEqual(['apps/web']);
    // a project in a folder: patterns relative to it, folders repository-relative
    const nested = { 'site/package.json': json({ workspaces: ['apps/*'] }) };
    expect(nodeWorkspaces('site', ['site/package.json', 'site/apps/web/package.json', 'apps/web/package.json'], read(nested))).toEqual([
      'site/apps/web',
    ]);
    expect(nodeWorkspaces('.', files, read({ 'package.json': json({ name: 'single' }) }))).toEqual([]);
  });

  it('npm: each package.json read, at the version installed under its folder, else the hoisted one', () => {
    const repo = {
      'package.json': json({ workspaces: ['src/web', 'src/packages/*'], devDependencies: { typescript: '5.9.0' } }),
      'package-lock.json': json({
        packages: {
          '': {},
          'node_modules/next': { version: '13.5.6' },
          'src/packages/ui/node_modules/next': { version: '12.3.4' },
        },
      }),
      'src/web/package.json': json({ name: 'web', engines: { node: '16.x' }, dependencies: { next: '^13.5.0' } }),
      'src/packages/ui/package.json': json({ name: 'ui', devDependencies: { next: '^12.3.0' } }),
    };
    const pins = collectPins([{ type: 'node', path: '.' }], Object.keys(repo), read(repo), catalogue);
    expect(frameworks(pins)).toEqual(['nextjs 12.3.4 src/packages/ui/package.json:4', 'nextjs 13.5.6 src/web/package.json:7']);
    expect(pins.find((p) => p.what === 'engines.node')?.file).toBe('src/web/package.json');
    const found = fromEol(evaluatePins(pins, catalogue, TODAY));
    expect(found.map((f) => [f.rule, f.location, f.area])).toEqual([
      ['eol/nextjs', 'src/packages/ui/package.json:4', 'dev-dependency'],
      ['eol/nodejs', 'src/web/package.json:4', 'prod-dependency'],
      ['eol/nextjs', 'src/web/package.json:7', 'prod-dependency'],
    ]);
  });

  it("pnpm: each workspace package's importer", () => {
    const repo = {
      'package.json': json({ name: 'root' }),
      'pnpm-workspace.yaml': 'packages:\n  - apps/*\n',
      'pnpm-lock.yaml': [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    devDependencies:',
        '      turbo:',
        '        specifier: ^2.0.0',
        '        version: 2.5.0',
        '  apps/web:',
        '    dependencies:',
        '      next:',
        '        specifier: ^13.5.0',
        '        version: 13.5.6(react@18.2.0)',
        'packages:',
      ].join('\n'),
      'apps/web/package.json': json({ name: 'web', dependencies: { next: '^13.5.0' } }),
    };
    expect([...pnpmDirectVersions(repo['pnpm-lock.yaml'], 'apps/web')]).toEqual([['next', '13.5.6']]);
    expect([...pnpmDirectVersions(repo['pnpm-lock.yaml'], 'apps/none')]).toEqual([]);
    const pins = collectPins([{ type: 'node', path: '.' }], Object.keys(repo), read(repo), catalogue);
    expect(frameworks(pins)).toEqual(['nextjs 13.5.6 apps/web/package.json:4']);
  });
});

describe('WordPress core', () => {
  const wp: Record<string, string> = {
    'site/wp-includes/version.php': "<?php\n/**\n * The WordPress version string.\n */\n$wp_version = '6.8.2';\n",
    'old/wp-includes/version.php': "<?php\n$wp_version = '4.6.1';\n",
    'current/wp-includes/version.php': "<?php\n$wp_version = '7.1.5';\n",
    'bedrock/composer.json': JSON.stringify({ require: { 'roots/wordpress': '^6.4' } }, null, 2),
    'bedrock/composer.lock': JSON.stringify({ packages: [{ name: 'roots/wordpress', version: '6.4.3' }] }),
    'docker/Dockerfile': 'FROM wordpress:6.4-apache\n',
  };
  const wpProjects: ProjectSpec[] = [
    { type: 'wordpress', path: 'site' },
    { type: 'wordpress', path: 'old' },
    { type: 'wordpress', path: 'current' },
    { type: 'php', path: 'bedrock' },
  ];
  const wpPins = collectPins(wpProjects, Object.keys(wp), (f) => wp[f], catalogue);
  const wpFindings = fromEol(evaluatePins(wpPins, catalogue, TODAY));

  it("a wordpress project's wp-includes/version.php is a pin, as Composer's roots/wordpress and an image's tag are", () => {
    expect(wpPins.map((p) => `${p.product} ${p.version} ${p.file}:${p.line ?? ''} ${p.what} ${p.kind}`)).toEqual([
      'wordpress 6.8.2 site/wp-includes/version.php:5 WordPress core framework',
      'wordpress 4.6.1 old/wp-includes/version.php:2 WordPress core framework',
      'wordpress 7.1.5 current/wp-includes/version.php:2 WordPress core framework',
      'wordpress 6.4.3 bedrock/composer.json:3 roots/wordpress framework',
      'wordpress 6.4 docker/Dockerfile:1 FROM wordpress:6.4-apache image',
    ]);
    expect(wpPins[0].package).toEqual({ name: 'wordpress', version: '6.8.2', ecosystem: 'wordpress', purl: 'pkg:generic/wordpress@6.8.2' });
  });

  it("behind its line's latest release: a finding of its own; a line past its end of life: the usual one; an image's tag: none", () => {
    expect(wpFindings.map((f) => `${f.id} ${f.severity} ${f.rule} ${f.location} · ${f.title}`)).toEqual([
      'eol-ed39e309 medium eol/wordpress/behind site/wp-includes/version.php:5 · WordPress 6.8.2 is behind 6.8.13, the latest 6.8 release',
      'eol-8b7b40a2 high eol/wordpress old/wp-includes/version.php:2 · WordPress 4.6 reached its end of life on 2025-07-31',
      'eol-dd089b5f medium eol/wordpress/behind bedrock/composer.json:3 · WordPress 6.4.3 is behind 6.4.15, the latest 6.4 release',
    ]);
    const [behind, , composer] = wpFindings;
    expect(behind).toMatchObject({
      area: 'prod-dependency',
      package: { name: 'wordpress', version: '6.8.2', fixedIn: '6.8.13', purl: 'pkg:generic/wordpress@6.8.2' },
      cwe: ['CWE-1395'],
      fix: "Update to WordPress 6.8.13 (wp core update --minor, or Dashboard → Updates, and commit it: WordPress doesn't update itself in a git checkout) and check the site; later, plan the move to WordPress 7.1, the newest release.",
      details: "WordPress core 6.8.2; WordPress delivers each line's security fixes only as that line's next release · wordpress site",
    });
    expect(composer.fix).toMatch(
      /^Update to WordPress 6\.4\.15 \(composer update roots\/wordpress, with its version constraint allowing it\)/,
    );
  });
});
