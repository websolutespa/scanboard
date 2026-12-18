/**
 * scanboard.json (src/config.mts): defaults for a Next.js + pnpm + Docker project, every setting checked, an
 * unknown key reported (a typo must not silently fall back to a default), env files and image names derived safely.
 */
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { codeqlLanguages } from '../src/codeql-languages.mjs';
import {
  DATA_DIR_ENV,
  DEFAULTS,
  defaultImageName,
  defaultsFor,
  hasWorkflows,
  detectProjects,
  envFilesOf,
  findRoot,
  globToRegex,
  legacyImageName,
  loadProject,
  normalizePath,
  parseConfig,
  SCANBOARD_VERSION,
  schemaAdvice,
  semgrepToken,
  tmpDataDir,
} from '../src/config.mjs';

describe('scanboard.json', () => {
  it('nothing set: the defaults', () => {
    expect(parseConfig({})).toEqual(DEFAULTS);
    expect(DEFAULTS.checks).toEqual(['audit', 'eol', 'image', 'secrets', 'iac', 'semgrep', 'codeql', 'sonarqube']);
    expect(DEFAULTS.imageScanners).toEqual(['scout', 'trivy']);
  });

  it('scout and trivy, the checks before 0.10.0: said to be "image" now, not "unknown"', () => {
    expect(() => parseConfig({ checks: ['audit', 'trivy'] })).toThrow(
      /"checks": "trivy" is now "image", which runs Docker Scout and Trivy/,
    );
    expect(() => parseConfig({ checks: ['scout', 'trivy'] })).toThrow(/"scout" and "trivy" are now "image"/);
  });

  it('imageScanners: one of them, in the standard order; anything else is a problem', () => {
    expect(parseConfig({ imageScanners: ['trivy'] }).imageScanners).toEqual(['trivy']);
    // the licence policy: SPDX patterns denied, packages accepted with why
    expect(
      parseConfig({ licences: { deny: [' GPL-* ', 'AGPL-*'], packages: { '@acme/*': 'our own packages, proprietary' } } }).licences,
    ).toEqual({
      deny: ['GPL-*', 'AGPL-*'],
      packages: { '@acme/*': 'our own packages, proprietary' },
    });
    expect(parseConfig({ licences: { deny: ['GPL-*'] } }).licences).toEqual({ deny: ['GPL-*'], packages: {} });
    expect(parseConfig({}).licences).toBeUndefined();
    for (const [licences, problem] of [
      [['GPL-*'], /"licences" must be an object/],
      [{ deny: [] }, /"licences.deny" must list SPDX licence identifiers/],
      [{ deny: ['GPL 3'] }, /"licences.deny" must list SPDX licence identifiers/],
      [{ deny: ['GPL-*'], packages: { x: 'ok' } }, /"licences.packages" must map package names .* to why each is accepted/],
      [{ deny: ['GPL-*'], allow: ['MIT'] }, /unknown setting "licences.allow"/],
    ] as const)
      expect(() => parseConfig({ licences })).toThrow(problem);
    // Dependency-Track: the API server's URL (no trailing slash kept), tags, a parent; the key never here
    expect(
      parseConfig({ dependencyTrack: { url: 'https://dtrack.example.test/', tags: [' client-acme '], parent: 'Acme' } }).dependencyTrack,
    ).toEqual({
      url: 'https://dtrack.example.test',
      tags: ['client-acme'],
      parent: 'Acme',
    });
    expect(parseConfig({ dependencyTrack: { url: 'http://dtrack:8081' } }).dependencyTrack).toEqual({
      url: 'http://dtrack:8081',
      tags: [],
    });
    expect(parseConfig({}).dependencyTrack).toBeUndefined();
    for (const [dependencyTrack, problem] of [
      ['https://x', /"dependencyTrack" must be an object/],
      [{ url: 'dtrack.example.test' }, /"dependencyTrack.url" must be the API server's URL/],
      [{ url: 'https://admin:pw@dtrack.example.test' }, /no credentials in it/],
      [{ url: 'https://d.test', tags: ['a,b'] }, /"dependencyTrack.tags" must be a list of tags \(no commas\)/],
      [{ url: 'https://d.test', parent: ' ' }, /"dependencyTrack.parent" must be the name of a project/],
      [{ url: 'https://d.test', apiKey: 'odt_x' }, /unknown setting "dependencyTrack.apiKey"/],
    ] as const)
      expect(() => parseConfig({ dependencyTrack })).toThrow(problem);
    expect(parseConfig({ imageScanners: ['trivy', 'scout'] }).imageScanners).toEqual(['scout', 'trivy']);
    for (const bad of [[], ['grype'], 'trivy'])
      expect(() => parseConfig({ imageScanners: bad })).toThrow(/"imageScanners" must list some of scout, trivy/);
  });

  it('a full config: each setting taken, checks kept in the standard order', () => {
    const c = parseConfig({
      $schema: './node_modules/@websolutespa/scanboard/scanboard.schema.json',
      dataDir: '.data\\',
      checks: ['codeql', 'audit'],
      image: {
        name: 'web:local',
        context: 'apps/web',
        dockerfile: 'apps/web/Dockerfile',
        buildArgs: ['--secret', 'id=npm_token,env=NPM_TOKEN'],
      },
      areas: { app: ['src/'], tests: ['spec\\'] },
      envFiles: ['.env', '.env.docker'],
      gitleaks: { allowlists: [{ description: 'downloaded datasets', paths: ['^\\.data[\\\\/]datasets[\\\\/]'] }] },
      semgrep: { configs: ['p/javascript'] },
      codeql: { pathsIgnore: ['node_modules'], packCheckDays: 7, quality: false },
      sonarqube: { exclusions: [' test\\fixtures/** ', 'vendor/**'], keepServer: true, coverage: ['web\\coverage\\lcov.info'] },
    });
    expect(c.dataDir).toBe('.data');
    expect(c.checks).toEqual(['audit', 'codeql']);
    expect(c.image).toEqual([
      {
        name: 'web:local',
        context: 'apps/web',
        dockerfile: 'apps/web/Dockerfile',
        buildArgs: ['--secret', 'id=npm_token,env=NPM_TOKEN'],
      },
    ]);
    expect(c.areas).toEqual({ app: ['src/'], scripts: DEFAULTS.areas.scripts, tests: ['spec/'] });
    expect(c.gitleaks.allowlists).toHaveLength(1);
    expect(c.semgrep.configs).toEqual(['p/javascript']);
    expect(c.codeql).toEqual({ pathsIgnore: ['node_modules'], packCheckDays: 7, quality: false });
    expect(parseConfig({}).codeql.quality).toBe(true);
    expect(c.sonarqube).toEqual({ exclusions: ['test/fixtures/**', 'vendor/**'], keepServer: true, coverage: ['web/coverage/lcov.info'] });
    expect(parseConfig({}).sonarqube).toEqual({ exclusions: [], keepServer: false, coverage: ['coverage/lcov.info'] });
  });

  it('every problem reported at once, typos included', () => {
    expect(() =>
      parseConfig({
        dataDirr: 'x',
        dataDir: '../outside',
        checks: ['audit', 'grype'],
        image: { tag: 'x' },
        semgrep: { configs: ['--config=/etc/passwd'] },
        codeql: { packCheckDays: 0, quality: 'yes' },
        sonarqube: { exclusions: ['a/**,b/**'], keepServer: 'yes', server: 'x', coverage: ['../lcov.info'] },
        gitleaks: { allowlists: [{ description: 'bad', paths: ['('] }] },
      }),
    ).toThrow(
      /unknown setting "dataDirr".*"dataDir" must be a folder inside the project.*"checks" must list.*unknown setting "image.tag".*not a regular expression: \(.*"semgrep.configs" must list registry rulesets.*"codeql.packCheckDays".*"codeql.quality" must be true or false.*unknown setting "sonarqube.server".*"sonarqube.exclusions" must be a list of globs \(no commas\).*"sonarqube.keepServer" must be true or false.*"sonarqube.coverage" must be a list of paths in the project/,
    );
    expect(() => parseConfig([])).toThrow(/must be a JSON object/);
    expect(() => parseConfig({ sonarqube: [] })).toThrow(/^scanboard\.json: "sonarqube" must be an object$/);
    for (const exclusions of ['x/**', [''], ['  '], [1]])
      expect(() => parseConfig({ sonarqube: { exclusions } })).toThrow(/"sonarqube\.exclusions" must be a list of globs/);
  });

  it('image: one (an object, its name optional) or several (a list, each named once)', () => {
    expect(parseConfig({ image: { context: 'web' } }).image).toEqual([{ context: 'web', buildArgs: [] }]);
    expect(
      parseConfig({
        image: [
          { name: 'web:1', dockerfile: 'web/Dockerfile' },
          { name: 'worker:1', context: 'worker' },
        ],
      }).image,
    ).toEqual([
      { name: 'web:1', context: '.', dockerfile: 'web/Dockerfile', buildArgs: [] },
      { name: 'worker:1', context: 'worker', buildArgs: [] },
    ]);
    expect(() =>
      parseConfig({ image: [{ name: 'web:1' }, { context: 'worker', tag: 'x' }, 'api', { name: 'web:1', buildArgs: 'x' }] }),
    ).toThrow(
      /unknown setting "image\[1\]\.tag".*"image\[1\]\.name" is needed: in a list, each image has its own name.*"image\[2\]" must be an object.*"image\[3\]\.buildArgs" must be a list of strings.*"image" names web:1 twice/,
    );
    expect(() => parseConfig({ image: [] })).toThrow(/"image" must be an image, or a list of images/);
    expect(() => parseConfig({ image: 'web:1' })).toThrow(/"image" must be an object, or a list of them/);
  });

  it('suppressions: kept as written, an entry checked only by the report; not a list of entries, refused', () => {
    const entries = [
      { id: 'codeql-1a2b3c4d', reason: 'reads our own config file, never user input', expires: '2027-03-01' },
      // invalid, but its problem is the report's to list (applySuppressions), not a reason to stop the scan
      { id: 'nope', reason: 'x' },
    ];
    expect(parseConfig({ suppressions: entries }).suppressions).toEqual(entries);
    expect(parseConfig({ suppressions: [] }).suppressions).toEqual([]);
    for (const bad of [{}, 'all', ['codeql-1a2b3c4d'], [null], [[]]])
      expect(() => parseConfig({ suppressions: bad })).toThrow(
        /^scanboard\.json: "suppressions" must be a list of entries \(\{ "id", "reason", "expires" \}\)$/,
      );
  });

  it('escalations: kept as written, an entry checked only by the report; not a list of entries, refused', () => {
    const entries = [
      { id: 'secrets-1a2b3c4d', action: 'rotate the API key', owner: 'ops', since: '2026-12-17' },
      { id: 'nope', action: '' },
    ];
    expect(parseConfig({ escalations: entries }).escalations).toEqual(entries);
    expect(parseConfig({}).escalations).toEqual([]);
    for (const bad of [{}, 'all', ['secrets-1a2b3c4d'], [null]])
      expect(() => parseConfig({ escalations: bad })).toThrow(
        /^scanboard\.json: "escalations" must be a list of entries \(\{ "id", "action", "owner", "since" \}\)$/,
      );
  });

  it('the schema: every setting parseConfig knows, suppressions and escalations included', () => {
    const schema = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'scanboard.schema.json'), 'utf8')) as {
      title: string;
      properties: Record<string, { items?: { required?: string[] } }>;
    };
    expect(schema.title).toBe('scanboard.json');
    expect(Object.keys(schema.properties).sort()).toEqual(
      ['$schema', ...Object.keys(DEFAULTS), 'envFiles', 'projects', 'dependencyTrack', 'licences'].sort(),
    );
    expect(schema.properties.suppressions.items?.required).toEqual(['id', 'reason']);
    expect(schema.properties.escalations.items?.required).toEqual(['id', 'action', 'since']);
  });

  it('env files: every .env* in the root but examples, unless configured', () => {
    const names = [
      '.env',
      '.env.local',
      '.env.production.local',
      '.env.docker',
      '.env.example',
      '.env.sample',
      '.envrc',
      'env.ts',
      '.env.template',
    ];
    expect(envFilesOf(names)).toEqual(['.env', '.env.docker', '.env.local', '.env.production.local']);
    expect(envFilesOf(names, ['.env.custom'])).toEqual(['.env.custom']);
  });

  it('image name from the folder: lowercase, only what Docker accepts', () => {
    expect(defaultImageName('/work/My Shop_2026')).toBe('my-shop_2026:latest');
    // a backslash separates folders only on Windows (elsewhere it's a character of the name)
    if (process.platform === 'win32') expect(defaultImageName('C:\\work\\My Shop_2026')).toBe('my-shop_2026:latest');
    expect(defaultImageName('/home/me/ollama-bench')).toBe('ollama-bench:latest');
    expect(defaultImageName('/x/.hidden')).toBe('hidden:latest');
    expect(legacyImageName('/home/me/ollama-bench')).toBe('ollama-bench:local'); // what --build tagged before 0.7
  });

  it('gitleaks allowlists: globs and rules besides regexes; one of paths or files required', () => {
    const c = parseConfig({
      gitleaks: {
        allowlists: [{ description: 'Lexical', files: ['.next/server/chunks/[root-of-the-server]__*'], rules: ['generic-api-key'] }],
      },
    });
    expect(c.gitleaks.allowlists).toEqual([
      { description: 'Lexical', paths: [], files: ['.next/server/chunks/[root-of-the-server]__*'], rules: ['generic-api-key'] },
    ]);
    expect(() => parseConfig({ gitleaks: { allowlists: [{ description: 'nothing', rules: ['x'] }] } })).toThrow(/"files"/);
    expect(() => parseConfig({ gitleaks: { allowlists: [{ description: 'empty', files: [] }] } })).toThrow(/"files"/);
  });

  it('$schema advice: node_modules once installed, unpkg pinned to this version otherwise, a custom one left alone', () => {
    const local = './node_modules/@websolutespa/scanboard/scanboard.schema.json';
    const unpkg = (v: string) => `https://unpkg.com/@websolutespa/scanboard@${v}/scanboard.schema.json`;
    const pinned = unpkg(SCANBOARD_VERSION);
    // as expected
    expect(schemaAdvice(local, local)).toBeUndefined();
    expect(schemaAdvice(pinned, pinned)).toBeUndefined();
    // installed here, still on unpkg (init ran before the dev dependency was added)
    expect(schemaAdvice(unpkg('0.6.0'), local)).toMatch(
      /pinned to 0\.6\.0 on unpkg, but scanboard is installed here: .*node_modules.*follows every update/,
    );
    // not installed: an older pin, or node_modules where there's no package
    expect(schemaAdvice(unpkg('0.6.0'), pinned)).toContain(`pinned to 0.6.0, this scanboard is ${SCANBOARD_VERSION}`);
    expect(schemaAdvice(local, pinned)).toMatch(/isn't installed here: "\$schema": "https:\/\/unpkg/);
    // none at all
    expect(schemaAdvice(undefined, local)).toMatch(/no "\$schema".*add "\$schema": ".\/node_modules/);
    // the project's own choice (scanboard's repository points at its working copy)
    expect(schemaAdvice('./scanboard.schema.json', local)).toBeUndefined();
    expect(schemaAdvice(42, local)).toBeUndefined();
  });

  it('allowlist globs: literal but for * and **, from any folder, the tree and inside the image', () => {
    const matches = (glob: string, path: string) => new RegExp(globToRegex(glob)).test(path);
    const chunks = '.next/server/chunks/[root-of-the-server]__*';
    expect(matches(chunks, '.next/server/chunks/[root-of-the-server]__0j-4u..._.js')).toBe(true);
    expect(matches(chunks, '.next\\server\\chunks\\[root-of-the-server]__0j-4u..._.js')).toBe(true); // Windows
    expect(matches(chunks, '.next/standalone/.next/server/chunks/[root-of-the-server]__01_y9e_._.js')).toBe(true);
    expect(matches(chunks, '.scanboard/gitleaks/image.tar!app/.next/server/chunks/[root-of-the-server]__05h43bv._.js')).toBe(true);
    expect(matches(chunks, '.next/server/chunks/r__0j.js')).toBe(false); // [ ] are not a character class
    expect(matches(chunks, '.next/server/chunks/[root-of-the-server]__x/deeper.js')).toBe(true); // a folder: all of it
    expect(matches(chunks, 'my.next/server/chunks/[root-of-the-server]__x.js')).toBe(false); // whole names only
    expect(matches('*.min.js', 'public/vendor/a.min.js')).toBe(true);
    expect(matches('*.min.js', 'public/vendor/a.min.jsx')).toBe(false);
    expect(matches('docs/**/*.md', 'docs/a/b/c.md')).toBe(true);
    expect(matches('docs/**/*.md', 'docs/c.md')).toBe(true);
    expect(matches('docs/*.md', 'docs/a/c.md')).toBe(false); // * stays within a name
    expect(matches('**/fixtures/', 'test/fixtures/keys.pem')).toBe(true);
  });
});

describe('projects', () => {
  it('"projects" in the file: each checked, paths normalized; absolute or outside paths refused', () => {
    expect(
      parseConfig({
        projects: [
          { type: 'node', path: './web/' },
          { type: 'dotnet', path: 'api\\Api.slnx' },
        ],
      }).projects,
    ).toEqual([
      { type: 'node', path: 'web' },
      { type: 'dotnet', path: 'api/Api.slnx' },
    ]);
    expect(parseConfig({ projects: [{ type: 'python', path: '.' }] }).projects).toEqual([{ type: 'python', path: '.' }]);
    for (const bad of [
      [{ type: 'ruby', path: '.' }],
      [{ type: 'node', path: '../other' }],
      [{ type: 'node', path: '/abs' }],
      [{ type: 'node', path: 'C:\\abs' }],
      [{ type: 'node', path: '' }],
      [{ type: 'node', path: '.', name: 'x' }],
      { type: 'node', path: '.' },
    ])
      expect(() => parseConfig({ projects: bad })).toThrow(/"projects" must be a list/);
    expect(parseConfig({}).projects).toBeUndefined(); // detected at each run
  });

  it('paths normalized: forward slashes, no ./ or trailing slash, . for the root', () => {
    expect(['./', '.', '', 'web/', './web', 'a\\b\\', 'a/./b'].map(normalizePath)).toEqual(['.', '.', '.', 'web', 'web', 'a/b', 'a/b']);
  });

  it('detection: node and python by their files, a nested one part of the outer one; dotnet solutions and loose projects', () => {
    const files = [
      'package.json',
      'pnpm-lock.yaml',
      'packages/ui/package.json', // a workspace package: part of the root project
      'worker/pyproject.toml',
      'worker/uv.lock',
      'worker/sub/requirements.txt', // inside the worker project
      'tools/requirements/dev.txt', // a requirements/ folder: tools is a python project
      'api/Shop.slnx',
      'api/Shop.Api/Shop.Api.csproj', // covered by the solution above it
      'legacy/Old.csproj', // no solution: a project of its own
      'src/index.ts',
      'test/fixtures/python-uv/pyproject.toml.fixture', // stored under another name: not a project
    ];
    expect(detectProjects(files)).toEqual([
      { type: 'node', path: '.' },
      { type: 'dotnet', path: 'api/Shop.slnx' },
      { type: 'dotnet', path: 'legacy/Old.csproj' },
      { type: 'python', path: 'tools' },
      { type: 'python', path: 'worker' },
    ]);
    expect(detectProjects(['web\\package.json', 'admin/package.json'])).toEqual([
      { type: 'node', path: 'admin' },
      { type: 'node', path: 'web' },
    ]);
    expect(detectProjects([])).toEqual([]);
  });

  it('detection: php by composer.json; a Laravel app is node and php in one folder; a path repository is part of it', () => {
    expect(
      detectProjects([
        'composer.json',
        'composer.lock',
        'package.json', // Laravel's Vite front end
        'package-lock.json',
        'packages/billing/composer.json', // a path repository: part of the app
        'test/fixtures/php-composer/composer.json.fixture',
      ]),
    ).toEqual([
      { type: 'node', path: '.' },
      { type: 'php', path: '.' },
    ]);
    // no composer.json at the root: each plugin or theme with its own is a project (and the site is a wordpress one)
    expect(detectProjects(['wp-content/plugins/shop/composer.json', 'wp-content/themes/acme/composer.json'])).toEqual([
      { type: 'wordpress', path: '.' },
      { type: 'php', path: 'wp-content/plugins/shop' },
      { type: 'php', path: 'wp-content/themes/acme' },
    ]);
  });

  it('detection: wordpress by wp-includes/version.php, or by plugins or themes in wp-content/; the outermost site', () => {
    expect(
      detectProjects([
        'public/index.php',
        'public/wp-includes/version.php',
        'public/wp-content/plugins/akismet/akismet.php',
        'public/wp-content/themes/acme/package.json', // a theme's build: a node project of its own
        'public/wp-content/themes/acme/style.css',
        'public/wp-content/plugins/demo/tests/site/wp-includes/version.php', // inside the site: part of it
      ]),
    ).toEqual([
      { type: 'wordpress', path: 'public' },
      { type: 'node', path: 'public/wp-content/themes/acme' },
    ]);
    // core alone (plugins git-ignored), or wp-content alone (core installed elsewhere): still a site
    expect(detectProjects(['wp-includes/version.php', 'wp-config-sample.php'])).toEqual([{ type: 'wordpress', path: '.' }]);
    expect(detectProjects(['www/wp-content/mu-plugins/loader.php'])).toEqual([{ type: 'wordpress', path: 'www' }]);
    // core's bundled libraries (sodium_compat's composer.json) are no project of their own; a plugin's are
    expect(
      detectProjects([
        'wp-includes/version.php',
        'wp-includes/sodium_compat/composer.json',
        'wp-admin/js/package.json',
        'wp-content/plugins/shop/composer.json',
      ]),
    ).toEqual([
      { type: 'wordpress', path: '.' },
      { type: 'php', path: 'wp-content/plugins/shop' },
    ]);
    // wp-content with nothing WordPress loads in it, a WordPress in Composer (Bedrock's web/app): not one
    expect(detectProjects(['wp-content/uploads/2026/12/logo.png', 'web/app/plugins/akismet/akismet.php'])).toEqual([]);
  });

  it('defaults for a node project at the root (or none detected) are exactly 0.2.0 DEFAULTS', () => {
    for (const projects of [[{ type: 'node' as const, path: '.' }], []]) {
      const d = defaultsFor(projects);
      expect(d.areas).toEqual(DEFAULTS.areas);
      expect(d.pathsIgnore).toEqual(DEFAULTS.codeql.pathsIgnore);
      expect(d.semgrepConfigs).toEqual(DEFAULTS.semgrep.configs);
      expect(d.coverage).toEqual(['coverage/lcov.info']);
    }
  });

  it('defaults for other projects: under their folder; python and dotnet add their rulesets and skipped paths', () => {
    const d = defaultsFor([
      { type: 'node', path: 'web' },
      { type: 'python', path: 'worker' },
      { type: 'dotnet', path: 'api/Shop.slnx' },
    ]);
    expect(d.areas.app).toContain('web/src/');
    expect(d.areas.app).toEqual(expect.arrayContaining(['worker/', 'api/']));
    expect(d.areas.tests).toEqual(expect.arrayContaining(['web/test/', 'worker/tests/']));
    expect(d.pathsIgnore).toEqual([
      'web/node_modules',
      'web/.next',
      'worker/.venv',
      'worker/venv',
      'worker/**/__pycache__',
      'api/**/bin',
      'api/**/obj',
    ]);
    expect(d.semgrepConfigs).toEqual([...DEFAULTS.semgrep.configs, 'p/python', 'p/csharp']);
    // the coverage SonarQube imports: each project's, whatever its language
    expect(d.coverage).toEqual(['web/coverage/lcov.info', 'worker/coverage/lcov.info', 'api/coverage/lcov.info']);
    expect(
      defaultsFor([
        { type: 'python', path: '.' },
        { type: 'dotnet', path: 'Shop.sln' },
      ]).coverage,
    ).toEqual(['coverage/lcov.info']);
    // at the root, python's code has no fixed folder: "./" takes what nothing else matched
    expect(defaultsFor([{ type: 'python', path: '.' }]).areas.app).toEqual(['./']);
  });

  it('defaults for wordpress: wp-content is the app; core, the uploads and node_modules skipped; p/php added', () => {
    const d = defaultsFor([{ type: 'wordpress', path: 'public' }]);
    expect(d.areas).toEqual({ app: ['public/wp-content/'], scripts: [], tests: [] });
    expect(d.pathsIgnore).toEqual(['public/wp-admin', 'public/wp-includes', 'public/wp-content/uploads', 'public/**/node_modules']);
    expect(d.semgrepConfigs).toEqual([...DEFAULTS.semgrep.configs, 'p/php']);
    // with a php project in the same folder (a theme's composer.json at the root): one p/php, both apps
    const both = defaultsFor([
      { type: 'php', path: '.' },
      { type: 'wordpress', path: '.' },
    ]);
    expect(both.areas.app).toEqual(['./', 'wp-content/']);
    expect(both.semgrepConfigs).toEqual([...DEFAULTS.semgrep.configs, 'p/php']);
  });

  it('defaults for php: the whole folder is the app, tests/ the tests, vendor/ skipped, p/php added', () => {
    const laravel = defaultsFor([
      { type: 'node', path: '.' },
      { type: 'php', path: '.' },
    ]);
    expect(laravel.areas.app).toEqual([...DEFAULTS.areas.app, './']);
    expect(laravel.areas.tests).toEqual(expect.arrayContaining(['tests/', 'test/']));
    expect(laravel.pathsIgnore).toEqual([...DEFAULTS.codeql.pathsIgnore, 'vendor']);
    expect(laravel.semgrepConfigs).toEqual([...DEFAULTS.semgrep.configs, 'p/php']);
    const nested = defaultsFor([{ type: 'php', path: 'site' }]);
    expect(nested.areas).toEqual({ app: ['site/'], scripts: ['site/scripts/'], tests: ['site/tests/', 'site/test/'] });
    expect(nested.pathsIgnore).toEqual(['site/vendor']);
  });
});

describe('CodeQL languages', () => {
  it('node projects: JavaScript; python: Python; no project detected: JavaScript, as 0.2.0; dotnet: C#', () => {
    expect(
      codeqlLanguages([
        { type: 'node', path: '.' },
        { type: 'node', path: 'admin' },
      ]),
    ).toEqual(['javascript']);
    expect(codeqlLanguages([])).toEqual(['javascript']);
    expect(codeqlLanguages([{ type: 'python', path: '.' }])).toEqual(['python']);
    // no PHP in CodeQL: the check says so (run.mts); a WordPress site's themes and plugins have their scripts
    expect(codeqlLanguages([{ type: 'php', path: '.' }])).toEqual([]);
    expect(codeqlLanguages([{ type: 'wordpress', path: '.' }])).toEqual(['javascript']);
    expect(
      codeqlLanguages([
        { type: 'python', path: 'worker' },
        { type: 'node', path: 'web' },
      ]),
    ).toEqual(['javascript', 'python']);
    expect(codeqlLanguages([{ type: 'dotnet', path: 'Api.slnx' }])).toEqual(['csharp']);
  });

  it('a repository with GitHub Actions workflows: "actions" too, last; alone for php projects', () => {
    expect(codeqlLanguages([{ type: 'node', path: '.' }], true)).toEqual(['javascript', 'actions']);
    expect(codeqlLanguages([], true)).toEqual(['javascript', 'actions']);
    expect(
      codeqlLanguages(
        [
          { type: 'dotnet', path: 'Api.slnx' },
          { type: 'python', path: 'worker' },
        ],
        true,
      ),
    ).toEqual(['python', 'csharp', 'actions']);
    expect(codeqlLanguages([{ type: 'php', path: '.' }], true)).toEqual(['actions']);
    expect(codeqlLanguages([{ type: 'node', path: '.' }], false)).toEqual(['javascript']);
  });
});

describe('GitHub Actions workflows', () => {
  const repo = (files: string[]) => {
    const root = mkdtempSync(join(tmpdir(), 'scanboard-workflows-'));
    for (const f of files) {
      mkdirSync(join(root, f, '..'), { recursive: true });
      writeFileSync(join(root, f), f.endsWith('.json') ? '{}' : 'on: push\n');
    }
    return root;
  };

  it('a .yml or .yaml file in .github/workflows; not the folder alone, nor other files in it or in .github', () => {
    const cases: [string[], boolean][] = [
      [['.github/workflows/ci.yml'], true],
      [['.github/workflows/Release.YAML'], true],
      [['.github/workflows/README.md'], false],
      [['.github/dependabot.yml'], false],
      [['workflows/ci.yml'], false],
      [[], false],
    ];
    for (const [files, expected] of cases) {
      const root = repo(files);
      try {
        expect(hasWorkflows(root), files.join()).toBe(expected);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  it("with some: Semgrep's ruleset for them among the defaults, last; not over semgrep.configs from the file", () => {
    expect(defaultsFor([], [], true).semgrepConfigs).toEqual([...DEFAULTS.semgrep.configs, 'p/github-actions']);
    expect(defaultsFor([{ type: 'python', path: '.' }], [], true).semgrepConfigs).toEqual([
      ...DEFAULTS.semgrep.configs,
      'p/python',
      'p/github-actions',
    ]);
    expect(defaultsFor([{ type: 'node', path: '.' }], [], false).semgrepConfigs).toEqual(DEFAULTS.semgrep.configs);

    const before = process.env[DATA_DIR_ENV];
    delete process.env[DATA_DIR_ENV];
    const withSome = repo(['.github/workflows/ci.yml', 'package.json']);
    const without = repo(['package.json']);
    try {
      const p = loadProject(withSome);
      expect(p.workflows).toBe(true);
      expect(p.config.semgrep.configs).toEqual([...DEFAULTS.semgrep.configs, 'p/github-actions']);
      expect(loadProject(without)).toMatchObject({ workflows: false, config: { semgrep: { configs: DEFAULTS.semgrep.configs } } });
      // set in the file: as written
      writeFileSync(join(withSome, 'scanboard.json'), JSON.stringify({ semgrep: { configs: ['p/default'] } }));
      expect(loadProject(withSome).config.semgrep.configs).toEqual(['p/default']);
    } finally {
      if (before !== undefined) process.env[DATA_DIR_ENV] = before;
      rmSync(withSome, { recursive: true, force: true });
      rmSync(without, { recursive: true, force: true });
    }
  });
});

describe('the data folder', () => {
  const project = (env?: (root: string) => string) => {
    const root = mkdtempSync(join(tmpdir(), 'scanboard-data-'));
    const before = process.env[DATA_DIR_ENV];
    if (env) process.env[DATA_DIR_ENV] = env(root);
    else delete process.env[DATA_DIR_ENV];
    try {
      return { root, p: loadProject(root) };
    } finally {
      if (before === undefined) delete process.env[DATA_DIR_ENV];
      else process.env[DATA_DIR_ENV] = before;
      rmSync(root, { recursive: true, force: true });
    }
  };

  it('without --data-dir: dataDir in the project, as before', () => {
    const { root, p } = project();
    expect(p.dirs.data).toBe(join(root, '.scanboard'));
    expect(p.dirs.security).toBe(join(root, '.scanboard', 'security'));
    expect(p.dataInProject).toBe('.scanboard');
  });

  it('--data-dir outside the project: all output there, nothing in the project to skip or ignore', () => {
    const out = join(tmpdir(), 'scanboard-out-elsewhere');
    const { p } = project(() => out);
    expect(p.dirs.data).toBe(out);
    expect(p.dirs.gitleaks).toBe(join(out, 'gitleaks'));
    expect(p.dataInProject).toBeUndefined();
  });

  it('--data-dir inside the project: that folder, skipped and git-ignored like dataDir', () => {
    const { p } = project((root) => join(root, 'build', 'scans'));
    expect(p.dataInProject).toBe('build/scans');
  });

  it("--data-dir can't be the project's folder itself", () => {
    expect(() => project((root) => root)).toThrow(/project's folder itself/);
  });
});

describe('one file: scanboard.json', () => {
  const folder = (files: Record<string, string>) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'scanboard-files-')));
    for (const [f, text] of Object.entries(files)) writeFileSync(join(root, f), text);
    return root;
  };

  it('its suppressions loaded with the settings; none: an empty list', () => {
    const entry = { id: 'semgrep-1a2b3c4d', reason: 'a constant format string in every caller' };
    const root = folder({ 'scanboard.json': JSON.stringify({ dataDir: 'out', suppressions: [entry] }) });
    try {
      expect(loadProject(root).config.suppressions).toEqual([entry]);
      writeFileSync(join(root, 'scanboard.json'), '{}');
      expect(loadProject(root).config.suppressions).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('the root: the nearest folder with scanboard.json', () => {
    const root = folder({});
    try {
      const sub = join(root, 'a', 'b');
      mkdirSync(sub, { recursive: true });
      writeFileSync(join(root, 'a', 'scanboard.json'), '{}');
      expect(findRoot(sub)).toBe(join(root, 'a'));
      writeFileSync(join(sub, 'scanboard.json'), '{}');
      expect(findRoot(sub)).toBe(sub);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('the Semgrep token', () => {
  /** The token of a folder holding these files, the environment's unset. */
  const tokenOf = (files: Record<string, string>) => {
    const root = mkdtempSync(join(tmpdir(), 'scanboard-token-'));
    const saved = process.env.SEMGREP_APP_TOKEN;
    delete process.env.SEMGREP_APP_TOKEN;
    try {
      for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text);
      return semgrepToken(root);
    } finally {
      if (saved !== undefined) process.env.SEMGREP_APP_TOKEN = saved;
      rmSync(root, { recursive: true, force: true });
    }
  };
  const valueOf = (env: string) => tokenOf({ '.env': env })?.value;

  it('as dotenv reads it: export, quotes, a trailing comment', () => {
    expect(valueOf('SEMGREP_APP_TOKEN=tok-1\n')).toBe('tok-1');
    expect(valueOf('export SEMGREP_APP_TOKEN = tok-1 # mine\r\n')).toBe('tok-1');
    expect(valueOf('SEMGREP_APP_TOKEN="tok-1" # mine\n')).toBe('tok-1');
    expect(valueOf("SEMGREP_APP_TOKEN='tok #1'\n")).toBe('tok #1');
    expect(valueOf('SEMGREP_APP_TOKEN=tok#1\n')).toBe('tok#1');
  });

  it('empty is not set, and never the next line', () => {
    expect(valueOf('SEMGREP_APP_TOKEN=\nOTHER=x\n')).toBeUndefined();
    expect(valueOf('SEMGREP_APP_TOKEN=""\n')).toBeUndefined();
    expect(valueOf('SEMGREP_APP_TOKEN= # later\n')).toBeUndefined();
    expect(valueOf('# SEMGREP_APP_TOKEN=tok-1\n')).toBeUndefined();
  });

  it('the environment, else .env.local, else .env', () => {
    expect(tokenOf({ '.env.local': 'SEMGREP_APP_TOKEN=a', '.env': 'SEMGREP_APP_TOKEN=b' })).toEqual({ value: 'a', source: '.env.local' });
    expect(tokenOf({ '.env.local': 'SEMGREP_APP_TOKEN=', '.env': 'SEMGREP_APP_TOKEN=b' })).toEqual({ value: 'b', source: '.env' });
    expect(tokenOf({})).toBeUndefined();
    process.env.SEMGREP_APP_TOKEN = 'env';
    try {
      expect(semgrepToken(tmpdir())).toEqual({ value: 'env', source: 'the environment' });
    } finally {
      delete process.env.SEMGREP_APP_TOKEN;
    }
  });
});

describe('--tmp: the data folder in the temporary folder', () => {
  const withTmp = <T>(tmp: string, f: () => T): T => {
    const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
    Object.assign(process.env, { TEMP: tmp, TMP: tmp, TMPDIR: tmp });
    try {
      return f();
    } finally {
      for (const [k, v] of Object.entries(saved))
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
  };

  const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const suffix = (dir: string) => /-([0-9a-f]{6})$/.exec(dir)?.[1];

  it('<temp>/scanboard/<the project folder name>-<6 hex>, the temporary folder by its real path, the same each time', () => {
    const tmp = realpathSync.native(mkdtempSync(join(tmpdir(), 'scanboard-tmp-')));
    try {
      const dir = withTmp(tmp, () => tmpDataDir(join(tmp, 'src', 'shop')));
      expect(dir).toMatch(new RegExp(`^${escape(join(tmp, 'scanboard', 'shop-'))}[0-9a-f]{6}$`));
      // the same project, written another way: the same folder
      expect(withTmp(tmp, () => tmpDataDir(join(tmp, 'src', 'other', '..', 'shop')))).toBe(dir);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('two projects with the same folder name: a folder each', () => {
    const a = tmpDataDir(join(tmpdir(), 'clients', 'acme', 'web'));
    const b = tmpDataDir(join(tmpdir(), 'clients', 'globex', 'web'));
    expect(basename(a)).toMatch(/^web-[0-9a-f]{6}$/);
    expect(basename(b)).toMatch(/^web-[0-9a-f]{6}$/);
    expect(a).not.toBe(b);
  });

  it('the path without its case on Windows, as its file system; with it elsewhere', () => {
    const upper = join(tmpdir(), 'Clients', 'Web');
    const lower = upper.toLowerCase();
    expect(suffix(tmpDataDir(upper, 'win32'))).toBe(suffix(tmpDataDir(lower, 'win32')));
    expect(suffix(tmpDataDir(upper, 'linux'))).not.toBe(suffix(tmpDataDir(lower, 'linux')));
  });

  it('a temporary folder not there yet: as given; a drive root: "project"', () => {
    const missing = join(tmpdir(), 'scanboard-no-such-folder');
    expect(withTmp(missing, () => tmpDataDir('/srv/api'))).toMatch(
      new RegExp(`^${escape(join(missing, 'scanboard', 'api-'))}[0-9a-f]{6}$`),
    );
    expect(basename(withTmp(missing, () => tmpDataDir(resolve('/'))))).toMatch(/^project-[0-9a-f]{6}$/);
  });
});
