/**
 * A WordPress site from its files: core's version (wp-includes/version.php), and each plugin's, must-use plugin's and
 * theme's from its header (the main PHP file's, the theme's style.css), read as WordPress reads them (get_file_data).
 * Pure: the files git sees and a reader in, the site out. No feed: nothing here says whether a version is vulnerable.
 */

export interface WpExtension {
  kind: 'plugin' | 'mu-plugin' | 'theme';
  /** its folder's name (a single-file plugin's: the file's, without .php): the WordPress directory's slug, if it's there */
  slug: string;
  /** its header's Plugin Name or Theme Name, else the slug */
  name: string;
  /** its header's Version; none when the header has none */
  version?: string;
  /** the file with the header, repository-relative */
  file: string;
  /** the Version header's line */
  line?: number;
}

export interface WpSite {
  /** the folder plugins and themes are in, repository-relative: <site>/wp-content, or the site's own folder */
  content: string;
  /** core's version, from wp-includes/version.php; none when core isn't in the repository */
  core?: { version: string; file: string; line: number };
  /** plugins, must-use plugins, themes: by kind, then slug */
  extensions: WpExtension[];
}

/** WordPress reads a file's headers from its first 8 KiB. */
const HEADER_BYTES = 8192;

const lineOf = (text: string, index: number) => text.slice(0, index).split('\n').length;

/**
 * The value and line of each header asked for, as get_file_data finds it: the first line that is the header's name and
 * a colon, after nothing but `<?php`, blanks and comment marks; the value without a trailing `*\/` or `?>`. A header
 * with no value counts as absent.
 */
export function fileHeaders(text: string, names: string[]): Record<string, { value: string; line: number }> {
  const head = text.slice(0, HEADER_BYTES).replace(/\r\n?/g, '\n');
  const found: Record<string, { value: string; line: number }> = {};
  for (const name of names) {
    const m = new RegExp(`^(?:[ \\t]*<\\?php)?[ \\t/*#@]*${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:(.*)$`, 'mi').exec(head);
    const value = m?.[1].replace(/\s*(?:\*\/|\?>).*/, '').trim();
    if (m && value) found[name] = { value, line: lineOf(head, m.index) };
  }
  return found;
}

/** `$wp_version = '6.8.2';` in wp-includes/version.php: the version and its line. */
export function coreVersion(text: string): { version: string; line: number } | undefined {
  const t = text.replace(/\r\n?/g, '\n');
  const m = /^\$wp_version\s*=\s*(['"])([^'"]+)\1\s*;/m.exec(t);
  return m ? { version: m[2], line: lineOf(t, m.index) } : undefined;
}

const KIND_ORDER: WpExtension['kind'][] = ['plugin', 'mu-plugin', 'theme'];

/**
 * The site in `dir` (repository-relative, `.` for the root): its plugins and themes in <dir>/wp-content, or in `dir`
 * itself when it has no wp-content (a repository of wp-content alone). Plugins: each folder of plugins/ with a PHP
 * file directly in it that has a Plugin Name header (the first such file, the one named as the folder first), and
 * each PHP file directly in plugins/ with one. Must-use plugins: each PHP file directly in mu-plugins/. Themes: each
 * folder of themes/ whose style.css has a Theme Name header. Only what git sees: a git-ignored plugin isn't listed.
 */
export function wordpressSite(dir: string, files: string[], read: (file: string) => string | undefined): WpSite {
  const under = (d: string, name: string) => (d === '.' ? name : `${d}/${name}`);
  const wpContent = under(dir, 'wp-content');
  const content = files.some((f) => f.startsWith(`${wpContent}/`)) ? wpContent : dir;
  const inContent = (sub: string) => {
    const prefix = `${under(content, sub)}/`;
    return files.filter((f) => f.startsWith(prefix)).map((f) => ({ file: f, rest: f.slice(prefix.length).split('/') }));
  };

  const versionFile = under(dir, 'wp-includes/version.php');
  const coreText = files.includes(versionFile) ? read(versionFile) : undefined;
  const coreFound = coreText !== undefined ? coreVersion(coreText) : undefined;

  const extensions: WpExtension[] = [];
  const extension = (kind: WpExtension['kind'], slug: string, file: string, nameHeader: string, required: boolean) => {
    const text = read(file);
    if (text === undefined) return false;
    const h = fileHeaders(text, [nameHeader, 'Version']);
    if (required && !h[nameHeader]) return false;
    extensions.push({
      kind,
      slug,
      name: h[nameHeader]?.value ?? slug,
      ...(h.Version ? { version: h.Version.value, line: h.Version.line } : {}),
      file,
    });
    return true;
  };

  const plugins = inContent('plugins');
  for (const { file, rest } of plugins)
    if (rest.length === 1 && /\.php$/i.test(rest[0])) extension('plugin', rest[0].replace(/\.php$/i, ''), file, 'Plugin Name', true);
  const folders = [...new Set(plugins.filter((x) => x.rest.length > 1).map((x) => x.rest[0]))];
  for (const slug of folders) {
    const candidates = plugins
      .filter((x) => x.rest.length === 2 && x.rest[0] === slug && /\.php$/i.test(x.rest[1]))
      .map((x) => x.file)
      .sort((a, b) => Number(!a.endsWith(`/${slug}.php`)) - Number(!b.endsWith(`/${slug}.php`)) || a.localeCompare(b));
    for (const file of candidates) if (extension('plugin', slug, file, 'Plugin Name', true)) break;
  }
  for (const { file, rest } of inContent('mu-plugins'))
    if (rest.length === 1 && /\.php$/i.test(rest[0]) && rest[0] !== 'index.php')
      extension('mu-plugin', rest[0].replace(/\.php$/i, ''), file, 'Plugin Name', false);
  for (const { file, rest } of inContent('themes'))
    if (rest.length === 2 && rest[1] === 'style.css') extension('theme', rest[0], file, 'Theme Name', true);

  extensions.sort((a, b) => KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) || a.slug.localeCompare(b.slug));
  return { content, ...(coreFound ? { core: { ...coreFound, file: versionFile } } : {}), extensions };
}

/** "core 6.8.2, 12 plugins, 2 must-use plugins, 3 themes"; "nothing found" when the site has none of them. */
export function siteSummary(site: WpSite): string {
  const count = (kind: WpExtension['kind'], one: string, many: string) => {
    const n = site.extensions.filter((e) => e.kind === kind).length;
    return n ? `${n} ${n === 1 ? one : many}` : '';
  };
  const parts = [
    site.core ? `core ${site.core.version}` : '',
    count('plugin', 'plugin', 'plugins'),
    count('mu-plugin', 'must-use plugin', 'must-use plugins'),
    count('theme', 'theme', 'themes'),
  ].filter(Boolean);
  return parts.length ? parts.join(', ') : 'no core, plugin or theme found';
}
