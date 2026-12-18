/**
 * A WordPress site read from its files (src/wordpress.mts), on WordPress 6.8.2's own wp-includes/version.php, Hello
 * Dolly and Twenty Twenty-Five as 6.8.2 ships them, and Akismet 5.5's header (test/samples/wordpress, trimmed to it).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { coreVersion, fileHeaders, siteSummary, wordpressSite } from '../src/wordpress.mjs';

const sample = (name: string) => readFileSync(join(import.meta.dirname, 'samples', 'wordpress', `${name}.sample`), 'utf8');
const VERSION_PHP = sample('version.php');
const HELLO = sample('hello.php');
const AKISMET = sample('akismet.php');
const STYLE = sample('style.css');

describe('headers', () => {
  it('reads them as get_file_data does: the line that is the name and a colon, after comment marks', () => {
    // Hello Dolly's docblock says "@version 1.7.2" first: no colon, so not the header
    expect(fileHeaders(HELLO, ['Plugin Name', 'Version'])).toEqual({
      'Plugin Name': { value: 'Hello Dolly', line: 7 },
      Version: { value: '1.7.2', line: 11 },
    });
    // a colon in the value is the value's
    expect(fileHeaders(AKISMET, ['Plugin Name', 'Version'])).toEqual({
      'Plugin Name': { value: 'Akismet Anti-spam: Spam Protection', line: 6 },
      Version: { value: '5.5', line: 9 },
    });
    expect(fileHeaders(STYLE, ['Theme Name', 'Version', 'Template'])).toEqual({
      'Theme Name': { value: 'Twenty Twenty-Five', line: 2 },
      Version: { value: '1.3', line: 10 },
    });
  });

  it('cuts a closing comment or ?>, ignores case, counts CRLF lines once, and a header with no value is absent', () => {
    const text = '<?php\r\n/**\r\n * plugin name: Acme Shop */\r\n * Version:\r\n * Version: 2.0 ?>\r\n';
    expect(fileHeaders(text, ['Plugin Name', 'Version'])).toEqual({ 'Plugin Name': { value: 'Acme Shop', line: 3 } });
    // only the first 8 KiB are read, as WordPress reads them
    expect(fileHeaders(`<?php\n/*${' '.repeat(9000)}*/\n/* Plugin Name: Late */`, ['Plugin Name'])).toEqual({});
  });

  it("core's version from wp-includes/version.php", () => {
    expect(coreVersion(VERSION_PHP)).toEqual({ version: '6.8.2', line: 19 });
    expect(coreVersion("<?php\n// $wp_version = '1.0';\n")).toBeUndefined();
  });
});

const site: Record<string, string> = {
  'site/index.php': "<?php\nrequire __DIR__ . '/wp-blog-header.php';\n",
  'site/wp-includes/version.php': VERSION_PHP,
  'site/wp-content/index.php': '<?php\n// Silence is golden.\n',
  'site/wp-content/plugins/index.php': '<?php\n// Silence is golden.\n',
  'site/wp-content/plugins/hello.php': HELLO,
  // the folder's own name first, though another file sorts before it
  'site/wp-content/plugins/akismet/class.akismet.php': '<?php\nclass Akismet {}\n',
  'site/wp-content/plugins/akismet/akismet.php': AKISMET,
  'site/wp-content/plugins/akismet/views/config.php': '<?php\n/* Plugin Name: not a plugin, too deep */\n',
  'site/wp-content/plugins/acme-shop/main.php': '<?php\n/**\n * Plugin Name: Acme Shop\n */\n',
  'site/wp-content/plugins/assets-only/readme.txt': 'no PHP: not a plugin\n',
  'site/wp-content/mu-plugins/acme-loader.php': "<?php\nrequire WPMU_PLUGIN_DIR . '/acme/acme.php';\n",
  'site/wp-content/mu-plugins/index.php': '<?php\n',
  'site/wp-content/themes/twentytwentyfive/style.css': STYLE,
  'site/wp-content/themes/acme/style.css': '/*\nTheme Name: Acme\nTemplate: twentytwentyfive\nVersion: 2.1.0\n*/\n',
  'site/wp-content/themes/acme/assets/style.css': '/* Theme Name: not a theme, too deep */\n',
  'site/wp-content/themes/notatheme/style.css': 'body { margin: 0 }\n',
};
const read = (f: string) => site[f];

describe('a site', () => {
  it('core, plugins, must-use plugins and themes, by kind then slug, each from the file with its header', () => {
    const s = wordpressSite('site', Object.keys(site), read);
    expect(s.content).toBe('site/wp-content');
    expect(s.core).toEqual({ version: '6.8.2', file: 'site/wp-includes/version.php', line: 19 });
    expect(s.extensions).toEqual([
      { kind: 'plugin', slug: 'acme-shop', name: 'Acme Shop', file: 'site/wp-content/plugins/acme-shop/main.php' },
      {
        kind: 'plugin',
        slug: 'akismet',
        name: 'Akismet Anti-spam: Spam Protection',
        version: '5.5',
        line: 9,
        file: 'site/wp-content/plugins/akismet/akismet.php',
      },
      { kind: 'plugin', slug: 'hello', name: 'Hello Dolly', version: '1.7.2', line: 11, file: 'site/wp-content/plugins/hello.php' },
      { kind: 'mu-plugin', slug: 'acme-loader', name: 'acme-loader', file: 'site/wp-content/mu-plugins/acme-loader.php' },
      { kind: 'theme', slug: 'acme', name: 'Acme', version: '2.1.0', line: 4, file: 'site/wp-content/themes/acme/style.css' },
      {
        kind: 'theme',
        slug: 'twentytwentyfive',
        name: 'Twenty Twenty-Five',
        version: '1.3',
        line: 10,
        file: 'site/wp-content/themes/twentytwentyfive/style.css',
      },
    ]);
    expect(siteSummary(s)).toBe('core 6.8.2, 3 plugins, 1 must-use plugin, 2 themes');
  });

  it('a repository of wp-content alone: plugins and themes in its own folder, no core', () => {
    const files = { 'plugins/hello.php': HELLO, 'themes/twentytwentyfive/style.css': STYLE };
    const s = wordpressSite('.', Object.keys(files), (f) => files[f as keyof typeof files]);
    expect(s.content).toBe('.');
    expect(s.core).toBeUndefined();
    expect(s.extensions.map((e) => `${e.kind} ${e.slug} ${e.version}`)).toEqual(['plugin hello 1.7.2', 'theme twentytwentyfive 1.3']);
    expect(siteSummary(s)).toBe('1 plugin, 1 theme');
  });

  it('only what git sees and can be read: a site with nothing found says so', () => {
    const s = wordpressSite('.', ['wp-content/plugins/gone/gone.php', 'wp-includes/version.php'], () => undefined);
    expect(s).toEqual({ content: 'wp-content', extensions: [] });
    expect(siteSummary(s)).toBe('no core, plugin or theme found');
  });
});
