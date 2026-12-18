/**
 * What a release must keep consistent outside the code: the version the README tells people to run with npx, and the
 * docs it links to being in the package (npm's page rewrites relative links, a README read in node_modules doesn't).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(import.meta.dirname, '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string; files: string[] };
const readme = readFileSync(join(root, 'README.md'), 'utf8');

describe('release', () => {
  it("the README's pinned npx commands use package.json's version", () => {
    const pinned = [...readme.matchAll(/@websolutespa\/scanboard@(\d+\.\d+\.\d+\S*)/g)].map((m) => m[1]);
    expect(pinned.length).toBeGreaterThan(0);
    expect(new Set(pinned)).toEqual(new Set([pkg.version]));
  });

  it("the README's examples of the pinned images name the versions the sources pin (pnpm pins moves both)", async () => {
    const { PINS, readGroup } = await import('../scripts/pins.mjs');
    const named = [...readme.matchAll(/\b([a-z-]+\/[a-z-]+|sonarqube):([\w.-]+)@sha256:/g)].map((m) => [m[1], m[2]]);
    expect(named.length).toBeGreaterThan(0);
    for (const [image, tag] of named) {
      const pin = PINS.find((p) => p.kind === 'image' && p.image.replace(/^library\//, '') === image);
      expect(pin, image).toBeDefined();
      if (pin?.kind === 'image') expect(tag, image).toBe(pin.tag(readGroup(readFileSync(join(root, pin.file), 'utf8'), pin.versionAt)));
    }
  });

  it('every doc the README links to is in the package', () => {
    const docs = [...readme.matchAll(/\]\((docs\/[^)#\s]+)/g)].map((m) => m[1]);
    expect(docs.length).toBeGreaterThan(0);
    const shipped = (path: string) => pkg.files.some((f) => path === f || path.startsWith(`${f}/`));
    expect(docs.filter((d) => !shipped(d))).toEqual([]);
  });
});
