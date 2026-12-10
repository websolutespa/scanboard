import { describe, expect, it } from 'vitest';
import { before, byCodeUnit, cutComment, trimEnd } from '../src/text.mjs';

// each helper replaces a regular expression that could backtrack: same results on the inputs scanboard reads
const SAMPLES = [
  '',
  'a',
  '#',
  '# note',
  'a # note',
  'a  #  note # more',
  'a#b',
  'a#b # note',
  '\ta\t# note',
  'key: value: more',
  'key:',
  ':',
  'react-dom@18.2.0(react@18.2.0)',
  '(',
  'src/',
  'src///',
  '///',
  'C:/repo/',
  'a/b',
];

describe('text helpers', () => {
  it('byCodeUnit: the order of sort() without a compare function', () => {
    const list = ['b', 'B', 'a', 'é', 'e', '10', '9', 'A', '_', '.env.local', '.env', 'Z', 'requirements/b.txt', 'requirements/a.txt'];
    expect([...list].sort(byCodeUnit)).toEqual([...list].sort());
    expect(byCodeUnit('a', 'a')).toBe(0);
  });

  it('before: as replace(/<ch>.*$/, "")', () => {
    for (const s of SAMPLES)
      for (const ch of [':', '#', '('])
        expect(before(s, ch), `${ch} in ${JSON.stringify(s)}`).toBe(s.replace(new RegExp(`\\${ch}.*$`), ''));
  });

  it('trimEnd: as replace(/\\/+$/, "")', () => {
    for (const s of SAMPLES) expect(trimEnd(s, '/'), JSON.stringify(s)).toBe(s.replace(/\/+$/, ''));
  });

  it('cutComment: as replace(/\\s+#.*$/, ""), and with atStart as replace(/(^|\\s+)#.*$/, "")', () => {
    for (const s of SAMPLES) {
      expect(cutComment(s), JSON.stringify(s)).toBe(s.replace(/\s+#.*$/, ''));
      expect(cutComment(s, true), JSON.stringify(s)).toBe(s.replace(/(^|\s+)#.*$/, ''));
    }
  });
});
