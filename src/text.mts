/**
 * Small string helpers in place of regular expressions that can backtrack (`/:.*$/`, `/\/+$/`, `/\s+#.*$/`): plain
 * scans, linear whatever the input.
 */

/** `sort(byCodeUnit)` sorts as `sort()` does (UTF-16 code units), with the order written out. */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** The part of `s` before the first `ch`; all of it when there's none. */
export function before(s: string, ch: string): string {
  const i = s.indexOf(ch);
  return i < 0 ? s : s.slice(0, i);
}

/** `s` without the `ch` characters at its end: trimEnd('a/b//', '/') → 'a/b'. */
export function trimEnd(s: string, ch: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === ch) end--;
  return s.slice(0, end);
}

/**
 * `s` without its `#` comment and the blanks before it: from the first `#` after a blank (or at the start, with
 * `atStart`), as in `a = 1  # note`; a `#` inside a word, as in `a#b`, stays.
 */
export function cutComment(s: string, atStart = false): string {
  for (let i = s.indexOf('#'); i >= 0; i = s.indexOf('#', i + 1))
    if (i === 0 ? atStart : /\s/.test(s[i - 1])) return s.slice(0, i).trimEnd();
  return s;
}
