/**
 * What identifies a source finding across runs, for the scanners that report a rule at a place in a file (semgrep.mts,
 * sonarqube.mts): the rule, the file and the code it points at (each line trimmed), hashed. Line numbers move with
 * every edit above; the code itself doesn't. The code stays out of the results: a secrets rule's match is the secret.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Reads each file once (or knows it's gone) and keys a finding at lines `start`–`end` (1-based, inclusive) of `path`,
 * relative to `root`. A file that can't be read is keyed by the line number instead.
 */
export function codeKeys(root: string): (rule: string, path: string, start: number, end: number) => string {
  const files = new Map<string, string[] | null>();
  return (rule, path, start, end) => {
    if (!files.has(path)) {
      try {
        files.set(path, readFileSync(join(root, path), 'utf8').split(/\r?\n/));
      } catch {
        files.set(path, null);
      }
    }
    const lines = files.get(path);
    const code = lines
      ? lines
          .slice(start - 1, end)
          .map((l) => l.trim())
          .join('\n')
      : `line ${start}`;
    return createHash('sha256').update(`${rule}\0${path}\0${code}`).digest('hex').slice(0, 16);
  };
}
