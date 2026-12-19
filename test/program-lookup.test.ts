/**
 * src/program-lookup.mts: on Windows, a program started by name comes from PATH, never from the working folder (the
 * scanned repository). The real lookup, with a program planted where Windows would look first.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { guardProgramLookup, NO_CWD_LOOKUP } from '../src/program-lookup.mjs';
import { tempDir } from './harness.mjs';

const saved = process.env[NO_CWD_LOOKUP];
afterEach(() => {
  if (saved === undefined) delete process.env[NO_CWD_LOOKUP];
  else process.env[NO_CWD_LOOKUP] = saved;
});

describe('programs from PATH only', () => {
  it.runIf(process.platform === 'win32')("a git.exe or pnpm.cmd planted in the scanned folder isn't run in place of the real one", () => {
    const repo = tempDir();
    // the planted git is whoami: it prints nothing for --version; the planted pnpm says so
    copyFileSync(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe'), join(repo, 'git.exe'));
    writeFileSync(join(repo, 'pnpm.cmd'), '@echo planted\r\n');
    const git = () => spawnSync('git', ['--version'], { cwd: repo, encoding: 'utf8' }).stdout.trim();
    const viaShell = () => spawnSync('pnpm --version', { cwd: repo, shell: true, encoding: 'utf8' }).stdout.trim();

    // without the guard, as on most Windows machines: the planted ones run (so this test can tell)
    delete process.env[NO_CWD_LOOKUP];
    expect(git()).toBe('');
    expect(viaShell()).toBe('planted');

    guardProgramLookup();
    expect(git()).toMatch(/^git version /);
    expect(viaShell()).not.toBe('planted');
  });

  it('set on Windows only; the CLI imports it before anything else', () => {
    delete process.env[NO_CWD_LOOKUP];
    guardProgramLookup('linux');
    expect(process.env[NO_CWD_LOOKUP]).toBeUndefined();
    guardProgramLookup('win32');
    expect(process.env[NO_CWD_LOOKUP]).toBe('1');
    const cli = readFileSync(join(import.meta.dirname, '..', 'src', 'cli.mts'), 'utf8');
    expect(/^import .*$/m.exec(cli)?.[0]).toBe("import './program-lookup.mjs';");
  });
});
