/**
 * Programs come from PATH, never from the repository being scanned. scanboard starts its tools by name (git, docker,
 * pnpm, cmd.exe…) with the scanned repository as the working folder, and on Windows a name without a folder is first
 * looked for in the working folder: a repository holding its own git.exe, or pnpm.cmd, would have it run in place of
 * the real one. NoDefaultCurrentDirectoryInExePath turns that first look off: Windows reads it from the process that
 * looks the program up (Node's spawn, whatever env the child is given) and cmd.exe from its environment, which every
 * process scanboard starts inherits. Elsewhere a name is only looked for on PATH.
 *
 * Imported first by the CLI (cli.mts), so it's set before anything is started.
 */
export const NO_CWD_LOOKUP = 'NoDefaultCurrentDirectoryInExePath';

export function guardProgramLookup(platform: NodeJS.Platform = process.platform): void {
  if (platform === 'win32') process.env[NO_CWD_LOOKUP] = '1';
}

guardProgramLookup();
