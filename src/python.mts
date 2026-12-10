/**
 * What scanboard reads from a Python project to audit it, without Python: pinned requirement lists (uv's exports and
 * compiles, Pipfile.lock), the dependency groups and layout of a pyproject.toml, and pip-audit's JSON. Pure functions,
 * tested on recorded outputs (test/samples/); the commands that produce them run in run.mts (auditPython).
 */

import { before, cutComment } from './text.mjs';

/** A package pinned to one version. */
export interface Pinned {
  name: string;
  version: string;
}

/** PEP 503's normalized name: lowercase, runs of `-`, `_` and `.` as one `-` (Jinja2 = jinja2, zope_interface = zope-interface). */
export const normalizeName = (name: string) => name.toLowerCase().replace(/[-_.]+/g, '-');

/** The `name==version` lines of a requirements list (comments, options, markers and hashes ignored). */
export function parsePinned(text: string): Pinned[] {
  const out: Pinned[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = cutComment(raw).trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;\\]+)/.exec(line);
    if (m) out.push({ name: m[1], version: m[2] });
  }
  return out;
}

/** Pinned lists as one requirements file, for pip-audit -r: each package and version once, as first spelled. */
export function toRequirements(list: Pinned[]): string {
  const lines = new Map<string, string>();
  for (const p of list) {
    const key = `${normalizeName(p.name)}==${p.version}`;
    if (!lines.has(key)) lines.set(key, `${p.name}==${p.version}`);
  }
  return `${[...lines.values()].join('\n')}\n`;
}

/** Pipfile.lock: `default` (production) and `develop` sections, each package with "version": "==x". */
export function parsePipfileLock(text: string): { prod: Pinned[]; dev: Pinned[] } {
  const lock = JSON.parse(text) as Record<string, Record<string, { version?: string }> | undefined>;
  const section = (s: string) =>
    Object.entries(lock[s] ?? {}).flatMap(([name, v]) => (v?.version?.startsWith('==') ? [{ name, version: v.version.slice(2) }] : []));
  return { prod: section('default'), dev: section('develop') };
}

/**
 * The parts of a pyproject.toml the audit needs, read line by line (enough for these keys, no TOML library): whether
 * it has a [project] table (PEP 621: uv can resolve it), whether its dependencies are only Poetry < 2's
 * [tool.poetry.dependencies] (it can't), and the names of its [dependency-groups].
 */
export function pyprojectInfo(text: string): { pep621: boolean; poetryOnly: boolean; groups: string[] } {
  let table = '';
  const tables = new Set<string>();
  const groups: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = before(raw, '#').trim();
    const header = /^\[([^[\]]+)\]$/.exec(line);
    if (header) {
      table = header[1].trim();
      tables.add(table);
      continue;
    }
    const key = /^("?)([A-Za-z0-9._-]+)\1\s*=/.exec(line);
    if (table === 'dependency-groups' && key) groups.push(key[2]);
  }
  const pep621 = tables.has('project');
  return { pep621, poetryOnly: !pep621 && tables.has('tool.poetry.dependencies'), groups };
}

/** A requirements file for development only, by its name: requirements-dev.txt, dev-requirements.txt, requirements/test.txt… */
export const isDevRequirements = (file: string) =>
  /(^|[\\/_.-])(dev|develop|test|tests|testing|lint|docs?|ci|typing)([\\/_.-]|$)/i.test(file);

// ---------- pip-audit --format json

export interface PipAuditReport {
  dependencies: {
    name: string;
    version?: string;
    vulns?: { id: string; fix_versions?: string[]; aliases?: string[]; description?: string }[];
    skip_reason?: string;
  }[];
}
