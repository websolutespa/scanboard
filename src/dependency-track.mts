/**
 * Dependency-Track (https://dependencytrack.org, OWASP, Apache-2.0): `scanboard sbom --upload` sends each project's
 * SBOM to a self-hosted server, which re-checks it against new advisories without a re-scan and answers "which
 * projects use this package". Its API, the same in 4.x and 5.x: `POST /api/v1/bom` (multipart: the BOM, the project's
 * name and version, autoCreate, tags, a parent, isLatest), the API key in `X-Api-Key`; the answer a token, and
 * `GET /api/v1/event/token/{token}` says whether the server is still processing it. `GET /api/version` needs no key.
 *
 * Naming: the repository's folder name, with " · <type> <path>" when the repository has several projects (each its own
 * SBOM, so its own Dependency-Track project); the version is the git branch, the default one marked latest. Tags:
 * "scanboard" and the configured ones (the client), so the portfolio filters by them.
 *
 * Everything takes its fetch, so the tests answer for the server.
 */
import type { ProjectSpec } from './config.mjs';

/** The API key: from the environment, or .env.local or .env (config.mts envSecret); never in scanboard.json. */
export const API_KEY_ENV = 'DEPENDENCYTRACK_API_KEY';

export interface DependencyTrackSettings {
  /** the API server's URL (the bundled image's, or the API server's: not the frontend's when they're apart) */
  url: string;
  /** added to "scanboard" on each project: the client, the team */
  tags: string[];
  /** an existing Dependency-Track project to nest new ones under (the client's) */
  parent?: string;
}

/** "shop" for a repository of one project; "shop · node", "shop · node web", "shop · dotnet api/Shop.slnx" for several. */
export function projectName(repository: string, p: ProjectSpec, several: boolean): string {
  return several ? `${repository} · ${p.type}${p.path === '.' ? '' : ` ${p.path}`}` : repository;
}

/** The default branch, from origin's HEAD ("origin/main"), else main or master when the branch is one of them. */
export function isLatest(branch: string, originHead: string | undefined): boolean {
  const remoteDefault = originHead?.replace(/^origin\//, '');
  return remoteDefault ? branch === remoteDefault : branch === 'main' || branch === 'master';
}

export interface Upload {
  name: string;
  version: string;
  tags: string[];
  parent?: string;
  latest: boolean;
  /** the SBOM, as written to its file */
  bom: string;
}

type Fetch = typeof fetch;

const base = (url: string) => url.replace(/\/+$/, '');

/** What went wrong, for a person: the status and what the server said, or why it couldn't be reached. */
async function problemOf(r: Response): Promise<string> {
  const body = (await r.text().catch(() => '')).replace(/\s+/g, ' ').trim().slice(0, 300);
  const said = body ? `: ${body}` : '';
  if (r.status === 401) return `the API key was refused (401${said}): check ${API_KEY_ENV}`;
  if (r.status === 403)
    return `the API key's team lacks a permission (403${said}): BOM_UPLOAD, and PROJECT_CREATION_UPLOAD to create the project`;
  return `Dependency-Track answered ${r.status}${said}`;
}

const unreachable = (url: string, e: unknown) => {
  const cause = (e as { cause?: { code?: string; message?: string } }).cause;
  return `${new URL(url).host} unreachable (${cause?.code ?? cause?.message ?? (e as Error).message})`;
};

/** The server's version (`GET /api/version`, no key needed), or why it can't be read. */
export async function serverVersion(url: string, fetchImpl: Fetch = fetch): Promise<{ version: string } | string> {
  let r: Response;
  try {
    r = await fetchImpl(`${base(url)}/api/version`, { signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    return unreachable(url, e);
  }
  if (!r.ok) return await problemOf(r);
  const body = (await r.json().catch(() => undefined)) as { version?: unknown } | undefined;
  return typeof body?.version === 'string'
    ? { version: body.version }
    : `${base(url)}/api/version isn't Dependency-Track's (no version in its answer): is the URL the API server's?`;
}

/**
 * One SBOM sent: the project created when it doesn't exist (with the tags, under the parent, latest when it's the
 * default branch). The token the server answers with, or why it was refused.
 */
export async function uploadBom(url: string, key: string, u: Upload, fetchImpl: Fetch = fetch): Promise<{ token: string } | string> {
  const form = new FormData();
  form.append('autoCreate', 'true');
  form.append('projectName', u.name);
  form.append('projectVersion', u.version);
  if (u.tags.length) form.append('projectTags', u.tags.join(','));
  if (u.parent) form.append('parentName', u.parent);
  form.append('isLatest', String(u.latest));
  form.append('bom', new Blob([u.bom], { type: 'application/json' }), 'bom.json');
  let r: Response;
  try {
    r = await fetchImpl(`${base(url)}/api/v1/bom`, {
      method: 'POST',
      headers: { 'X-Api-Key': key },
      body: form,
      signal: AbortSignal.timeout(120_000),
    });
  } catch (e) {
    return unreachable(url, e);
  }
  if (!r.ok) return await problemOf(r);
  const body = (await r.json().catch(() => undefined)) as { token?: unknown } | undefined;
  return typeof body?.token === 'string' ? { token: body.token } : 'Dependency-Track accepted the SBOM but sent no token back';
}

/**
 * Whether the server finished processing the upload within `timeoutMs`: true, false (still at it: it goes on without
 * us), or why it couldn't be asked.
 */
export async function waitProcessed(
  url: string,
  key: string,
  token: string,
  opts: { timeoutMs?: number; intervalMs?: number; fetchImpl?: Fetch; sleep?: (ms: number) => Promise<void> } = {},
): Promise<boolean | string> {
  const { timeoutMs = 60_000, intervalMs = 2_000, fetchImpl = fetch } = opts;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  for (let waited = 0; ; waited += intervalMs) {
    let r: Response;
    try {
      r = await fetchImpl(`${base(url)}/api/v1/event/token/${encodeURIComponent(token)}`, {
        headers: { 'X-Api-Key': key },
        signal: AbortSignal.timeout(10_000),
      });
    } catch (e) {
      return unreachable(url, e);
    }
    if (!r.ok) return await problemOf(r);
    const body = (await r.json().catch(() => undefined)) as { processing?: unknown } | undefined;
    if (body?.processing === false) return true;
    if (waited >= timeoutMs) return false;
    await sleep(intervalMs);
  }
}
