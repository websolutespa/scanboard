/**
 * The Dependency-Track client (src/dependency-track.mts): names, versions, and the API as 4.14 and 5.2 take it, with
 * the server answered by a fake fetch.
 */
import { describe, expect, it } from 'vitest';
import { isLatest, projectName, serverVersion, uploadBom, waitProcessed } from '../src/dependency-track.mjs';

const URL_ = 'https://dtrack.example.test/';

/** A fetch answering from `answer`, recording each request. */
function server(answer: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const requests: { url: string; init: RequestInit }[] = [];
  const fetchImpl = (async (input: string | URL, init: RequestInit = {}) => {
    requests.push({ url: String(input), init });
    return answer(String(input), init);
  }) as typeof fetch;
  return { fetchImpl, requests };
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('names and versions', () => {
  it("the repository's folder, with the project's type and path when it has several", () => {
    expect(projectName('shop', { type: 'node', path: '.' }, false)).toBe('shop');
    expect(projectName('shop', { type: 'node', path: '.' }, true)).toBe('shop · node');
    expect(projectName('shop', { type: 'php', path: '.' }, true)).toBe('shop · php');
    expect(projectName('shop', { type: 'node', path: 'web' }, true)).toBe('shop · node web');
    expect(projectName('shop', { type: 'dotnet', path: 'api/Shop.slnx' }, true)).toBe('shop · dotnet api/Shop.slnx');
  });

  it("latest: the default branch, from origin's HEAD; without one, main or master", () => {
    expect(isLatest('main', 'origin/main')).toBe(true);
    expect(isLatest('develop', 'origin/develop')).toBe(true);
    expect(isLatest('main', 'origin/develop')).toBe(false);
    expect(isLatest('master', undefined)).toBe(true);
    expect(isLatest('feature/x', undefined)).toBe(false);
  });
});

describe('the API', () => {
  const upload = {
    name: 'shop · node web',
    version: 'main',
    tags: ['scanboard', 'client-acme'],
    parent: 'Acme',
    latest: true,
    bom: '{"bomFormat":"CycloneDX"}',
  };

  it('an upload: POST /api/v1/bom, multipart, the key in X-Api-Key, the project created if new; the token back', async () => {
    const s = server(() => json({ token: '7a1e2b3c-0000-4000-8000-000000000001' }));
    expect(await uploadBom(URL_, 'odt_key', upload, s.fetchImpl)).toEqual({ token: '7a1e2b3c-0000-4000-8000-000000000001' });
    expect(s.requests).toHaveLength(1);
    const { url, init } = s.requests[0];
    expect(url).toBe('https://dtrack.example.test/api/v1/bom');
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ 'X-Api-Key': 'odt_key' });
    const form = init.body as FormData;
    expect(Object.fromEntries([...form.entries()].filter(([k]) => k !== 'bom'))).toEqual({
      autoCreate: 'true',
      projectName: 'shop · node web',
      projectVersion: 'main',
      projectTags: 'scanboard,client-acme',
      parentName: 'Acme',
      isLatest: 'true',
    });
    const bom = form.get('bom') as File;
    expect(bom.type).toBe('application/json');
    expect(await bom.text()).toBe('{"bomFormat":"CycloneDX"}');
    // no parent, no tags: not sent
    const bare = server(() => json({ token: 't' }));
    await uploadBom(URL_, 'k', { ...upload, tags: [], parent: undefined, latest: false }, bare.fetchImpl);
    expect([...(bare.requests[0].init.body as FormData).keys()]).toEqual([
      'autoCreate',
      'projectName',
      'projectVersion',
      'isLatest',
      'bom',
    ]);
  });

  it('refused: what the status means, with what the server said; unreachable: the host and why', async () => {
    const refused = async (status: number, body = '') =>
      uploadBom(URL_, 'k', upload, server(() => new Response(body, { status })).fetchImpl);
    expect(await refused(401)).toBe('the API key was refused (401): check DEPENDENCYTRACK_API_KEY');
    expect(await refused(403, 'Access to the requested project is forbidden')).toBe(
      "the API key's team lacks a permission (403: Access to the requested project is forbidden): BOM_UPLOAD, and PROJECT_CREATION_UPLOAD to create the project",
    );
    expect(await refused(404, 'The parent component could not be found.')).toBe(
      'Dependency-Track answered 404: The parent component could not be found.',
    );
    const down = server(() => {
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
    });
    expect(await uploadBom(URL_, 'k', upload, down.fetchImpl)).toBe('dtrack.example.test unreachable (ECONNREFUSED)');
    expect(await uploadBom(URL_, 'k', upload, server(() => json({})).fetchImpl)).toBe(
      'Dependency-Track accepted the SBOM but sent no token back',
    );
  });

  it("the token polled until the server's done; past the time allowed: false, it goes on there", async () => {
    let polls = 0;
    const s = server(() => json({ processing: ++polls < 3 }));
    const slept: number[] = [];
    const sleep = async (ms: number) => void slept.push(ms);
    expect(await waitProcessed(URL_, 'k', 'tok en', { fetchImpl: s.fetchImpl, sleep })).toBe(true);
    expect(s.requests.map((r) => r.url)).toEqual(Array(3).fill('https://dtrack.example.test/api/v1/event/token/tok%20en'));
    expect(s.requests[0].init.headers).toEqual({ 'X-Api-Key': 'k' });
    expect(slept).toEqual([2000, 2000]);
    const busy = server(() => json({ processing: true }));
    expect(await waitProcessed(URL_, 'k', 't', { fetchImpl: busy.fetchImpl, sleep, timeoutMs: 6000 })).toBe(false);
    expect(busy.requests).toHaveLength(4);
    expect(await waitProcessed(URL_, 'k', 't', { fetchImpl: server(() => new Response('', { status: 401 })).fetchImpl, sleep })).toMatch(
      /^the API key was refused/,
    );
  });

  it("the server's version, without a key; a page that isn't the API says so", async () => {
    const s = server(() => json({ version: '4.14.8', timestamp: '2026-12-09T21:56:32Z' }));
    expect(await serverVersion(URL_, s.fetchImpl)).toEqual({ version: '4.14.8' });
    expect(s.requests[0].url).toBe('https://dtrack.example.test/api/version');
    expect(s.requests[0].init.headers).toBeUndefined();
    expect(await serverVersion(URL_, server(() => new Response('<html></html>')).fetchImpl)).toBe(
      "https://dtrack.example.test/api/version isn't Dependency-Track's (no version in its answer): is the URL the API server's?",
    );
  });
});
