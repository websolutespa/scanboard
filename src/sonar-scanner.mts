/**
 * The SonarScanner CLI, for the sonarqube check (sonarqube.mts): SonarSource's own build for the container's
 * architecture, downloaded once into the data folder at its pinned version, checked against its pinned SHA-256, and run
 * in Node.js' official image (sonarqube-server.mts, scannerRunArgs). SonarSource's image of it is amd64 only, so on an
 * arm64 Linux machine it doesn't start without emulation.
 */
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { SONAR_SCANNER_SHA256, SONAR_SCANNER_VERSION, type ScannerArch } from './sonarqube-server.mjs';

/** SonarSource's names of the architectures Docker calls amd64 and arm64. */
const BUILD: Record<ScannerArch, string> = { amd64: 'linux-x64', arm64: 'linux-aarch64' };
const PREFIX = 'scanner-cli-';
const DOWNLOAD_TIMEOUT_MS = 300_000;

export const isScannerArch = (arch: string): arch is ScannerArch => Object.hasOwn(BUILD, arch);

export const scannerUrl = (arch: ScannerArch) =>
  `https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VERSION}-${BUILD[arch]}.zip`;

/** Where the scanner goes in the sonarqube output folder, and whether it's there: complete, as it's moved into place. */
export function installedScanner(out: string, arch: ScannerArch): { dir: string; installed: boolean } {
  const dir = join(out, `${PREFIX}${SONAR_SCANNER_VERSION}-${arch}`);
  return { dir, installed: existsSync(join(dir, 'bin', 'sonar-scanner')) };
}

export interface ZipFile {
  path: string;
  /** its Unix mode, type included */
  mode: number;
  data: Buffer;
}

/** A zip's files, folders left out: stored or deflated ones, all that SonarSource's have (no zip64, no encryption). */
export function unzip(zip: Buffer): ZipFile[] {
  const end = zip.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1'));
  if (end < 0) throw new Error('not a zip file');
  const files: ZipFile[] = [];
  let at = zip.readUInt32LE(end + 16);
  for (let left = zip.readUInt16LE(end + 10); left > 0; left--) {
    if (zip.readUInt32LE(at) !== 0x02014b50) throw new Error('a damaged zip file');
    const method = zip.readUInt16LE(at + 10);
    const packed = zip.readUInt32LE(at + 20);
    const nameEnd = at + 46 + zip.readUInt16LE(at + 28);
    const path = zip.toString('utf8', at + 46, nameEnd);
    if (!path.endsWith('/')) {
      if (method !== 0 && method !== 8) throw new Error(`${path}: compression method ${method} isn't supported`);
      const local = zip.readUInt32LE(at + 42);
      const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
      const data = zip.subarray(start, start + packed);
      files.push({ path, mode: zip.readUInt32LE(at + 38) >>> 16, data: method ? inflateRawSync(data) : data });
    }
    at = nameEnd + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return files;
}

/**
 * The scanner in the sonarqube output folder `out`, downloaded unless it's there; its folder. Other versions' are
 * removed. Throws when it can't be downloaded or isn't the pinned file.
 */
export async function installScanner(
  out: string,
  arch: ScannerArch,
  fetchImpl: typeof fetch = fetch,
  sha256: string = SONAR_SCANNER_SHA256[arch],
): Promise<string> {
  const { dir, installed } = installedScanner(out, arch);
  if (installed) return dir;
  const url = scannerUrl(arch);
  let zip: Buffer;
  try {
    const res = await fetchImpl(url, { headers: { 'user-agent': 'scanboard' }, signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    zip = Buffer.from(await res.arrayBuffer());
  } catch (e) {
    const { message, cause } = e as Error;
    throw new Error(`couldn't download ${url}: ${cause instanceof Error ? cause.message : message}`, { cause: e });
  }
  const got = createHash('sha256').update(zip).digest('hex');
  if (got !== sha256) throw new Error(`${url} isn't the file scanboard pins: its SHA-256 is ${got}, not ${sha256}`);

  mkdirSync(out, { recursive: true });
  // unpacked beside, then moved: a scan stopped midway leaves nothing that looks installed
  const partial = mkdtempSync(join(out, 'partial-'));
  try {
    for (const f of unzip(zip)) {
      // its links are Java's licence texts, repeated per module: Windows creates links only with a privilege
      if ((f.mode & 0o170000) === 0o120000) continue;
      const to = join(partial, ...f.path.split('/').slice(1)); // without its one top folder
      mkdirSync(dirname(to), { recursive: true });
      writeFileSync(to, f.data);
      // the container's user isn't this one: readable by all, whatever the umask
      chmodSync(to, f.mode & 0o111 ? 0o755 : 0o644);
    }
    for (const d of [partial, ...foldersIn(partial)]) chmodSync(d, 0o755);
    for (const e of readdirSync(out)) if (e.startsWith(PREFIX)) rmSync(join(out, e), { recursive: true, force: true });
    renameSync(partial, dir);
  } finally {
    rmSync(partial, { recursive: true, force: true });
  }
  return dir;
}

const foldersIn = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => join(e.parentPath, e.name));
