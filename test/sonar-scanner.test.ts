/**
 * The SonarScanner CLI's download (src/sonar-scanner.mts): the zip read, checked against its SHA-256 and unpacked, with
 * a zip made here and the network faked.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { installedScanner, installScanner, isScannerArch, scannerUrl, unzip } from '../src/sonar-scanner.mjs';
import { SONAR_SCANNER_VERSION } from '../src/sonarqube-server.mjs';
import { tempRepo } from './harness.mjs';

interface Entry {
  path: string;
  mode: number;
  data?: string;
  stored?: boolean;
  method?: number;
}

/** A zip as SonarSource's: Unix modes, folders as entries, files deflated. */
function zipOf(entries: Entry[]): Buffer {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.path);
    const raw = Buffer.from(e.data ?? '');
    const method = e.method ?? (e.stored || e.path.endsWith('/') ? 0 : 8);
    const data = method === 8 ? deflateRawSync(raw) : raw;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(4, 28); // an extra field, which the central directory's entry doesn't have
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(method, 10);
    c.writeUInt32LE(data.length, 20);
    c.writeUInt32LE(raw.length, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt32LE((e.mode << 16) >>> 0, 38);
    c.writeUInt32LE(offset, 42);
    locals.push(local, name, Buffer.alloc(4), data);
    central.push(c, name);
    offset += 34 + name.length + data.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...central, end]);
}

const TOP = `sonar-scanner-${SONAR_SCANNER_VERSION}-linux-aarch64`;
const ZIP = zipOf([
  { path: `${TOP}/`, mode: 0o40755 },
  { path: `${TOP}/bin/sonar-scanner`, mode: 0o100755, data: '#!/usr/bin/env sh\n' },
  { path: `${TOP}/jre/lib/modules`, mode: 0o100444, data: 'x'.repeat(5000) },
  { path: `${TOP}/jre/legal/java.xml/LICENSE`, mode: 0o120777, data: '../java.base/LICENSE' },
  { path: `${TOP}/conf/sonar-scanner.properties`, mode: 0o100644, data: '#', stored: true },
]);
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const serving = (body: Buffer, status = 200) => vi.fn(async () => new Response(new Uint8Array(body), { status }));

describe('the SonarScanner CLI', () => {
  it("downloaded once for Docker's architecture, unpacked without its top folder and its links; an older version removed", async () => {
    const out = join(tempRepo({}), 'sonarqube');
    mkdirSync(join(out, 'scanner-cli-8.0.0.1-arm64', 'bin'), { recursive: true });
    mkdirSync(join(out, 'scanner-dotnet-12.1.0'));
    expect(installedScanner(out, 'arm64').installed).toBe(false);
    const get = serving(ZIP);
    const dir = await installScanner(out, 'arm64', get, sha(ZIP));
    expect(get).toHaveBeenCalledExactlyOnceWith(scannerUrl('arm64'), expect.anything());
    expect(installedScanner(out, 'arm64')).toEqual({ dir, installed: true });
    expect(readdirSync(out).sort()).toEqual([`scanner-cli-${SONAR_SCANNER_VERSION}-arm64`, 'scanner-dotnet-12.1.0']);
    expect(readFileSync(join(dir, 'jre', 'lib', 'modules'), 'utf8')).toBe('x'.repeat(5000));
    expect(readFileSync(join(dir, 'conf', 'sonar-scanner.properties'), 'utf8')).toBe('#');
    expect(existsSync(join(dir, 'jre', 'legal'))).toBe(false);
    if (process.platform !== 'win32') {
      const mode = (...p: string[]) => statSync(join(dir, ...p)).mode & 0o777;
      expect([mode(), mode('jre', 'lib'), mode('bin', 'sonar-scanner'), mode('jre', 'lib', 'modules')]).toEqual([
        0o755, 0o755, 0o755, 0o644,
      ]);
    }
    // there: no second download
    expect(await installScanner(out, 'arm64', get, sha(ZIP))).toBe(dir);
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('another file, an HTTP error, no network: refused with why, nothing left behind', async () => {
    const out = join(tempRepo({}), 'sonarqube');
    await expect(installScanner(out, 'amd64', serving(ZIP))).rejects.toThrow(
      /-linux-x64\.zip isn't the file scanboard pins: its SHA-256 is /,
    );
    await expect(installScanner(out, 'amd64', serving(ZIP, 503))).rejects.toThrow(/couldn't download .*: HTTP 503/);
    const offline = async () => {
      throw new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND binaries.sonarsource.com') });
    };
    await expect(installScanner(out, 'amd64', offline)).rejects.toThrow(/couldn't download .*: getaddrinfo ENOTFOUND/);
    // the pinned file, but no zip
    const text = Buffer.from('not a zip');
    await expect(installScanner(out, 'amd64', serving(text), sha(text))).rejects.toThrow('not a zip file');
    expect(readdirSync(out)).toEqual([]);
  });

  it('the architectures SonarQube runs on, and zips it cannot read', () => {
    expect(['amd64', 'arm64', 's390x', ''].map(isScannerArch)).toEqual([true, true, false, false]);
    expect(() => unzip(zipOf([{ path: 'a', mode: 0o100644, method: 14 }]))).toThrow("a: compression method 14 isn't supported");
    const damaged = zipOf([{ path: 'a', mode: 0o100644 }]);
    damaged.writeUInt32LE(3, damaged.length - 6);
    expect(() => unzip(damaged)).toThrow('a damaged zip file');
  });
});
