/**
 * The image's base image (src/base-image.mts): the final stage's FROM, today's base's packages, the version order, and
 * the image findings sorted against them, with the note a rebuild earns.
 */
import { describe, expect, it } from 'vitest';
import { basePackages, compareOsVersions, compareWithBase, finalBase, groupOf, noteIdOf, type BaseComparison } from '../src/base-image.mjs';
import type { SecurityFinding } from '../src/findings.mjs';
import type { TrivyReport } from '../src/trivy.mjs';

describe('finalBase', () => {
  it("the final stage's FROM, through the stages it names, its ARG defaults filled in", () => {
    const dockerfile = [
      'ARG NODE=26',
      'FROM node:${NODE}-alpine AS base',
      'FROM base AS build',
      'RUN pnpm build',
      'FROM base',
      'COPY --from=build /app /app',
    ].join('\n');
    expect(finalBase(dockerfile)).toEqual({ image: 'node:26-alpine', pull: 'node:26-alpine', line: 2, pinned: false });
    expect(finalBase('FROM node:26 AS build\nFROM nginx:1.29-alpine\n')).toMatchObject({ pull: 'nginx:1.29-alpine', line: 2 });
    expect(finalBase('FROM mcr.microsoft.com/dotnet/aspnet:9.0\n')).toMatchObject({ pull: 'mcr.microsoft.com/dotnet/aspnet:9.0' });
  });

  it('pinned by digest: the tag is what to pull; none to compare with, said why', () => {
    const digest = `sha256:${'a'.repeat(64)}`;
    expect(finalBase(`FROM node:26-alpine@${digest}\n`)).toEqual({
      image: `node:26-alpine@${digest}`,
      pull: 'node:26-alpine',
      line: 1,
      pinned: true,
    });
    expect(finalBase(`FROM node@${digest}\n`)).toBe('its FROM (line 1) is pinned by digest alone: no tag to compare with');
    expect(finalBase('FROM golang:1.25 AS build\nFROM scratch\n')).toBe('built FROM scratch: no base image');
    expect(finalBase('ARG BASE\nFROM ${BASE}\n')).toBe('its FROM (line 2) names a build argument with no default');
    expect(finalBase('# nothing\n')).toBe('no FROM');
  });
});

describe('compareOsVersions', () => {
  it("Alpine's and Debian's versions, in dpkg's order", () => {
    const older = (a: string, b: string) => {
      expect(compareOsVersions(a, b)).toBeLessThan(0);
      expect(compareOsVersions(b, a)).toBeGreaterThan(0);
    };
    older('1.37.0-r35', '1.38.0-r2');
    older('1.38.0-r2', '1.38.0-r10'); // the revision as a number
    older('3.5.4-r0', '3.5.4-r1');
    older('1.2.13', '1.2.13.1');
    older('2.38.1-5+deb12u2', '2.38.1-5+deb12u3');
    older('1.0~rc1-1', '1.0-1'); // ~ before the release
    older('7.88.1-10+deb12u12', '8.14.1-2');
    expect(compareOsVersions('1:2.38.1-5', '2.38.1-5')).toBe(0); // epochs left out
    expect(compareOsVersions('1.38.0-r10', '1.38.0-r10')).toBe(0);
  });
});

const finding = (
  id: string,
  name: string,
  version: string,
  fixedIn?: string,
  ecosystem = 'apk',
  image = 'shop:latest',
): SecurityFinding => ({
  id,
  check: 'image',
  severity: 'medium',
  area: 'image',
  rule: `CVE-${id}`,
  title: `CVE-${id} in ${name} ${version}`,
  location: `${image}: ${ecosystem}/${name}@${version}`,
  package: { name, version, ecosystem, ...(fixedIn ? { fixedIn } : {}) },
  fix: 'the scanner’s advice',
});

describe('basePackages and groupOf', () => {
  const report: TrivyReport = {
    SchemaVersion: 2,
    Results: [
      {
        Target: 'node:26-alpine (alpine 3.25.1)',
        Class: 'os-pkgs',
        Type: 'alpine',
        Packages: [
          { Name: 'busybox-binsh', Version: '1.38.0-r13', SrcName: 'busybox', SrcVersion: '1.38.0-r13' },
          { Name: 'busybox', Version: '1.38.0-r13', SrcName: 'busybox', SrcVersion: '1.38.0-r13' },
          { Name: 'libssl3', Version: '3.5.4-r0', SrcName: 'openssl', SrcVersion: '3.5.4-r0' },
        ],
      },
      {
        Target: 'usr/local/lib/node_modules/npm/package.json',
        Class: 'lang-pkgs',
        Type: 'node-pkg',
        Packages: [{ Name: 'glob', Version: '10.4.5' }],
      },
    ],
  };
  const base = basePackages(report);

  it("each source and binary package's version; language packages left out", () => {
    expect(Object.fromEntries(base)).toEqual({
      busybox: '1.38.0-r13',
      'busybox-binsh': '1.38.0-r13',
      libssl3: '3.5.4-r0',
      openssl: '3.5.4-r0',
    });
  });

  it("rebuild when today's base has the fix, base when it doesn't, ours when it hasn't the package", () => {
    expect(groupOf(finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'), base)).toBe('rebuild');
    expect(groupOf(finding('2', 'openssl', '3.5.3-r0', '3.5.5-r0'), base)).toBe('base');
    expect(groupOf(finding('3', 'openssl', '3.5.3-r0'), base)).toBe('base'); // no fix yet
    expect(groupOf(finding('4', 'curl', '8.14.1-r0', '8.14.1-r2'), base)).toBe('ours');
    expect(groupOf(finding('5', 'glob', '10.4.5', '10.5.0', 'npm'), base)).toBeUndefined();
  });
});

describe('compareWithBase', () => {
  const comparison: BaseComparison = {
    image: 'shop:latest',
    dockerfile: 'Dockerfile',
    base: { image: 'node:26-alpine', pull: 'node:26-alpine', line: 14, pinned: false },
    packages: new Map([
      ['busybox', '1.38.0-r13'],
      ['openssl', '3.5.4-r0'],
    ]),
    os: 'alpine 3.25.1',
  };
  const note = noteIdOf(comparison);
  const findings = [
    finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'),
    finding('2', 'busybox', '1.37.0-r35', '1.38.0-r2'),
    finding('3', 'openssl', '3.5.3-r0', '3.5.5-r0'),
    finding('4', 'curl', '8.14.1-r0', '8.14.1-r2'),
    finding('5', 'glob', '10.4.5', '10.5.0', 'npm'),
    finding('6', 'openssl', '3.5.3-r0'),
  ];
  const out = compareWithBase(findings, [comparison]);
  const byId = (id: string) => out.find((f) => f.id === id)!;

  it('each OS package finding with the fix of its group; a language package, or no fix yet, keeps its own', () => {
    expect(byId('1').fix).toBe(
      `Cleared by rebuilding on today's node:26-alpine, which has busybox 1.38.0-r13 (${note}): scanboard --build, then re-scan. No change to the Dockerfile.`,
    );
    expect(byId('3').fix).toBe(
      "Today's node:26-alpine still has openssl 3.5.4-r0, short of 3.5.5-r0: upgrade it in Dockerfile (apk upgrade --no-cache openssl), or move to a tag that has the fix, then re-scan.",
    );
    expect(byId('4').fix).toMatch(/^Not from node:26-alpine: a step of Dockerfile installs it\. Fixed in curl 8\.14\.1-r2: /);
    expect(byId('5').fix).toBe('the scanner’s advice');
    expect(byId('6').fix).toBe('the scanner’s advice');
  });

  it('one note at the FROM line while a rebuild clears any: a note, no package, its ID by the image and the reference', () => {
    expect(out).toHaveLength(7);
    expect(byId(note)).toEqual({
      id: note,
      check: 'image',
      severity: 'note',
      area: 'image',
      rule: 'image/base-refresh',
      title: 'node:26-alpine has moved on: rebuilding clears 2 of 6 vulnerabilities in shop:latest',
      location: 'Dockerfile:14',
      file: 'Dockerfile',
      line: 14,
      fix: "Rebuild on today's node:26-alpine (scanboard --build, which pulls it), then re-scan: no change to the Dockerfile.",
      fixable: true,
      details: "today's node:26-alpine: alpine 3.25.1 · clears 1, 2",
    });
    // a public API: suppressions refer to it; the line and the digest aren't in it
    expect(note).toBe('image-deb4dbae');
    const moved = { ...comparison, base: { ...comparison.base, line: 20, image: `node:26-alpine@sha256:${'b'.repeat(64)}`, pinned: true } };
    expect(noteIdOf(moved)).toBe(note);
  });

  it('pinned by digest: the digest to move; nothing cleared, no note; no comparison, nothing changed', () => {
    const pinned = { ...comparison, base: { ...comparison.base, pinned: true } };
    const [first, ...rest] = compareWithBase(findings, [pinned]);
    expect(first.fix).toMatch(/^Cleared by moving Dockerfile's pinned digest of node:26-alpine to its current one, /);
    expect(rest.at(-1)).toMatchObject({
      title: 'node:26-alpine has moved on from the pinned digest: moving it clears 2 of 6 vulnerabilities in shop:latest',
    });
    expect(compareWithBase(findings.slice(2), [comparison])).toHaveLength(4);
    expect(compareWithBase(findings, [])).toBe(findings);
  });

  it('several images: each its note; a finding sorted differently in two images keeps its fix', () => {
    const worker: BaseComparison = { ...comparison, image: 'worker:latest', dockerfile: 'worker/Dockerfile', packages: new Map() };
    const both = { ...finding('1', 'busybox', '1.37.0-r35', '1.38.0-r10'), location: 'shop:latest, worker:latest: apk/busybox@1.37.0-r35' };
    const out2 = compareWithBase([both], [comparison, worker]);
    expect(out2[0].fix).toBe('the scanner’s advice'); // a rebuild clears it in shop, worker's own steps install it
    expect(out2.slice(1).map((f) => f.title)).toEqual([
      'node:26-alpine has moved on: rebuilding clears 1 of 1 vulnerability in shop:latest',
    ]);
  });
});
