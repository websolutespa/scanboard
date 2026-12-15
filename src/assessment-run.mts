/**
 * `scanboard assessment`: the vulnerability assessment report for stakeholders (src/assessment.mts), from the last
 * results: <dataDir>/security/assessment.html (A4, prints as it shows) and assessment.md, and with them
 * assessment.cdx.json, its vulnerable components and their vulnerabilities as a CycloneDX VDR (src/vdr.mts).
 *
 *   scanboard assessment           # from findings.json, as the last scan (or --report-only) wrote it
 *   scanboard assessment --open    # then open the HTML in the browser
 *
 * It runs no check: scan first. Suppressions edited since findings.json was written aren't in it yet (said so):
 * `scanboard --report-only` applies them. Exit code: 0 written · 2 no findings.json, or it can't be read or written.
 */
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { basename, join, relative } from 'node:path';
import { parseArgs } from 'node:util';
import { buildAssessment, checkFindingsFile, renderAssessmentHtml, renderAssessmentMarkdown } from './assessment.mjs';
import { openInBrowser } from './cli-steps.mjs';
import { CONFIG_FILE, loadProjectOrExit, SCANBOARD_VERSION } from './config.mjs';
import { vdrOf } from './vdr.mjs';

const USAGE = `Usage: scanboard assessment [--open]

  A vulnerability assessment report for stakeholders, from the last results (findings.json): assessment.html
  (A4, ready to print or save as PDF) and assessment.md, next to report.html, with assessment.cdx.json: the
  vulnerable components and their vulnerabilities as a CycloneDX 1.6 VDR. Runs no check: scan first.
  --open       open the HTML in the browser
  -h, --help`;

let opts: { open?: boolean; help?: boolean };
try {
  opts = parseArgs({ args: process.argv.slice(3), options: { open: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (opts.help) {
  console.log(USAGE);
  process.exit(0);
}

const project = loadProjectOrExit();
const { root } = project;
const out = project.dirs.security;
const jsonPath = join(out, 'findings.json');
if (!existsSync(jsonPath)) {
  console.error(`No results yet (${jsonPath}): run scanboard first, then scanboard assessment.`);
  process.exit(2);
}
let parsed: unknown;
try {
  parsed = JSON.parse(readFileSync(jsonPath, 'utf8'));
} catch (e) {
  console.error(`${jsonPath} can't be read: ${(e as Error).message}. scanboard --report-only writes it again.`);
  process.exit(2);
}
const data = checkFindingsFile(parsed);
if (typeof data === 'string') {
  console.error(`${jsonPath} is not scanboard's findings (${data}): scanboard --report-only writes it again.`);
  process.exit(2);
}

// the images the image checks read, as their target names them: image `shop:latest` built …; image `worker:1` built …
// (no docker needed); not the ones it says weren't built
const images = data.checks
  .filter((c) => (c.check === 'scout' || c.check === 'trivy') && (c.status === 'clean' || c.status === 'findings'))
  .map((c) =>
    (c.target ?? '')
      .split('; ')
      .filter((part) => !/ not built /.test(part))
      .map((part) => /`([^`]+)`/.exec(part)?.[1])
      .filter((n): n is string => !!n),
  )
  .find((names) => names.length);
const generatedAt = Date.now();
const assessment = buildAssessment(data, {
  project: basename(root),
  version: SCANBOARD_VERSION,
  generatedAt,
  projects: project.projects,
  images,
  outDir: relative(root, out).replace(/\\/g, '/') || '.',
});

const htmlPath = join(out, 'assessment.html');
const mdPath = join(out, 'assessment.md');
const cdxPath = join(out, 'assessment.cdx.json');
const vdr = vdrOf(data, { project: basename(root), version: SCANBOARD_VERSION, generatedAt, serialNumber: `urn:uuid:${randomUUID()}` });
try {
  writeFileSync(htmlPath, renderAssessmentHtml(assessment));
  writeFileSync(mdPath, renderAssessmentMarkdown(assessment));
  writeFileSync(cdxPath, `${JSON.stringify(vdr, null, 2)}\n`);
} catch (e) {
  console.error(`The assessment can't be written: ${(e as Error).message}`);
  process.exit(2);
}

const configPath = join(root, CONFIG_FILE);
if (existsSync(configPath) && statSync(configPath).mtimeMs > Date.parse(data.generatedAt))
  console.log(
    `Note: ${CONFIG_FILE} changed after the results were gathered (${data.generatedAt}): suppressions edited since aren't applied. scanboard --report-only, then scanboard assessment again.`,
  );
const open = data.open.length;
console.log(
  `Assessment of ${basename(root)}: ${open} open finding(s), from the results of ${new Date(data.generatedAt).toLocaleString('en-GB')}.`,
);
console.log(`\nReport:   ${htmlPath}${opts.open ? '' : '   (--open opens it in the browser; print it to save a PDF)'}`);
console.log(`          ${mdPath}`);
console.log(
  `VDR:      ${cdxPath}   (CycloneDX 1.6: ${vdr.components.length} vulnerable component(s), ${vdr.vulnerabilities.length} vulnerabilit${vdr.vulnerabilities.length === 1 ? 'y' : 'ies'})`,
);
if (opts.open) await openInBrowser(htmlPath);
