/**
 * `scanboard assessment`: the vulnerability assessment report for stakeholders (src/assessment.mts), from the last
 * results: <dataDir>/security/assessment.html (A4, prints as it shows) and assessment.md, and with them
 * assessment.cdx.json, its vulnerable components and their vulnerabilities as a CycloneDX VDR (src/vdr.mts).
 *
 *   scanboard assessment           # from findings.json, as the last scan (or --report-only) wrote it
 *   scanboard assessment --open    # then open the HTML in the browser
 *
 * A scan and `--report-only` write the same files at their end (run.mts, through assessment-write.mts): this writes
 * them again, and opens the document. It runs no check: scan first. Suppressions edited since findings.json was written
 * aren't in it yet (said so): `scanboard --report-only` applies them. Exit code: 0 written · 2 no findings.json, or it
 * can't be read or written.
 */
import { existsSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';
import { readFindingsFile, writeAssessment, type AssessmentFiles } from './assessment-write.mjs';
import { openInBrowser } from './cli-steps.mjs';
import { CONFIG_FILE, loadProjectOrExit } from './config.mjs';

const USAGE = `Usage: scanboard assessment [--open]

  A vulnerability assessment report for stakeholders, from the last results (findings.json): assessment.html
  (A4, ready to print or save as PDF) and assessment.md, next to report.html, with assessment.cdx.json: the
  vulnerable components and their vulnerabilities as a CycloneDX 1.6 VDR. A scan and --report-only write them
  too, at their end: this writes them again, and opens the document. Runs no check.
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
const jsonPath = join(project.dirs.security, 'findings.json');
if (!existsSync(jsonPath)) {
  console.error(`No results yet (${jsonPath}): run scanboard first, then scanboard assessment.`);
  process.exit(2);
}
const data = readFindingsFile(jsonPath);
if ('problem' in data) {
  console.error(`${data.problem}${/can't be read/.test(data.problem) ? '.' : ':'} scanboard --report-only writes it again.`);
  process.exit(2);
}

let files: AssessmentFiles;
try {
  files = writeAssessment(project, data);
} catch (e) {
  console.error(`The assessment can't be written: ${(e as Error).message}`);
  process.exit(2);
}

const configPath = join(root, CONFIG_FILE);
if (existsSync(configPath) && statSync(configPath).mtimeMs > Date.parse(data.generatedAt))
  console.log(
    `Note: ${CONFIG_FILE} changed after the results were gathered (${data.generatedAt}): suppressions and escalations edited since aren't applied. scanboard --report-only applies them, and writes the assessment again.`,
  );
const open = data.open.length;
console.log(
  `Assessment of ${basename(root)}: ${open} open finding(s), from the results of ${new Date(data.generatedAt).toLocaleString('en-GB')}.`,
);
console.log(`\nReport:   ${files.htmlPath}${opts.open ? '' : '   (--open opens it in the browser; print it to save a PDF)'}`);
console.log(`          ${files.mdPath}`);
console.log(
  `VDR:      ${files.cdxPath}   (CycloneDX 1.6: ${files.components} vulnerable component(s), ${files.vulnerabilities} vulnerabilit${files.vulnerabilities === 1 ? 'y' : 'ies'})`,
);
if (opts.open) await openInBrowser(files.htmlPath);
