/**
 * The assessment's files, from a findings.json: <dataDir>/security/assessment.html and assessment.md (the document:
 * src/assessment.mts) and assessment.cdx.json (its CycloneDX VDR: src/vdr.mts). A scan and `--report-only` write them
 * at their end, with the reports (run.mts); `scanboard assessment` writes them again on its own (assessment-run.mts).
 */
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, join, relative } from 'node:path';
import { buildAssessment, checkFindingsFile, renderAssessmentHtml, renderAssessmentMarkdown, type FindingsFile } from './assessment.mjs';
import { SCANBOARD_VERSION, type Project } from './config.mjs';
import { vdrOf } from './vdr.mjs';

/** A findings.json read from its file, or why it can't be used: an older or broken file never reads as "no findings". */
export function readFindingsFile(jsonPath: string): FindingsFile | { problem: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(jsonPath, 'utf8'));
  } catch (e) {
    return { problem: `${jsonPath} can't be read: ${(e as Error).message}` };
  }
  const data = checkFindingsFile(parsed);
  return typeof data === 'string' ? { problem: `${jsonPath} is not scanboard's findings (${data})` } : data;
}

export interface AssessmentFiles {
  htmlPath: string;
  mdPath: string;
  cdxPath: string;
  /** the VDR's counts */
  components: number;
  vulnerabilities: number;
}

/** Writes the three files next to findings.json. Throws when one can't be written (a folder in the way, no permission). */
export function writeAssessment(project: Project, data: FindingsFile): AssessmentFiles {
  const { root } = project;
  const out = project.dirs.security;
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
  const vdr = vdrOf(data, { project: basename(root), version: SCANBOARD_VERSION, generatedAt, serialNumber: `urn:uuid:${randomUUID()}` });

  const htmlPath = join(out, 'assessment.html');
  const mdPath = join(out, 'assessment.md');
  const cdxPath = join(out, 'assessment.cdx.json');
  writeFileSync(htmlPath, renderAssessmentHtml(assessment));
  writeFileSync(mdPath, renderAssessmentMarkdown(assessment));
  writeFileSync(cdxPath, `${JSON.stringify(vdr, null, 2)}\n`);
  return { htmlPath, mdPath, cdxPath, components: vdr.components.length, vulnerabilities: vdr.vulnerabilities.length };
}
