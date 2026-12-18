/**
 * The languages CodeQL analyzes for scanboard, one database each under <dataDir>/codeql/<language>/, and which
 * languages a repository's projects call for; with them "actions", GitHub Actions workflows, when the repository has
 * some. Kept free of side effects so it can be tested.
 */
import type { ProjectSpec } from './config.mjs';

export type CodeqlLanguage = 'javascript' | 'python' | 'csharp' | 'actions';

interface Language {
  /** in the reports and logs */
  label: string;
  /** `codeql database create --language` */
  cli: string;
  /** extra `database create` arguments */
  createArgs: string[];
  /** the query pack, downloaded when missing or old */
  pack: string;
  /** the security-extended suite in that pack */
  suite: string;
  /** its code-quality suite (codeql.quality): maintainability and reliability, no query in common with the other */
  qualitySuite: string;
  /** the files whose change means a rebuild; undefined: every file git sees */
  sources?: RegExp;
  /**
   * Beside the projects' languages, not one of them: when its database can't be built or queried and another
   * language is analyzed, it's reported as not analyzed and the scan goes on (alone, its failure is the scan's).
   */
  optional?: true;
}

export const CODEQL_LANGUAGES: Record<CodeqlLanguage, Language> = {
  javascript: {
    label: 'JavaScript/TypeScript',
    cli: 'javascript-typescript',
    createArgs: [],
    pack: 'codeql/javascript-queries',
    suite: 'codeql/javascript-queries:codeql-suites/javascript-security-extended.qls',
    qualitySuite: 'codeql/javascript-queries:codeql-suites/javascript-code-quality.qls',
    // it extracts HTML, JSON, YAML and more besides scripts: any file may matter, as in 0.2.0
  },
  python: {
    label: 'Python',
    cli: 'python',
    createArgs: [],
    pack: 'codeql/python-queries',
    suite: 'codeql/python-queries:codeql-suites/python-security-extended.qls',
    qualitySuite: 'codeql/python-queries:codeql-suites/python-code-quality.qls',
    sources: /\.pyi?$|(^|\/)(pyproject\.toml|setup\.(py|cfg)|requirements[^/]*\.txt)$/,
  },
  csharp: {
    label: 'C#',
    cli: 'csharp',
    // no build: the sources as they are, NuGet only for the dependencies' types
    createArgs: ['--build-mode=none'],
    pack: 'codeql/csharp-queries',
    suite: 'codeql/csharp-queries:codeql-suites/csharp-security-extended.qls',
    qualitySuite: 'codeql/csharp-queries:codeql-suites/csharp-code-quality.qls',
    sources: /\.(cs|cshtml|razor)$|\.(cs|fs|vb)proj$|\.slnx?$|(^|\/)(Directory\.[\w.]+|global\.json|nuget\.config)$/i,
  },
  actions: {
    label: 'GitHub Actions',
    cli: 'actions',
    createArgs: [],
    pack: 'codeql/actions-queries',
    suite: 'codeql/actions-queries:codeql-suites/actions-security-extended.qls',
    // no query in it yet (0.6.41): asked for all the same, as for the other languages
    qualitySuite: 'codeql/actions-queries:codeql-suites/actions-code-quality.qls',
    // what its extractor reads: workflows, the reusable ones checked out beside them, composite actions
    sources: /^\.github\/(workflows|reusable_workflows)\/.*\.ya?ml$|(^|\/)action\.ya?ml$|(^|\/)actions\.lock$/,
    optional: true,
  },
};

export const CODEQL_LANGUAGE_NAMES = Object.keys(CODEQL_LANGUAGES) as CodeqlLanguage[];

/**
 * The languages to analyze for these projects. node: JavaScript/TypeScript; python: Python; dotnet: C# (without a
 * build); php: none, CodeQL has no PHP (the check says so); wordpress: JavaScript, its themes' and plugins' scripts.
 * No project detected: JavaScript, as 0.2.0 always did.
 * `workflows`: the repository has GitHub Actions workflows (config.mts hasWorkflows): "actions" too, last.
 */
export function codeqlLanguages(projects: ProjectSpec[], workflows = false): CodeqlLanguage[] {
  const found = new Set<CodeqlLanguage>(workflows ? ['actions'] : []);
  if (!projects.length) found.add('javascript');
  for (const p of projects) {
    if (p.type === 'node' || p.type === 'wordpress') found.add('javascript');
    if (p.type === 'python') found.add('python');
    if (p.type === 'dotnet') found.add('csharp');
  }
  return CODEQL_LANGUAGE_NAMES.filter((l) => found.has(l));
}
