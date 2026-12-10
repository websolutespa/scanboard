/**
 * The languages CodeQL analyzes for scanboard, one database each under <dataDir>/codeql/<language>/, and which
 * languages a repository's projects call for. Kept free of side effects so it can be tested.
 */
import type { ProjectSpec } from './config.mjs';

export type CodeqlLanguage = 'javascript' | 'python' | 'csharp';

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
};

export const CODEQL_LANGUAGE_NAMES = Object.keys(CODEQL_LANGUAGES) as CodeqlLanguage[];

/**
 * The languages to analyze for these projects. node: JavaScript/TypeScript; python: Python; dotnet: C# (without a
 * build); php: none, CodeQL has no PHP (the check says so). No project detected: JavaScript, as 0.2.0 always did.
 */
export function codeqlLanguages(projects: ProjectSpec[]): CodeqlLanguage[] {
  if (!projects.length) return ['javascript'];
  const found = new Set<CodeqlLanguage>();
  for (const p of projects) {
    if (p.type === 'node') found.add('javascript');
    if (p.type === 'python') found.add('python');
    if (p.type === 'dotnet') found.add('csharp');
  }
  return CODEQL_LANGUAGE_NAMES.filter((l) => found.has(l));
}
