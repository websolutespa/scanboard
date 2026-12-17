# Code quality fixes (sonarqube, CodeQL's code-quality rules)

Only when the user asked for quality findings (`quality`, `sonarqube`, `codeql quality`).

A fix is a refactor: the behaviour must stay what it was unless the rule points at a real bug, and a test pins it
either way (SKILL.md step 3). Read the rule's page first; its compliant example is the usual fix. Commit with a subject
starting `quality:` instead of `security:`. Some rules need care:

- `sort()` without a compare function (S2871): a compare function that keeps the order the code relied on.
  `localeCompare` changes it (case, accents, locale): for strings that only need a stable order,
  `(a, b) => (a < b ? -1 : a > b ? 1 : 0)` is the default order made explicit; for numbers, `(a, b) => a - b` is a bug
  fix (the default sorts `10` before `9`): say so in the commit.
- Regular expressions that may backtrack (S5852): what matters is the input. A pattern run on a whole file, a request
  or anything an outsider controls gets rewritten (anchors, alternatives that can't overlap, a length limit checked
  first); one run only on short trusted strings (a version, a config key) is suppressed with that reason.
- Cognitive complexity, duplication and other maintainability rules: extract a function or share the duplicated block
  only when the result is clearly simpler, and keep the change to the flagged function. A large file or a function many
  findings point at is a refactoring to propose and escalate, not to do here.

Suppress, as for any finding, in `"suppressions"` with a reason, never with a `// NOSONAR` comment (it silences the
issue with no reason, no expiry and no record in scanboard).

In the summary: what the Code quality section's measures were before and after, when they moved (ratings, duplication,
the most complex files).
