# Dependency fixes: npm packages (Node)

For `audit` findings with `package.ecosystem` `npm`, and the image's npm packages. Work in the project's folder (the
finding's `location`, or `projects` in `scanboard.json`). Tell the package manager by the lockfile.

- **pnpm** (`pnpm-lock.yaml`). Direct: `pnpm up <pkg>@<fixed>`. Transitive: upgrade the direct dependency in
  `package.via` if a release carries the fix; else a pnpm override (`overrides:` in `pnpm-workspace.yaml`, or
  `pnpm.overrides` in `package.json`, wherever the project keeps them), with a comment naming the advisory. Then
  `pnpm install`.
- **npm** (`package-lock.json`). The finding's `fix` follows npm's own `fixAvailable`. Direct:
  `npm install <pkg>@<fixed>` (`-D` for a dev dependency). Transitive: upgrade the direct dependency the fix names (or
  in `package.via`); when the fix says `npm audit fix`, run it (with `--force` only when it says so: a major upgrade,
  read its changelog first); else an entry in `overrides` in `package.json`, named in the commit message since JSON has
  no comments. Then `npm install`.
- **yarn** (`yarn.lock`; `yarn --version` in the project's folder tells 1 from 2+). Direct: `yarn add <pkg>@^<fixed>`
  (`-D` for a dev dependency; yarn 1: `yarn upgrade <pkg>@^<fixed>` keeps it where it is). Transitive: upgrade the
  direct dependency in `package.via` (`yarn why <pkg>` shows the chain); else yarn 2+'s `yarn up -R <pkg>` when the
  ranges allow the fix; else an entry in `resolutions` in `package.json`, named in the commit message. Then
  `yarn install`.
- **bun** (`bun.lock`). Direct: `bun add <pkg>@^<fixed>` (`-d` for a dev dependency). Transitive: upgrade the direct
  dependency in `package.via`; `bun audit fix` when it reaches the fix within the ranges; else an entry in `overrides`
  in `package.json`, named in the commit message. Then `bun install`.

Never hand-edit a lockfile.

**Image npm packages.** A package under `usr/local/lib/node_modules/npm/…` is the npm the Node.js base image ships, not
the app's: a newer base image (`scanboard image --build` pulls it) or a newer Node.js tag fixes it, not the
project's lockfile.

**Reachability** (triage evidence, SKILL.md step 2): the package's name in `import`/`require` (`from '<pkg>'`,
`from '<pkg>/…'`, `require('<pkg>')`) in the project's own sources, not `node_modules`; for a transitive one, the
direct dependency in `package.via` instead. The function the advisory names, when it names one, called anywhere.
