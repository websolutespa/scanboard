# Dependency fixes: Composer packages (PHP)

For `audit` findings with `package.ecosystem` `packagist`. Work in the project's folder.

`composer update <pkg> --with-dependencies`, then check `composer.lock` has the fixed version. If it doesn't move:

- **Direct** (its `details` say so): raise its constraint in `composer.json` (`composer require <pkg>:^<fixed>`,
  `--dev` for a dev one).
- **Transitive:** `composer why <pkg>` shows what holds it back: upgrade that package (in `package.via`), or as a last
  resort require the fixed version directly, with a line in the commit naming the advisory.

Never hand-edit `composer.lock`.

**Abandoned** packages (rule `abandoned`, severity note): replacing one is a code change, not a version bump. Propose
it (the replacement the `fix` names) and escalate it, unless the user asked for it.

**Reachability** (triage evidence, SKILL.md step 2): the package's namespace (its `autoload` in
`vendor/<pkg>/composer.json`) in `use` statements and fully qualified names in the project's own sources, not
`vendor/`; for a transitive one, the package `composer why <pkg>` names. The class or function the advisory names,
when it names one.
