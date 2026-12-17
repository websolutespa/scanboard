# Dependency fixes: PyPI packages (Python)

For `audit` findings with `package.ecosystem` `pypi`, and the image's Python packages. Work in the project's folder.

- **uv** (`uv.lock`): `uv lock --upgrade-package <pkg>`. If a constraint in `pyproject.toml` holds it back, raise it
  (a direct dependency), or add `"<pkg>>=<fixed>"` to `[tool.uv] constraint-dependencies` with a comment naming the
  advisory (a transitive one). Then `uv sync`.
- **Requirements files**: raise the pin in the file that holds it, or upgrade the package that pulls it in.
- **Pipenv** (`Pipfile.lock`): change the Pipfile and lock again with the project's tool.

Never hand-edit a lockfile.

**Reachability** (triage evidence, SKILL.md step 2): the package's import name (often not its distribution name:
`PyYAML` is `yaml`, `Pillow` is `PIL`, `beautifulsoup4` is `bs4`) in `import <name>` / `from <name>` in the
project's own sources, not a virtual environment. For a transitive one, the package that pulls it in
(`uv tree --invert --package <pkg>`, or `pipdeptree -r -p <pkg>`). The function the advisory names, when it names one.
