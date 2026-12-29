# AGENTS.md

The public container image behind Krino's dependency scanning components. It runs in customers'
pipelines, on repositories it can't trust. A flaw here is a flaw in theirs.

## Rules

- Pin every action, image and tool by commit SHA, digest or checksum, to a release at least two weeks
  old.
- No npm package runs in a job that can write to the repository or the registry.
- No Krino credentials and no network calls. Package names never leave the customer's CI.
- No input may drop findings. Anything left out gets a warning in the log.
- A lockfile that can't be read in full fails the scan, and no SBOM is written. A package left out
  looks fixed.
- File names and contents are untrusted. Log them only through `log.py`.
- No runtime dependencies beyond Python's standard library and OSV-SCALIBR.
- How packages relate is extra. A lockfile that can't say, or a manifest that can't be read, never
  fails a scan. A package wrongly called development only is put off, so any doubt is left unknown.
- Test data is synthetic, with invented names. Never copy GitLab's analyser or its fixtures, which
  are under its EE licence.

## The contract

Krino and the components on both forges rely on these. Changing one is a breaking change.

- Each file is named `krino-sbom-<name>.cdx.json`.
- Each names its lockfile in the metadata property `krino:lockfile:path`.
- Each component has a purl with a version.
- `metadata.component` is the project, and its entry in `dependencies` lists the direct packages.
  Both are left out when those aren't known.
- A component's `krino:relation` property is `direct` or `transitive`, and its `krino:scope` is
  `production` or `development`. Each is left out when it isn't known, never guessed.
- A repository with no lockfiles gives `krino-sbom-none.cdx.json`, with no components and no lockfile.

## Conventions

- British English. Wrap at 100 characters.
- Conventional Commits. Each commit lands on `main` as written and decides the release.
- No squashing. Rebase onto `main` and keep the history linear.
