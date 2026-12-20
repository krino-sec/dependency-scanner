# Krino dependency scanner

A container image that reads a repository's lockfiles and writes a CycloneDX SBOM for each, which
[Krino](https://krinosec.com) matches against known vulnerabilities. It is being built, and isn't
released yet.

It runs [OSV-SCALIBR](https://github.com/google/osv-scalibr), and reads a few formats that
OSV-SCALIBR doesn't. It holds no vulnerability database and makes no network calls.

```sh
docker run --rm --network none --volume "$PWD:/repository" --workdir /repository \
  krino-dependency-scanner krino-dependency-scanner --output krino-sboms
```

## What it reads

| Ecosystem | Files |
| --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` |
| Python | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, `*requirements*.txt`, `pipdeptree.json`, `pipenv.graph.json` |
| Java | `gradle.lockfile`, `buildscript-gradle.lockfile`, `gradle.graph.txt`, `dependencies.lock`, `maven.graph.json` |
| Go | `go.mod` |
| Others | `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `gems.locked`, `packages.lock.json`, `conan.lock`, `pubspec.lock`, `Podfile.lock`, `Package.resolved` |

Maven has no lockfile, and Gradle's is optional. Generate one of these in an earlier job.

```sh
mvn org.apache.maven.plugins:maven-dependency-plugin:3.7.0:tree \
  -DoutputType=json -DoutputFile=maven.graph.json
./gradlew -q dependencies > gradle.graph.txt
```

Maven writes a file for every module. Gradle's command covers one project, so run it for each
subproject too, such as `./gradlew -q :lib:dependencies > lib/gradle.graph.txt`. A module with no
file gets a warning.

## What to expect

- It looks in every directory, except vendored ones such as `node_modules` and `vendor`.
- Development dependencies are included.
- If any lockfile can't be read, it fails and writes nothing. A file cut short between entries can
  still look whole in some formats, such as `yarn.lock` and `uv.lock`, so that may not be noticed.
- A requirement with no exact version is left out, with a warning.
- A project with a manifest but no lockfile is not read, with a warning.

## Development

```sh
uv sync
uv run prek install
```

Run the tests in the image's own Python, with its OSV-SCALIBR.

```sh
docker build --target test --tag scanner-test . && docker run --rm --network none scanner-test
```

`uv run pytest` is quicker, but skips the scan tests unless `scalibr` is on the path.

The first `FROM` in the `Dockerfile` sets the Python version. To upgrade, change it there and run
the tests, or merge Dependabot's pull request once its checks pass.

## Releases

Every merge to `main` is released from its Conventional Commits. `fix` and `perf` give a patch
release, and `feat` a minor one. Other types release nothing.

Releases stay on 0.x until the scanner is stable. Until then a breaking change is a minor release
too, so read the notes before upgrading.

Each release is an image for amd64 and arm64 at `ghcr.io/krino-sec/dependency-scanner`, with signed
provenance. Pin it by the digest in the release's notes, and check where it was built.

```sh
gh attestation verify --owner krino-sec oci://ghcr.io/krino-sec/dependency-scanner@sha256:...
```

## Licence

[Apache 2.0](LICENSE).
