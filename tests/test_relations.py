"""How packages relate, from synthetic lockfiles and the manifests beside them."""

import json
from pathlib import Path

import pytest

from krino_dependency_scanner import blocks, sbom
from krino_dependency_scanner.manifests import Manifests
from krino_dependency_scanner.model import Lockfile, Package
from krino_dependency_scanner.readers import configuration_scope, relate

type Found = dict[str, str]


def _relate(
    root: Path, name: str, text: str, listed: str, kind: str = "npm", **manifests: str
) -> Lockfile:
    """Relate the packages `listed`, as `name@version` words."""
    for path, content in manifests.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(content)
    lockfile = Lockfile(name, {Package(kind, *p.rsplit("@", 1)) for p in listed.split()})
    relate(lockfile, text, Manifests(root, name))
    return lockfile


def _shown(lockfile: Lockfile) -> Found:
    """Each package's relation and scope, with `?` for one that isn't known."""
    return {
        f"{p.name}@{p.version}": " ".join(
            (
                "direct"
                if p in lockfile.direct
                else "transitive"
                if p in lockfile.transitive
                else "?",
                lockfile.scopes.get(p, "?"),
            )
        )
        for p in sorted(lockfile.packages)
    }


def _npm(root: dict, **packages: dict) -> str:
    return json.dumps(
        {"packages": {"": root, **{f"node_modules/{k}": v for k, v in packages.items()}}}
    )


def test_npm_takes_the_scope_npm_states(tmp_path: Path) -> None:
    text = _npm(
        {"dependencies": {"a": "1", "alias": "npm:real@1"}, "devDependencies": {"b": "1"}},
        **{
            "a": {"version": "1.0", "dependencies": {"c": "2"}, "license": "MIT"},
            "a/node_modules/c": {"version": "2.0", "devOptional": True},
            "b": {"version": "1.0", "dev": True, "dependencies": {"c": "1"}},
            "c": {"version": "1.0", "dev": True},
            "alias": {"name": "real", "version": "1.0"},
            "stray": {"version": "1.0", "extraneous": True},
        },
    )
    listed = "a@1.0 b@1.0 c@1.0 c@2.0 real@1.0 stray@1.0"
    lockfile = _relate(tmp_path, "package-lock.json", text, listed)
    assert _shown(lockfile) == {
        "a@1.0": "direct production",
        "b@1.0": "direct development",
        "c@1.0": "transitive development",
        "c@2.0": "transitive production",
        "real@1.0": "direct production",
        "stray@1.0": "? ?",
    }
    assert lockfile.edges[Package("npm", "a", "1.0")] == {Package("npm", "c", "2.0")}
    assert lockfile.licences == {Package("npm", "a", "1.0"): ("MIT",)}


def test_npm_reads_every_workspace_as_the_project(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "packages": {
                "": {"workspaces": ["packages/*"]},
                "packages/web": {"name": "web", "dependencies": {"a": "1"}},
                "node_modules/web": {"resolved": "packages/web", "link": True},
                "node_modules/a": {"version": "1.0"},
            }
        }
    )
    lockfile = _relate(tmp_path, "package-lock.json", text, "a@1.0")
    assert _shown(lockfile) == {"a@1.0": "direct production"}


def test_an_old_npm_lockfile_needs_its_manifest(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "dependencies": {
                "a": {"version": "1.0", "requires": {"b": "1"}},
                "b": {"version": "1.0"},
            }
        }
    )
    without = _relate(tmp_path, "package-lock.json", text, "a@1.0 b@1.0")
    assert _shown(without) == {"a@1.0": "? production", "b@1.0": "? production"}
    manifest = {"package.json": '{"dependencies": {"a": "^1"}}'}
    lockfile = _relate(tmp_path, "package-lock.json", text, "a@1.0 b@1.0", **manifest)
    assert _shown(lockfile) == {"a@1.0": "direct production", "b@1.0": "transitive production"}


YARN = """# yarn lockfile v1

"a@^1.0", a@~1.0:
  version "1.0"
  dependencies:
    c "^1.0"

b@^1.0:
  version "1.0"
  dependencies:
    c "^1.0"
    d "^2.0"

c@^1.0:
  version "1.0"

d@^1.0:
  version "1.0"

d@^2.0:
  version "2.0"
"""
YARN_LISTED = "a@1.0 b@1.0 c@1.0 d@1.0 d@2.0"


def test_yarn_reads_its_workspaces_and_production_wins(tmp_path: Path) -> None:
    lockfile = _relate(
        tmp_path,
        "yarn.lock",
        YARN,
        YARN_LISTED,
        **{
            "package.json": '{"workspaces": ["packages/*"], "devDependencies": {"b": "^1.0"}}',
            "packages/web/package.json": (
                '{"dependencies": {"a": "~1.0"}, "devDependencies": {"d": "^1.0"},'
                ' "peerDependencies": {"d": "*"}}'
            ),
        },
    )
    assert _shown(lockfile) == {
        "a@1.0": "direct production",
        "b@1.0": "direct development",
        "c@1.0": "transitive production",
        "d@1.0": "direct development",
        "d@2.0": "transitive development",
    }


def test_yarn_gives_up_rather_than_guess_between_versions(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="several versions of d"):
        _relate(
            tmp_path,
            "yarn.lock",
            YARN,
            YARN_LISTED,
            **{"package.json": '{"dependencies": {"d": "^3.0"}}'},
        )


def test_a_yarn_workspace_is_not_its_published_namesake(tmp_path: Path) -> None:
    lockfile = _relate(
        tmp_path,
        "yarn.lock",
        YARN,
        YARN_LISTED,
        **{
            "package.json": '{"workspaces": {"packages": ["*"]}, "dependencies": {"d": "^3.0"}}',
            "d/package.json": '{"name": "d", "dependencies": {"b": "^1.0"}}',
        },
    )
    assert _shown(lockfile)["b@1.0"] == "direct production"
    assert _shown(lockfile)["d@1.0"] == "? ?"
    assert _shown(lockfile)["d@2.0"] == "transitive production"


@pytest.mark.parametrize("pattern", ["../outside/*", "/etc", "!packages/a"])
def test_a_workspace_outside_the_repository_is_not_followed(pattern: str, tmp_path: Path) -> None:
    manifest = {"package.json": json.dumps({"workspaces": [pattern]})}
    with pytest.raises(ValueError, match="could not follow the workspace"):
        _relate(tmp_path, "yarn.lock", YARN, YARN_LISTED, **manifest)


def test_a_linked_manifest_is_not_read(tmp_path: Path) -> None:
    root = tmp_path / "repository"
    root.mkdir()
    (tmp_path / "secret.json").write_text('{"dependencies": {"a": "~1.0"}}')
    (root / "package.json").symlink_to(tmp_path / "secret.json")
    assert Manifests(root, "yarn.lock").json("package.json") is None


BERRY = """__metadata:
  version: 8

"a@npm:^1.0":
  version: 1.0
  resolution: "a@npm:1.0"
  dependencies:
    c: "npm:^1.0"
  checksum: 10c0/aa

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "npm:^1.0"
    b: "catalog:"
  languageName: unknown

"b@npm:^2.0":
  version: 2.0
  resolution: "b@npm:2.0"

"b@npm:^1.0":
  version: 1.0
  resolution: "b@npm:1.0"

"c@npm:3.0":
  version: 3.0
  resolution: "c@npm:3.0"

"c@npm:4.0":
  version: 4.0
  resolution: "c@npm:4.0"
"""


def test_yarn_berry_follows_catalogs_and_resolutions(tmp_path: Path) -> None:
    lockfile = _relate(
        tmp_path,
        "yarn.lock",
        BERRY,
        "a@1.0 b@1.0 b@2.0 c@3.0 c@4.0",
        **{
            "package.json": (
                '{"dependencies": {"a": "^1.0"}, "devDependencies": {"b": "catalog:"},'
                ' "resolutions": {"c": "3.0"}}'
            ),
            ".yarnrc.yml": "catalog:\n  b: ^2.0\n",
        },
    )
    assert _shown(lockfile) == {
        "a@1.0": "direct production",
        "b@1.0": "? ?",
        "b@2.0": "direct development",
        "c@3.0": "transitive production",
        "c@4.0": "? ?",
    }


def test_yarn_berry_finds_the_patched_version(tmp_path: Path) -> None:
    text = """__metadata:
  version: 8
"a@npm:1.0":
  version: 1.0
  resolution: "a@npm:1.0"
"a@patch:a@npm%3A1.0#./fix.patch::locator=app%40workspace%3A.":
  version: 1.1
  resolution: "a@patch:a@npm%3A1.0#./fix.patch::version=1.1&hash=aa"
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "patch:a@1.0#./fix.patch"
"""
    assert _shown(_relate(tmp_path, "yarn.lock", text, "a@1.0 a@1.1")) == {
        "a@1.0": "? ?",
        "a@1.1": "direct ?",
    }


PNPM_9 = """---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0
        version: 12.0.0
packages:
  pnpm@12.0.0:
    resolution: {integrity: sha512-aa==}
snapshots:
  pnpm@12.0.0: {}
---
lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      alias:
        specifier: npm:b@^1.0
        version: b@1.0
  packages/web:
    dependencies:
      a:
        specifier: ^1.0
        version: 1.0(c@1.0)
      lib:
        specifier: workspace:*
        version: link:../lib
packages:
  a@1.0:
    resolution: {integrity: sha512-aa==}
    deprecated: |-
      Use another: this one is old

      - really
snapshots:
  ? a@1.0(c@1.0)
  : dependencies:
      c: 1.0
    optionalDependencies:
      '@s/d': 1.0
  b@1.0:
    dependencies:
      c: 1.0
  c@1.0: {}
  '@s/d@1.0': {}
"""


def test_pnpm_reads_the_document_of_the_project(tmp_path: Path) -> None:
    listed = "a@1.0 b@1.0 c@1.0 @s/d@1.0 pnpm@12.0.0"
    assert _shown(_relate(tmp_path, "pnpm-lock.yaml", PNPM_9, listed)) == {
        "@s/d@1.0": "transitive production",
        "a@1.0": "direct production",
        "b@1.0": "direct development",
        "c@1.0": "transitive production",
        "pnpm@12.0.0": "? ?",
    }


def test_pnpm_5_keeps_peers_after_an_underscore(tmp_path: Path) -> None:
    text = """lockfileVersion: 5.4
specifiers:
  '@s/a': ^1.0
dependencies:
  '@s/a': 1.0_c@1.0
packages:
  /@s/a/1.0_c@1.0:
    dependencies:
      c: 1.0
    dev: false
  /c/1.0:
    dev: false
"""
    assert _shown(_relate(tmp_path, "pnpm-lock.yaml", text, "@s/a@1.0 c@1.0")) == {
        "@s/a@1.0": "direct production",
        "c@1.0": "transitive production",
    }


def test_bun_does_not_count_an_optional_peer(tmp_path: Path) -> None:
    text = """{
      "workspaces": {
        "": {"dependencies": {"a": "1",}, "devDependencies": {"t": "1"},},
        "packages/web": {"name": "web", "dependencies": {"c": "2"}},
      },
      "packages": {
        "a": ["a@1.0", "", {"peerDependencies": {"t": "*"}, "optionalPeers": ["t"]}, "sha"],
        "c": ["c@1.0", "", {}, "sha,}"],
        "web": ["web@workspace:packages/web"],
        "web/c": ["c@2.0", "", {}, "sha"],
        "t": ["t@1.0", "", {"dependencies": {"c": "1"}}, "sha"],
      },
    }"""
    assert _shown(_relate(tmp_path, "bun.lock", text, "a@1.0 c@1.0 c@2.0 t@1.0")) == {
        "a@1.0": "direct production",
        "c@1.0": "transitive development",
        "c@2.0": "direct production",
        "t@1.0": "direct development",
    }


def test_uv_counts_an_extra_only_where_it_is_asked_for(tmp_path: Path) -> None:
    text = """
[[package]]
name = "app"
version = "0.1"
source = { editable = "." }
dependencies = [{ name = "a", extra = ["fast"] }]
[package.dev-dependencies]
dev = [{ name = "b" }]
deploy = [{ name = "e" }]
[[package]]
name = "a"
version = "1.0"
[package.optional-dependencies]
fast = [{ name = "c" }]
slow = [{ name = "d" }]
[[package]]
name = "b"
version = "1.0"
dependencies = [{ name = "d" }]
[[package]]
name = "c"
version = "1.0"
[[package]]
name = "d"
version = "1.0"
[[package]]
name = "e"
version = "1.0"
"""
    listed = "a@1.0 b@1.0 c@1.0 d@1.0 e@1.0"
    assert _shown(_relate(tmp_path, "uv.lock", text, listed, "pypi")) == {
        "a@1.0": "direct production",
        "b@1.0": "direct development",
        "c@1.0": "transitive production",
        "d@1.0": "transitive development",
        "e@1.0": "direct ?",
    }


POETRY = """
[[package]]
name = "A-Lib"
version = "1.0"
{a}
[package.dependencies]
b = {{version = ">=1", optional = true}}
c = ">=1"
[package.extras]
fast = ["b (>=1)"]
[[package]]
name = "b"
version = "1.0"
{b}
[[package]]
name = "c"
version = "1.0"
{c}
"""


@pytest.mark.parametrize(
    ("a", "b", "c"),
    [
        ('groups = ["main"]', 'groups = ["dev"]', 'groups = ["dev", "main"]'),
        ('category = "main"', 'category = "dev"', 'category = "main"'),
        ("", "", ""),
    ],
)
def test_poetry_reads_what_it_asks_for_from_its_manifest(
    a: str, b: str, c: str, tmp_path: Path
) -> None:
    manifest = """
[tool.poetry.dependencies]
python = "^3.12"
a_lib = "^1.0"
[tool.poetry.group.dev.dependencies]
b = "*"
"""
    text = POETRY.format(a=a, b=b, c=c)
    lockfile = _relate(
        tmp_path,
        "poetry.lock",
        text,
        "a-lib@1.0 b@1.0 c@1.0",
        "pypi",
        **{"pyproject.toml": manifest},
    )
    assert _shown(lockfile) == {
        "a-lib@1.0": "direct production",
        "b@1.0": "direct development",
        "c@1.0": "transitive production",
    }


def test_a_group_that_does_not_say_what_it_is_for_is_not_known(tmp_path: Path) -> None:
    text = POETRY.format(a='groups = ["main"]', b='groups = ["workers"]', c='groups = ["dev", "x"]')
    assert _shown(_relate(tmp_path, "poetry.lock", text, "a-lib@1.0 b@1.0 c@1.0", "pypi")) == {
        "a-lib@1.0": "? production",
        "b@1.0": "? ?",
        "c@1.0": "? ?",
    }


def test_pdm_joins_a_package_with_its_extras(tmp_path: Path) -> None:
    text = """
[[package]]
name = "a"
version = "1.0"
groups = ["default"]
[[package]]
name = "a"
version = "1.0"
extras = ["fast"]
groups = ["default"]
dependencies = ["a==1.0", "b>=1"]
[[package]]
name = "b"
version = "1.0"
groups = ["default", "test"]
"""
    manifest = {"pyproject.toml": '[project]\ndependencies = ["a[fast]>=1"]\n'}
    assert _shown(_relate(tmp_path, "pdm.lock", text, "a@1.0 b@1.0", "pypi", **manifest)) == {
        "a@1.0": "direct production",
        "b@1.0": "transitive production",
    }


def test_pipenv_says_what_was_not_asked_for(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "default": {"a": {"version": "==1.0"}, "b": {"version": "==1.0"}},
            "develop": {"b": {"version": "==1.0"}, "c": {"version": "==1.0"}},
        }
    )
    manifest = {"Pipfile": '[packages]\nA = "*"\n[dev-packages]\nc = "*"\n'}
    lockfile = _relate(tmp_path, "Pipfile.lock", text, "a@1.0 b@1.0 c@1.0", "pypi", **manifest)
    assert _shown(lockfile) == {
        "a@1.0": "direct production",
        "b@1.0": "transitive production",
        "c@1.0": "direct development",
    }
    assert lockfile.edges == {}


def test_requirements_are_related_by_their_via_comments(tmp_path: Path) -> None:
    text = """
a[fast]==1.0 \\
    --hash=sha256:aa
    # via
    #   -r requirements.in
    #   b
b==1.0  # via app (pyproject.toml)
c==1.0
    # via
    #   -c limits.txt
    #   a
d==1.0
"""
    listed = "a@1.0 b@1.0 c@1.0 d@1.0"
    assert _shown(_relate(tmp_path, "requirements.txt", text, listed, "pypi")) == {
        "a@1.0": "direct ?",
        "b@1.0": "direct ?",
        "c@1.0": "transitive ?",
        "d@1.0": "? ?",
    }


def test_go_marks_what_the_module_does_not_import(tmp_path: Path) -> None:
    text = """module example.invalid/app
require example.invalid/a v1.0.0
require (
	example.invalid/b v1.0.0 // indirect
	example.invalid/c v1.0.0 // indirect; kept back
)
replace example.invalid/a v1.0.0 => example.invalid/fork v1.1.0
"""
    listed = (
        "example.invalid/fork@1.1.0 example.invalid/b@1.0.0 example.invalid/c@1.0.0"
        " example.invalid/sum@1.0.0"
    )
    assert _shown(_relate(tmp_path, "go.mod", text, listed, "golang")) == {
        "example.invalid/b@1.0.0": "transitive ?",
        "example.invalid/c@1.0.0": "transitive ?",
        "example.invalid/fork@1.1.0": "direct ?",
        "example.invalid/sum@1.0.0": "transitive ?",
    }


CARGO = """
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["a 1.0.0", "b", "lib"]
[[package]]
name = "lib"
version = "0.1.0"
dependencies = ["c"]
[[package]]
name = "a"
version = "1.0.0"
source = "registry+x"
[[package]]
name = "a"
version = "2.0.0"
source = "registry+x"
[[package]]
name = "b"
version = "1.0.0"
source = "registry+x"
dependencies = ["a 2.0.0 (registry+x)"]
[[package]]
name = "c"
version = "1.0.0"
source = "registry+x"
"""


def test_cargo_reads_scopes_from_each_manifest(tmp_path: Path) -> None:
    lockfile = _relate(
        tmp_path,
        "Cargo.lock",
        CARGO,
        "app@0.1.0 lib@0.1.0 a@1.0.0 a@2.0.0 b@1.0.0 c@1.0.0",
        "cargo",
        **{
            "Cargo.toml": """
[package]
name = "app"
[dependencies]
lib = { path = "lib" }
[build-dependencies]
a = "1"
[dev-dependencies]
renamed.workspace = true
[workspace.dependencies]
renamed = { package = "b", version = "1" }
""",
            "lib/Cargo.toml": '[package]\nname = "lib"\n[target.x.dev-dependencies]\nc = "1"\n',
        },
    )
    assert _shown(lockfile) == {
        "a@1.0.0": "direct production",
        "a@2.0.0": "transitive development",
        "app@0.1.0": "? ?",
        "b@1.0.0": "direct development",
        "c@1.0.0": "direct development",
        "lib@0.1.0": "? ?",
    }


def test_composer_follows_what_replaces_or_provides_a_package(tmp_path: Path) -> None:
    def package(name: str, **more: object) -> dict:
        return {"name": name, "version": "1.0", "license": ["MIT", "GPL-2.0-only"], **more}

    text = json.dumps(
        {
            "packages": [
                package("kw/a", require={"php": ">=8", "kw/virtual": "*"}),
                package("kw/b", provide={"kw/virtual": "1"}),
            ],
            "packages-dev": [package("kw/c")],
        }
    )
    manifest = {"composer.json": '{"require": {"KW/a": "*"}, "require-dev": {"kw/c": "*"}}'}
    listed = "kw/a@1.0 kw/b@1.0 kw/c@1.0"
    lockfile = _relate(tmp_path, "composer.lock", text, listed, "composer", **manifest)
    assert _shown(lockfile) == {
        "kw/a@1.0": "direct production",
        "kw/b@1.0": "transitive production",
        "kw/c@1.0": "direct development",
    }
    assert lockfile.licences[Package("composer", "kw/a", "1.0")] == ("MIT", "GPL-2.0-only")


def test_bundler_sees_through_a_local_gem(tmp_path: Path) -> None:
    text = """PATH
  remote: .
  specs:
    kw-app (0.1)
      a (~> 1.0)

GEM
  remote: https://rubygems.org/
  specs:
    a (1.0)
      b (>= 1)
    b (1.0-x86_64-linux)

DEPENDENCIES
  kw-app!
"""
    listed = "a@1.0 b@1.0-x86_64-linux kw-app@0.1"
    assert _shown(_relate(tmp_path, "Gemfile.lock", text, listed, "gem")) == {
        "a@1.0": "direct ?",
        "b@1.0-x86_64-linux": "transitive ?",
        "kw-app@0.1": "? ?",
    }


def test_nuget_sees_through_a_project_in_each_framework(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "dependencies": {
                "net8.0": {
                    "Kw.A": {"type": "Direct", "resolved": "1.0", "dependencies": {"kw.b": "1"}},
                    "Kw.B": {"type": "CentralTransitive", "resolved": "1.0"},
                    "kw.lib": {"type": "Project", "dependencies": {"Kw.B": "1"}},
                }
            }
        }
    )
    assert _shown(_relate(tmp_path, "packages.lock.json", text, "Kw.A@1.0 Kw.B@1.0", "nuget")) == {
        "Kw.A@1.0": "direct ?",
        "Kw.B@1.0": "transitive ?",
    }


def test_gradle_does_not_count_a_constraint_or_an_unknown_configuration(tmp_path: Path) -> None:
    text = r"""
runtimeClasspath - Runtime classpath of source set 'main'.
+--- kw:a:1.0
|    \--- kw:b:1.0
\--- kw:c:1.0 (c)

testRuntimeClasspath - Runtime classpath of source set 'test'.
+--- kw:c:1.0
\--- kw:d:1.0

special
\--- kw:d:1.0
"""
    listed = "kw:a@1.0 kw:b@1.0 kw:c@1.0 kw:d@1.0"
    assert _shown(_relate(tmp_path, "gradle.graph.txt", text, listed, "maven")) == {
        "kw:a@1.0": "direct production",
        "kw:b@1.0": "transitive production",
        "kw:c@1.0": "direct development",
        "kw:d@1.0": "direct ?",
    }


@pytest.mark.parametrize(
    ("name", "scope"),
    [
        ("runtimeClasspath", "production"),
        ("releaseRuntimeClasspath", "production"),
        ("testCompileClasspath", "development"),
        ("debugUnitTestRuntimeClasspath", "development"),
        ("androidTestImplementation", "development"),
        ("testimonialsApi", None),
        ("annotationProcessor", None),
        ("classpath", None),
    ],
)
def test_a_configuration_is_known_by_gradles_own_names(name: str, scope: str | None) -> None:
    assert configuration_scope(name) == scope


def test_pub_does_not_say_whether_production_uses_a_development_dependency(tmp_path: Path) -> None:
    text = """packages:
  a:
    dependency: "direct main"
    version: "1.0"
  b:
    dependency: "direct dev"
    version: "1.0"
  c:
    dependency: transitive
    version: "1.0"
"""
    assert _shown(_relate(tmp_path, "pubspec.lock", text, "a@1.0 b@1.0 c@1.0", "pub")) == {
        "a@1.0": "direct production",
        "b@1.0": "direct ?",
        "c@1.0": "transitive ?",
    }


def test_the_sbom_says_only_what_is_known(tmp_path: Path) -> None:
    text = _npm({"dependencies": {"a": "1"}}, a={"version": "1.0", "license": "MIT"})
    lockfile = _relate(tmp_path, "package-lock.json", text, "a@1.0 b@1.0")
    document = sbom.document(lockfile)
    a, b = document["components"]
    assert a["properties"] == [
        {"name": "krino:relation", "value": "direct"},
        {"name": "krino:scope", "value": "production"},
    ]
    assert a["licenses"] == [{"license": {"name": "MIT"}}]
    assert "properties" not in b
    assert document["metadata"]["component"]["bom-ref"] == "project"
    assert document["dependencies"] == [{"ref": "project", "dependsOn": ["pkg:npm/a@1.0"]}]


def test_a_lockfile_that_says_nothing_has_no_root() -> None:
    document = sbom.document(Lockfile("pylock.toml", {Package("pypi", "a", "1.0")}))
    assert "dependencies" not in document
    assert "component" not in document["metadata"]


@pytest.mark.parametrize("text", ["a: 1\n   b: 2", "a", "a: 1\na: 2", "- a", "a: 'b", 'a: "b'])
def test_yaml_that_cannot_be_placed_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match=r".*"):
        blocks.parse(text)
