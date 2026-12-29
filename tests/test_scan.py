"""Whole scans of synthetic lockfiles with the real OSV-SCALIBR."""

import json
import shutil
from pathlib import Path

import pytest

from krino_dependency_scanner.cli import scan

LOCKFILES = Path(__file__).parent / "lockfiles"
EXPECTED = json.loads((LOCKFILES / "expected.json").read_text())
pytestmark = pytest.mark.usefixtures("scalibr")

# Formats read line by line, where a file cut short between lines still looks whole.
UNDETECTED = {
    "bundler",
    "bundler-gems-locked",
    "cocoapods",
    "go",
    "gradle-buildscript",
    "gradle-lockfile",
    "pip-compile",
    "pub",
    "requirements-dev-name",
    "requirements-unpinned",
    "yarn-berry",
    "yarn-v1",
}
BROKEN = [case for case in EXPECTED if case != "empty-valid-npm"]


def _sboms(directory: Path) -> dict[str, dict]:
    """Each SBOM by its lockfile's path, or "" for one that names none."""
    found = {}
    for path in directory.glob("*"):
        sbom = json.loads(path.read_text())
        properties = sbom["metadata"].get("properties", [{"value": ""}])
        found[properties[0]["value"]] = sbom
    return found


def _purls(sbom: dict) -> list[str]:
    return sorted(c["purl"] for c in sbom["components"])


@pytest.mark.parametrize("case", EXPECTED)
def test_every_package_is_listed(case: str, tmp_path: Path) -> None:
    assert scan(LOCKFILES / case, tmp_path) == 0
    sboms = _sboms(tmp_path)
    assert list(sboms) == [EXPECTED[case]["file"]]
    assert _purls(sboms[EXPECTED[case]["file"]]) == EXPECTED[case]["purls"]


@pytest.mark.parametrize("case", BROKEN)
@pytest.mark.parametrize("damage", ["conflict", "empty", "cut"])
def test_a_broken_lockfile_fails_the_scan(
    case: str, damage: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name = EXPECTED[case]["file"]
    if damage == "cut" and case in UNDETECTED:
        pytest.skip("can't be told from a whole file")
    if damage == "empty" and "requirements" in name:
        pytest.skip("an empty requirements file is valid")
    text = (LOCKFILES / case / name).read_text()
    # A TOML file is cut inside a string, since one cut between entries still looks whole.
    cut = text.rfind(' = "') + 5 if ' = "' in text else int(len(text) * 0.6)
    broken = {
        "conflict": f"<<<<<<< HEAD\n{text}=======\n>>>>>>> other\n",
        "empty": "",
        "cut": text[:cut],
    }[damage]
    root, output = tmp_path / "repository", tmp_path / "sboms"
    root.mkdir()
    (root / name).write_text(broken)
    assert scan(root, output) == 1
    assert not output.exists()
    assert f"error: {name}: " in capsys.readouterr().out


def test_one_broken_lockfile_keeps_the_others_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    shutil.copytree(LOCKFILES / "npm-v3", root / "web")
    (root / "api").mkdir()
    (root / "api" / "Cargo.lock").write_text("not = [toml")
    assert scan(root, output) == 1
    assert not output.exists()
    assert "api/Cargo.lock" in capsys.readouterr().out


def test_each_lockfile_gets_its_own_sbom(tmp_path: Path) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    shutil.copytree(LOCKFILES / "npm-v3", root / "web")
    shutil.copytree(LOCKFILES / "npm-v3", root / "a" / "b" / "c" / "tests")
    shutil.copytree(LOCKFILES / "uv", root / ".config")
    shutil.copytree(LOCKFILES / "maven-graph", root / "service")
    for vendored in ("web/node_modules/x", "vendor/x", ".venv/x"):
        shutil.copytree(LOCKFILES / "npm-v3", root / vendored)
    assert scan(root, output) == 0
    assert set(_sboms(output)) == {
        ".config/uv.lock",
        "a/b/c/tests/package-lock.json",
        "service/maven.graph.json",
        "web/package-lock.json",
    }


def test_a_repository_with_no_lockfile_gets_an_empty_sbom(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    root.mkdir()
    (root / "pom.xml").write_text("<project/>")
    assert scan(root, output) == 0
    assert [p.name for p in output.iterdir()] == ["krino-sbom-none.cdx.json"]
    assert _sboms(output)[""]["components"] == []
    assert "pom.xml" in capsys.readouterr().out


def test_a_second_scan_replaces_the_first(tmp_path: Path) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    shutil.copytree(LOCKFILES / "npm-v3", root)
    assert scan(root, output) == 0
    (root / "package-lock.json").unlink()
    assert scan(root, output) == 0
    assert [p.name for p in output.iterdir()] == ["krino-sbom-none.cdx.json"]


def test_unpinned_requirements_are_left_out_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    root.mkdir()
    (root / "requirements.txt").write_text(
        "kw-a==1.0\nkw-b===1.1\nkw-c\nkw-d==1.*\nkw-e~=2.1\nkw-f==1.0,<2\n"
    )
    assert scan(root, output) == 0
    assert _purls(_sboms(output)["requirements.txt"]) == ["pkg:pypi/kw-a@1.0", "pkg:pypi/kw-b@1.1"]
    warning = capsys.readouterr().out
    for requirement in ("kw-c", "kw-d==1.*", "kw-e~=2.1", "kw-f==1.0,<2"):
        assert requirement in warning


def test_an_included_requirements_file_belongs_to_the_one_including_it(tmp_path: Path) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    (root / "sub").mkdir(parents=True)
    (root / "requirements.txt").write_text("-r sub/base.txt\nkw-a==1.0\n")
    (root / "sub" / "base.txt").write_text("kw-z==9.0\n")
    assert scan(root, output) == 0
    sboms = _sboms(output)
    assert _purls(sboms["requirements.txt"]) == ["pkg:pypi/kw-a@1.0", "pkg:pypi/kw-z@9.0"]


def test_indirect_modules_of_old_go_versions_are_listed(tmp_path: Path) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    root.mkdir()
    (root / "go.mod").write_text(
        "module example.invalid/old\n\ngo 1.16\n\nrequire example.invalid/a v1.0.0\n"
    )
    (root / "go.sum").write_text(
        "example.invalid/a v1.0.0 h1:aa=\nexample.invalid/b v1.1.0 h1:aa=\n"
    )
    assert scan(root, output) == 0
    assert _purls(_sboms(output)["go.mod"]) == [
        "pkg:golang/example.invalid/a@v1.0.0",
        "pkg:golang/example.invalid/b@v1.1.0",
    ]


def test_a_file_name_like_an_option_is_read_as_a_path(tmp_path: Path) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    shutil.copytree(LOCKFILES / "npm-v3", root / "-root=x")
    assert scan(root, output) == 0
    assert set(_sboms(output)) == {"-root=x/package-lock.json"}


def test_a_scan_says_how_packages_relate(tmp_path: Path) -> None:
    assert scan(LOCKFILES / "npm-v3", tmp_path) == 0
    sbom = _sboms(tmp_path)["package-lock.json"]
    assert {c["name"]: [p["value"] for p in c["properties"]] for c in sbom["components"]} == {
        "@kw-scope/trans-b": ["transitive", "production"],
        "kw-dev-c": ["direct", "development"],
        "kw-prod-a": ["direct", "production"],
    }
    assert sbom["metadata"]["component"]["name"] == "package-lock.json"


@pytest.mark.parametrize("manifest", ["{", "[]", '{"dependencies": 1}', '{"workspaces": 1}'])
def test_a_manifest_that_cannot_be_read_only_loses_the_relations(
    manifest: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, output = tmp_path / "repository", tmp_path / "sboms"
    shutil.copytree(LOCKFILES / "yarn-v1", root)
    (root / "package.json").write_text(manifest)
    assert scan(root, output) == 0
    sbom = _sboms(output)["yarn.lock"]
    assert _purls(sbom) == EXPECTED["yarn-v1"]["purls"]
    assert not any("properties" in c for c in sbom["components"])
    if manifest != "[]":
        assert "yarn.lock: could not tell" in capsys.readouterr().out


def test_a_yarn_package_asked_for_by_a_tag_keeps_its_name(tmp_path: Path) -> None:
    """OSV-SCALIBR takes the tag in `kw-a@npm:latest` for the name of another package, which hides
    every vulnerability of the real one."""
    root, output = tmp_path / "repository", tmp_path / "sboms"
    root.mkdir()
    entries = {
        '"kw-a@npm:latest"': ("kw-a", "1.0.0"),
        '"@kw-scope/b@npm:next, @kw-scope/b@npm:^2.0.0"': ("@kw-scope/b", "2.0.0"),
        '"kw-alias@npm:kw-real@^3.0.0"': ("kw-real", "3.0.0"),
        '"latest@npm:^1.0.0"': ("latest", "1.0.0"),
        '"kw-c@npm:beta"': ("kw-c", "4.0.0-beta.1"),
    }
    (root / "yarn.lock").write_text(
        "__metadata:\n  version: 8\n"
        + "".join(
            f'\n{key}:\n  version: {version}\n  resolution: "{name}@npm:{version}"\n'
            for key, (name, version) in entries.items()
        )
    )
    assert scan(root, output) == 0
    assert _purls(_sboms(output)["yarn.lock"]) == [
        "pkg:npm/%40kw-scope/b@2.0.0",
        "pkg:npm/kw-a@1.0.0",
        "pkg:npm/kw-c@4.0.0-beta.1",
        "pkg:npm/kw-real@3.0.0",
        "pkg:npm/latest@1.0.0",
    ]
