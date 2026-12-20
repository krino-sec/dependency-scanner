from pathlib import Path

import pytest

from krino_dependency_scanner import graphs, log, sbom, textproto
from krino_dependency_scanner.find import find
from krino_dependency_scanner.model import Lockfile, Package


def _maven(*purls: str) -> set[Package]:
    return {Package("maven", *p.rsplit(":", 1)) for p in purls}


def test_gradle_reads_the_version_gradle_chose() -> None:
    text = r"""
runtimeClasspath - Runtime classpath of source set 'main'.
+--- example.kw:a:1.0
|    +--- example.kw:b:1.0 -> 1.1
|    |    \--- example.kw:c -> 2.0 (*)
|    \--- example.kw:d:{strictly [1,2)} -> 1.5 (c)
+--- example.kw:old:1.0 -> example.kw:new:3.0
+--- project :lib
|    \--- example.kw:e:4.0
+--- example.kw:f:1.0 -> project :f
\--- example.kw:g:1.0 (n)

annotationProcessor
No dependencies
"""
    assert graphs.gradle(text) == _maven(
        "example.kw:a:1.0",
        "example.kw:b:1.1",
        "example.kw:c:2.0",
        "example.kw:d:1.5",
        "example.kw:new:3.0",
        "example.kw:e:4.0",
    )


@pytest.mark.parametrize(
    "text",
    [
        "\\--- example.kw:a:1.0 FAILED",
        "\\--- example.kw:a",
        "\\--- example.kw:a:{strictly 1.0}",
        "BUILD FAILED",
        "",
        "noise +--- example.kw:a:1.0",
        "+--- example.kw:a:1.0\n",
        "+--- example.kw:a:1.0\n|    \\--- example.kw:b:1.0\n\nother\nNo dependencies",
    ],
)
def test_gradle_refuses_what_it_cannot_account_for(text: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        graphs.gradle(text)


def test_nebula_reads_both_layouts_and_leaves_out_projects() -> None:
    old = '{"example.kw:a": {"locked": "1.0"}, "example.kw:lib": {"project": true}}'
    new = '{"compileClasspath": ' + old + ', "empty": {}}'
    assert graphs.nebula(old) == graphs.nebula(new) == _maven("example.kw:a:1.0")


def test_pip_reads_a_nested_tree() -> None:
    text = """[{"package_name": "KW_a", "installed_version": "1.0", "dependencies": [
        {"key": "kw-b", "package_name": "kw-b", "installed_version": "2.0", "dependencies": []}
    ]}]"""
    assert graphs.pip(text) == {Package("pypi", "kw-a", "1.0"), Package("pypi", "kw-b", "2.0")}


@pytest.mark.parametrize(
    ("reader", "text"),
    [
        (graphs.maven, "[]"),
        (graphs.maven, "{}"),
        (graphs.maven, '{"artifactId": "a", "children": [{"groupId": "g", "artifactId": "b"}]}'),
        (graphs.maven, '{"artifactId": "a", "children": {}}'),
        (graphs.pip, "{}"),
        (graphs.pip, '[{"package_name": "a", "installed_version": "?"}]'),
        (graphs.pip, '["a"]'),
        (graphs.nebula, '{"compileClasspath": {"example.kw:a": {}}}'),
        (graphs.nebula, '{"compileClasspath": []}'),
    ],
)
def test_graphs_with_missing_parts_are_refused(reader, text: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        reader(text)


@pytest.mark.parametrize(
    ("package", "purl"),
    [
        (Package("golang", "example.invalid/Mixed/v2", "2.0.1"),
         "pkg:golang/example.invalid/Mixed/v2@v2.0.1"),
        (Package("npm", "@kw/a", "1.0.0"), "pkg:npm/%40kw/a@1.0.0"),
        (Package("maven", "example.kw:a", "1.0+x"), "pkg:maven/example.kw/a@1.0+x"),
        (Package("pypi", "a", "1?b#c"), "pkg:pypi/a@1%3Fb%23c"),
    ],
)  # fmt: skip
def test_purls(package: Package, purl: str) -> None:
    assert package.purl == purl


def test_sbom_file_names_never_collide() -> None:
    paths = ["a/b.lock", "a-b.lock", "A/b.lock", "web/uv.lock", "none", "é", "x" * 400]
    names = sbom.file_names(paths)
    assert names["web/uv.lock"] == "krino-sbom-web-uv.lock.cdx.json"
    assert len({n.lower() for n in names.values()}) == len(paths)
    assert sbom.EMPTY not in names.values()
    assert max(map(len, names.values())) < 255


def test_the_sbom_contract() -> None:
    document = sbom.document(Lockfile("pom/maven.graph.json", _maven("example.kw:a:1.0")))
    assert document["metadata"]["properties"] == [
        {"name": "krino:lockfile:path", "value": "pom/maven.graph.json"}
    ]
    assert document["components"] == [
        {
            "type": "library",
            "bom-ref": "pkg:maven/example.kw/a@1.0",
            "group": "example.kw",
            "name": "a",
            "version": "1.0",
            "purl": "pkg:maven/example.kw/a@1.0",
        }
    ]


def test_find_never_follows_links(tmp_path: Path) -> None:
    root = tmp_path / "repository"
    root.mkdir()
    (tmp_path / "uv.lock").write_text("secret")
    (root / "uv.lock").symlink_to(tmp_path / "uv.lock")
    (root / "up").symlink_to(tmp_path)
    found = find(root)
    assert found.paths == []
    assert found.links == ["uv.lock"]


def test_find_reports_manifests_with_no_lockfile(tmp_path: Path) -> None:
    for path in ("package.json", "yarn.lock", "web/package.json", "java/pom.xml"):
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).touch()
    assert find(tmp_path).unlocked == ["java/pom.xml"]


@pytest.mark.parametrize(
    ("manifest", "lockfile"),
    [("build.gradle", "gradle.graph.txt"), ("pom.xml", "maven.graph.json")],
)
def test_find_reports_each_java_module_with_no_lockfile(
    manifest: str, lockfile: str, tmp_path: Path
) -> None:
    for path in (manifest, lockfile, f"lib/{manifest}", f"web/{manifest}", f"web/{lockfile}"):
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).touch()
    assert find(tmp_path).unlocked == [f"lib/{manifest}"]


def test_a_path_cannot_write_a_workflow_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    log.info("::error::x")
    log.error("bad\n::stop-commands::x", "a,b:c%\r\n::set-env name=X::y/uv.lock")
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0] == "- ::error::x"
    assert lines[1].startswith("::error file=a%2Cb%3Ac%25")


def test_textproto() -> None:
    text = """# a comment
    a: "x\\"y" a: 'z' b { c: -1 [type.example/d]: { e: TRUE } }
    f: "one " "two" g: "\\303\\251" h: "{é}"
    """
    assert textproto.parse(text) == {
        "a": ['x"y', "z"],
        "b": [{"c": ["-1"], "type.example/d": [{"e": ["TRUE"]}]}],
        "f": ["one two"],
        "g": ["é"],
        "h": ["{é}"],
    }


@pytest.mark.parametrize("text", ["a {", "a: ", "}", 'a: "x', '"x"', "a: 1 {"])
def test_textproto_refuses_incomplete_text(text: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        textproto.parse(text)
