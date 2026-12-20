import os
import shutil

import pytest


@pytest.fixture
def scalibr() -> None:
    """Skips a test that needs OSV-SCALIBR, unless CI says it must be there."""
    if not shutil.which(os.environ.get("KRINO_SCALIBR", "scalibr")):
        if os.environ.get("KRINO_REQUIRE_SCALIBR"):
            pytest.fail("OSV-SCALIBR isn't installed")
        pytest.skip("needs OSV-SCALIBR, see README.md")


@pytest.fixture(autouse=True)
def _outside_github(monkeypatch: pytest.MonkeyPatch) -> None:
    """Messages take another form on GitHub, where these tests also run."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
