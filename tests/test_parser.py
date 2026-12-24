import pytest

from app.parser import parse_requirement, parse_manifest


def test_valid_requirement():
    result = parse_requirement("requests==2.31.0")

    assert result == {
        "name": "requests",
        "version": "2.31.0"
    }

def test_unpinned_requirement():
    with pytest.raises(ValueError):
        parse_requirement("requests>=2.31.0")

def test_wildcard_requirement():
    with pytest.raises(
        ValueError,
        match="An exact pinned version is required"
    ):
        parse_requirement("requests==2.*")

@pytest.mark.parametrize("requirement", [
    "requests",
    "requests>=2.31.0",
    "requests==2.*",
    "requests==",
    "requests>=2.28,<3"
])
def test_invalid_requirements(requirement):
    with pytest.raises(ValueError):
        parse_requirement(requirement)

def test_package_normalization():
    req = parse_requirement("Scikit_Learn==1.5.0")
    assert req["name"] == "scikit-learn"

def test_duplicate_dependencies():
    result = parse_manifest("requests==2.31.0\nrequests==2.31.0")
    assert len(result["dependencies"]) == 1
    assert len(result["errors"]) == 0

def test_conflicting_versions():
    result = parse_manifest("requests==2.31.0\nrequests==2.32.0")
    assert len(result["dependencies"]) == 1
    assert len(result["errors"]) == 1