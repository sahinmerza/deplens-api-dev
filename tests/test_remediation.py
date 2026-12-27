import pytest

from app.services.remediation import extract_fixed_versions


def make_vulnerability(events,package="requests",range_type="ECOSYSTEM"):
    return {
        "affected": [
            {
                "package": {"ecosystem": "PyPI","name": package},
                "ranges": [{"type": range_type,"events": events}]
            }
        ]
    }


@pytest.mark.parametrize(
    "installed, expected",
    [
        ("1.0.0", ["1.5.0"]),
        ("1.5.0", []),
        ("1.8.0", []),
        ("2.1.0", ["2.3.0"]),
        ("2.3.0", [])
    ]
)
def test_multiple_affected_ranges(installed, expected):

    vulnerability = make_vulnerability([
        {"introduced": "0"},
        {"fixed": "1.5.0"},
        {"introduced": "2.0.0"},
        {"fixed": "2.3.0"}
    ])

    assert extract_fixed_versions([vulnerability],"requests",installed) == expected


def test_unrelated_package():

    vulnerability = make_vulnerability(
        [
            {"introduced": "0"},
            {"fixed": "3.0.0"}
        ],
        package="flask"
    )

    assert extract_fixed_versions([vulnerability], "requests", "2.0.0") == []


def test_no_fixed_version():

    vulnerability = make_vulnerability([{"introduced": "0"}])
    assert extract_fixed_versions([vulnerability], "requests", "2.0.0") == []


def test_unsupported_range():

    vulnerability = make_vulnerability(
        [{"introduced": "0"}],
        range_type="GIT"
    )

    assert extract_fixed_versions([vulnerability], "requests", "2.0.0") == []


def test_last_affected_without_fix():

    vulnerability = make_vulnerability([
        {"introduced": "0"},
        {"last_affected": "2.0.0"}
    ])

    assert extract_fixed_versions([vulnerability], "requests", "1.0.0") == []


def test_empty_vulnerabilities():
    assert extract_fixed_versions([], "requests", "2.0.0") == []