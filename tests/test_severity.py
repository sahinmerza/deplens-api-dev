import pytest

from app.services.severity import (
    calculate_cvss,
    extract_cvss_score,
    classify_cvss
)

VECTOR = (
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
    "S:U/C:H/I:H/A:H"
)


def test_calculate_cvss():
    assert calculate_cvss(VECTOR, "CVSS_V3") == 9.8


def test_invalid_vector():
    assert calculate_cvss("invalid", "CVSS_V3") is None


def test_extract_cvss_score():
    vulnerability = {
        "severity": [{"type": "CVSS_V3","score": VECTOR}]
    }

    assert extract_cvss_score(vulnerability) == 9.8


def test_missing_severity():
    assert extract_cvss_score({}) is None


@pytest.mark.parametrize(
    "score, expected",
    [
        (None, "UNKNOWN"),
        (0, "NONE"),
        (3.9, "LOW"),
        (4.0, "MEDIUM"),
        (7.0, "HIGH"),
        (9.0, "CRITICAL"),
        (10.0, "CRITICAL")
    ]
)
def test_classify_cvss(score, expected):
    assert classify_cvss(score) == expected


@pytest.mark.parametrize("score", [-1, 10.1])
def test_invalid_score(score):
    with pytest.raises(ValueError):
        classify_cvss(score)