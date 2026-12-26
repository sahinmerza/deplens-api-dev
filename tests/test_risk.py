import pytest
from decimal import Decimal

from app.services.risk import (classify_risk,has_complete_risk_data)

from app.services.risk import calculate_risk_score


@pytest.mark.parametrize(
    "cvss, epss, kev, expected",
    [
        (9.8, 0.02, False, 64.46),
        (7.5, 0.85, False, 81.88),
        (5.3, 0.01, True, 80.0),
        (0, 0, False, 0.0),
        (10, 1, True, 100.0),
        (None, 0.25, False, 20.0),
        (8.0, None, False, 48.0),
        (None, None, False, None),
        (None, None, True, 80.0),
        (7.5, Decimal("0.25"), False, 65.0),
        (10, 1, False, 100.0),
        (8.0, 0.0, None, 48.0)
    ]
)
def test_calculate_risk_score(cvss, epss, kev, expected):
    assert calculate_risk_score(cvss, epss, kev) == expected

@pytest.mark.parametrize(
    "cvss, epss",
    [
        (-1, 0.5),
        (10.1, 0.5),
        (5, -0.1),
        (5, 1.1)
    ]
)
def test_invalid_risk_inputs(cvss, epss):

    with pytest.raises(ValueError):
        calculate_risk_score(cvss, epss, False)

@pytest.mark.parametrize(
    "score, complete, kev, expected",
    [
        (0, True, False, "LOW"),
        (29.99, True, False, "LOW"),
        (30, True, False, "MEDIUM"),
        (59.99, True, False, "MEDIUM"),
        (60, True, False, "HIGH"),
        (79.99, True, False, "HIGH"),
        (80, True, False, "CRITICAL"),
        (100, True, True, "CRITICAL"),
        (None, False, False, "UNKNOWN"),
        (48, False, False, "INCOMPLETE"),
        (80, False, True, "CRITICAL")
    ]
)
def test_classify_risk(score, complete, kev, expected):

    assert classify_risk(
        score,
        is_complete=complete,
        is_kev=kev
    ) == expected


@pytest.mark.parametrize("score", [-1, 100.01])
def test_invalid_risk_classification(score):

    with pytest.raises(ValueError):
        classify_risk(
            score,
            is_complete=True,
            is_kev=False
        )

@pytest.mark.parametrize(
    "cvss, epss, kev, expected",
    [
        (7.5, 0.25, False, True),
        (0, 0, False, True),
        (None, 0.25, False, False),
        (7.5, None, False, False),
        (7.5, 0.25, None, False)
    ]
)
def test_risk_data_completeness(cvss, epss, kev, expected):
    assert has_complete_risk_data(cvss, epss, kev) == expected