from math import sqrt
from decimal import Decimal


CVSS_WEIGHT = 0.6
EPSS_WEIGHT = 0.4
KEV_MIN_SCORE = 80.0


def calculate_risk_score(
    cvss_score: float | Decimal | None,
    epss_score: float | Decimal | None,
    is_kev: bool | None
) -> float | None:

    if cvss_score is not None:
        cvss_score = float(cvss_score)

        if not 0 <= cvss_score <= 10:
            raise ValueError("CVSS score must be between 0 and 10")
        
    if epss_score is not None:
        epss_score = float(epss_score)

        if not 0 <= epss_score <= 1:
            raise ValueError("EPSS score must be between 0 and 1")

    if (
        cvss_score is None
        and epss_score is None
        and is_kev is not True
    ):
        return None

    normalized_cvss = (
        cvss_score / 10
        if cvss_score is not None else 0.0
    )

    transformed_epss = (
        sqrt(epss_score)
        if epss_score is not None else 0.0
    )

    risk_score = 100 * (
        CVSS_WEIGHT * normalized_cvss
        + EPSS_WEIGHT * transformed_epss
    )

    if is_kev is True:
        risk_score = max(risk_score, KEV_MIN_SCORE)

    return round(risk_score, 2)

def classify_risk(
    score: float | None,
    *,
    is_complete: bool,
    is_kev: bool | None
) -> str:

    if score is None:
        return "UNKNOWN"

    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if not is_complete and is_kev is not True:
        return "INCOMPLETE"

    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 30:
        return "MEDIUM"
    else:
        return "LOW"

def has_complete_risk_data(
    cvss_score: float | Decimal | None,
    epss_score: float | Decimal | None,
    is_kev: bool | None
) -> bool:

    return (
        cvss_score is not None
        and epss_score is not None
        and is_kev is not None
    )