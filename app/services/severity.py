from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError


def calculate_cvss(vector: str,cvss_type: str) -> float | None:

    try:
        if cvss_type == "CVSS_V2":
            result = CVSS2(vector)

        elif cvss_type == "CVSS_V3":
            result = CVSS3(vector)

        elif cvss_type == "CVSS_V4":
            result = CVSS4(vector)

        else:
            return None

        return float(result.scores()[0])

    except CVSSError:
        return None

def extract_cvss_score(vulnerability: dict) -> float | None:

    scores = []

    for item in vulnerability.get("severity") or []:

        score = calculate_cvss(vector=item["score"],cvss_type=item["type"])
        if score is not None:
            scores.append(score)

    return max(scores) if scores else None

def classify_cvss(score: float | None) -> str:

    if score is None:
        return "UNKNOWN"

    if not 0 <= score <= 10:
        raise ValueError("CVSS score must be between 0 and 10")

    if score == 0:
        return "NONE"
    elif score < 4.0:
        return "LOW"
    elif score < 7.0:
        return "MEDIUM"
    elif score < 9.0:
        return "HIGH"
    else:
        return "CRITICAL"
