from decimal import Decimal
from datetime import date

from app.services.enrichment import enrich_vulnerability


def make_group(cve_ids):

    return {
        "advisory_id": "GHSA-001",
        "aliases": cve_ids,
        "cve_ids": cve_ids,
        "records": [
            {
                "id": "GHSA-001",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": (
                            "CVSS:3.1/AV:N/AC:L/PR:N/"
                            "UI:N/S:U/C:H/I:H/A:H"
                        )
                    }
                ]
            }
        ]
    }


def make_epss(cve_id, score):

    return {
        "cve_id": cve_id,
        "epss": Decimal(score),
        "score_date": date(2026, 12, 27)
    }


def test_complete_enrichment():

    cve = "CVE-001"

    result = enrich_vulnerability(
        make_group([cve]),
        "requests",
        "2.31.0",
        {cve: make_epss(cve, "0.01")},
        set()
    )

    assert result["cvss_score"] == 9.8
    assert result["epss_score"] == Decimal("0.01")
    assert result["risk_score"] == 62.8
    assert result["risk_tier"] == "HIGH"
    assert result["risk_data_complete"] is True


def test_kev_override():

    result = enrich_vulnerability(
        make_group(["CVE-001"]),
        "requests",
        "2.31.0",
        {},
        {"CVE-001"}
    )

    assert result["is_kev"] is True
    assert result["risk_score"] == 80
    assert result["risk_tier"] == "CRITICAL"
    assert result["risk_data_complete"] is False


def test_missing_cve():

    result = enrich_vulnerability(
        make_group([]),
        "requests",
        "2.31.0",
        {},
        set()
    )

    assert result["is_kev"] is None
    assert result["epss_score"] is None
    assert result["risk_tier"] == "INCOMPLETE"


def test_multiple_cve_aliases():

    result = enrich_vulnerability(
        make_group(["CVE-001", "CVE-002"]),
        "requests",
        "2.31.0",
        {
            "CVE-001": make_epss("CVE-001", "0.01"),
            "CVE-002": make_epss("CVE-002", "0.25")
        },
        {"CVE-001"}
    )

    assert result["epss_score"] == Decimal("0.25")
    assert result["is_kev"] is True
    assert result["risk_data_complete"] is True


def test_partial_epss_coverage():

    result = enrich_vulnerability(
        make_group(["CVE-001", "CVE-002"]),
        "requests",
        "2.31.0",
        {
            "CVE-001": make_epss("CVE-001", "0.01")
        },
        set()
    )

    assert result["risk_data_complete"] is False
    assert result["risk_tier"] == "INCOMPLETE"