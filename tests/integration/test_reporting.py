from datetime import date
from decimal import Decimal

import pytest

from app.repositories.projects import get_or_create_project

from app.repositories.scans import (
    create_scan,
    complete_scan,
    fail_scan,
    insert_scan_dependencies,
    insert_scan_findings
)

from app.repositories.reports import (list_scan_findings,list_scan_dependencies)
from app.repositories.analytics import (get_scan_summary,get_project_trends)

def make_finding(
    advisory_id,
    package_name,
    cve_id,
    risk_score,
    risk_tier,
    is_kev
):

    complete = risk_score is not None

    return {
        "advisory_id": advisory_id,
        "package_name": package_name,
        "installed_version": "1.0.0",
        "cve_ids": [cve_id],
        "aliases": [cve_id],
        "summary": "Integration test vulnerability",
        "severity": "HIGH" if complete else None,
        "cvss_score": 8.0 if complete else None,
        "epss_score": Decimal("0.20") if complete else None,
        "epss_score_date": date(2026, 12, 28) if complete else None,
        "epss_cve_id": cve_id if complete else None,
        "is_kev": is_kev,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_data_complete": complete,
        "fixed_versions": ["2.0.0"]
    }

@pytest.fixture
def seeded_scan(db):

    dependencies = [
        {
            "name": "alpha",
            "installed_version": "1.0.0",
            "latest_version": "2.0.0",
            "is_outdated": True
        },
        {
            "name": "beta",
            "installed_version": "1.0.0",
            "latest_version": "1.0.0",
            "is_outdated": False
        },
        {
            "name": "gamma",
            "installed_version": "1.0.0",
            "latest_version": None,
            "is_outdated": None
        }
    ]

    findings = [
        make_finding(
            "TEST-A",
            "alpha",
            "CVE-2099-1000",
            Decimal("70.00"),
            "HIGH",
            True
        ),
        make_finding(
            "TEST-B",
            "alpha",
            "CVE-2099-1001",
            Decimal("45.00"),
            "MEDIUM",
            False
        ),
        make_finding(
            "TEST-C",
            "beta",
            "CVE-2099-1002",
            None,
            "UNKNOWN",
            None
        )
    ]

    with db() as conn:

        project_id = get_or_create_project(conn,"Reporting Integration Test")

        scan_id = create_scan(conn,project_id,"requirements.txt","a" * 64)

        insert_scan_dependencies(conn, scan_id, dependencies)

        insert_scan_findings(conn, scan_id, findings)

        complete_scan(conn, scan_id)

    return project_id, scan_id

def test_findings_filters_and_pagination(db, seeded_scan):

    _, scan_id = seeded_scan

    with db() as conn:
        first_page = list_scan_findings(conn, scan_id, limit=2)

        assert first_page["total"] == 3

        assert [
            item["advisory_id"]
            for item in first_page["items"]
        ] == ["TEST-A", "TEST-B"]

        second_page = list_scan_findings(conn, scan_id, limit=2, offset=2)

        assert len(second_page["items"]) == 1

        assert second_page["items"][0]["risk_score"] is None

        filtered = list_scan_findings(conn,scan_id,is_kev=False)

        assert filtered["total"] == 1

        assert filtered["items"][0]["advisory_id"] == "TEST-B"

        high_risk = list_scan_findings(
            conn,
            scan_id,
            risk_tier="high",
            min_risk_score=Decimal("50"),
            package_name="ALPHA"
        )

        assert high_risk["total"] == 1

def test_dependency_report(db, seeded_scan):

    _, scan_id = seeded_scan

    with db() as conn:

        dependencies = list_scan_dependencies(conn, scan_id)

        counts = {
            item["package_name"]: item["vulnerability_count"]
            for item in dependencies
        }

        assert counts == {
            "alpha": 2,
            "beta": 1,
            "gamma": 0
        }

        outdated = list_scan_dependencies(conn,scan_id,outdated_only=True)

        assert len(outdated) == 1
        assert outdated[0]["package_name"] == "alpha"

def test_scan_summary_aggregation(db, seeded_scan):

    _, scan_id = seeded_scan

    with db() as conn:
        summary = get_scan_summary( conn, scan_id)

        assert summary["dependency_count"] == 3
        assert summary["outdated_count"] == 1
        assert summary["unknown_outdated_count"] == 1

        assert summary["finding_count"] == 3
        assert summary["vulnerable_dependency_count"] == 2

        assert summary["kev_count"] == 1
        assert summary["kev_unknown_count"] == 1
        assert summary["high_risk_count"] == 1

        assert summary["incomplete_findings"] == 1
        assert summary["scored_findings"] == 2

        assert summary["average_risk_score"] == Decimal("57.50")
        assert summary["max_risk_score"] == Decimal("70.00")

        distribution = {
            item["risk_tier"]: item["finding_count"]
            for item in summary["risk_distribution"]
        }

        assert distribution == {
            "HIGH": 1,
            "MEDIUM": 1,
            "UNKNOWN": 1
        }

def test_project_trends(db, seeded_scan):

    project_id, first_scan = seeded_scan

    with db() as conn:
        second_scan = create_scan(
            conn,
            project_id,
            "requirements.txt",
            "b" * 64
        )

        complete_scan(conn, second_scan)

        failed_scan = create_scan(conn,project_id,"requirements.txt","c" * 64)

        fail_scan(conn,failed_scan,"Simulated failure")

        trends = get_project_trends(conn, project_id)

        assert [
            item["scan_id"] for item in trends
        ] == [first_scan, second_scan]

        assert trends[0]["finding_count"] == 3
        assert trends[1]["finding_count"] == 0

        assert trends[1]["average_risk_score"] is None

        latest = get_project_trends(conn,project_id,limit=1)

        assert len(latest) == 1
        assert latest[0]["scan_id"] == second_scan