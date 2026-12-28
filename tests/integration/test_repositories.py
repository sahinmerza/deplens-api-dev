from datetime import date
from decimal import Decimal

import pytest

from app.repositories.packages import (upsert_package,get_package)
from app.repositories.vulnerabilities import save_vulnerability
from app.repositories.epss import ( upsert_epss_scores,get_latest_epss_score)
from app.repositories.kev import (sync_kev_catalog,get_kev_ids)

def test_package_upsert(db):
    package = {
        "ecosystem": "PyPI",
        "name": "test-package",
        "latest_version": "1.0.0",
        "summary": "Integration test package"
    }

    with db() as conn:

        first_id = upsert_package(conn, package)

        package["latest_version"] = "2.0.0"

        second_id = upsert_package(conn, package)

        stored = get_package(conn,"PyPI","test-package")

        assert first_id == second_id
        assert stored["latest_version"] == "2.0.0"
        assert get_package(conn, "PyPI", "missing-package") is None

        count = conn.execute(
            "SELECT COUNT(*) AS total FROM packages;"
        ).fetchone()["total"]

        assert count == 1


def test_vulnerability_alias_persistence(db):
    vulnerability = {
        "advisory_id": "TEST-ADVISORY-1",
        "source": "OSV",
        "severity": "HIGH",
        "cvss_score": 8.5,
        "summary": "Test vulnerability",
        "details": "Integration test",
        "published_at": None
    }

    aliases = [
        {
            "alias_id": "CVE-2099-1000",
            "alias_type": "CVE"
        }
    ]

    with db() as conn:

        first_id = save_vulnerability(conn, vulnerability, aliases)
        second_id = save_vulnerability(conn, vulnerability, aliases)

        records = conn.execute(
            """
            SELECT *
            FROM vulnerability_aliases
            WHERE vulnerability_id = %s;
            """,
            (first_id,)
        ).fetchall()

        assert first_id == second_id
        assert len(records) == 1
        assert records[0]["alias_id"] == "CVE-2099-1000"

def test_epss_history(db):

    first = {
        "cve_id": "CVE-2099-1000",
        "score_date": date(2026, 12, 27),
        "epss": Decimal("0.10"),
        "percentile": Decimal("0.50")
    }

    second = {
        **first,
        "score_date": date(2026, 12, 28),
        "epss": Decimal("0.25")
    }

    with db() as conn:

        upsert_epss_scores(conn, [first, second])

        upsert_epss_scores(conn, [second])

        latest = get_latest_epss_score(conn, "CVE-2099-1000")

        count = conn.execute(
            "SELECT COUNT(*) AS total FROM epss_scores;"
        ).fetchone()["total"]

        assert count == 2
        assert latest["epss"] == Decimal("0.25")
        assert latest["score_date"] == date(2026, 12, 28)

def test_kev_catalog_synchronization(db):
    first = {
        "cve_id": "CVE-2099-1000",
        "vendor_project": "Test vendor",
        "product": "Test product",
        "vulnerability_name": "Test vulnerability",
        "date_added": date(2026, 12, 27),
        "due_date": date(2027, 1, 15),
        "required_action": "Update package"
    }

    second = {
        **first,
        "cve_id": "CVE-2099-1001"
    }

    with db() as conn:

        sync_kev_catalog(conn, [first, second])

        assert get_kev_ids(conn) == {"CVE-2099-1000","CVE-2099-1001"}

        sync_kev_catalog(conn, [second])

        assert get_kev_ids(conn) == {"CVE-2099-1001"}

        with pytest.raises(ValueError):
            sync_kev_catalog(conn, [])

        assert get_kev_ids(conn) == {"CVE-2099-1001"}