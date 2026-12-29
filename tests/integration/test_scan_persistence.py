import hashlib

from fastapi.testclient import TestClient

from app.main import app
from app.api import scans as api_scans
from app.api.dependencies import get_db

import pytest

from app.services import scan_service

from app.repositories.projects import get_or_create_project
from app.repositories.scans import get_tracked_cve_ids


@pytest.fixture
def scan_result():
    return {
        "dependencies": [
            {
                "name": "test-package",
                "installed_version": "1.0.0",
                "latest_version": "2.0.0",
                "is_outdated": True,
                "vulnerability_count": 1
            }
        ],

        "findings": [
            {
                "package_name": "test-package",
                "installed_version": "1.0.0",
                "advisory_id": "TEST-ADVISORY",
                "cve_ids": ["CVE-2099-1000"],
                "aliases": ["CVE-2099-1000"],
                "summary": "Test vulnerability",
                "severity": None,
                "cvss_score": None,
                "epss_score": None,
                "epss_score_date": None,
                "epss_cve_id": None,
                "is_kev": None,
                "risk_score": None,
                "risk_tier": "UNKNOWN",
                "risk_data_complete": False,
                "fixed_versions": ["2.0.0"]
            }
        ],

        "intelligence": {
            "packages": [
                {
                    "ecosystem": "PyPI",
                    "name": "test-package",
                    "latest_version": "2.0.0",
                    "summary": "Test package"
                }
            ],
            "vulnerabilities": [],
            "epss_scores": [],
            "kev_catalog": None
        }
    }

@pytest.fixture
def project_id(db):
    with db() as conn:
        return get_or_create_project(conn, "Integration Test Project")

def test_historical_scans(db,monkeypatch,scan_result,project_id):
    monkeypatch.setattr( scan_service, "get_connection", db)

    monkeypatch.setattr(
        scan_service,
        "scan_dependencies",
        lambda *args, **kwargs: scan_result
    )

    manifest = b"test-package==1.0.0"

    dependencies = [
        {"name": "test-package", "version": "1.0.0"}
    ]

    first = scan_service.run_scan(
        project_id,
        "requirements.txt",
        manifest,
        dependencies
    )

    # Intelligence changes, but manifest stays unchanged

    scan_result["findings"][0]["cve_ids"] = ["CVE-2099-1001"]

    scan_result["findings"][0]["aliases"] = ["CVE-2099-1001"]

    second = scan_service.run_scan(
        project_id,
        "requirements.txt",
        manifest,
        dependencies
    )

    assert first["scan_id"] != second["scan_id"]
    assert first["manifest_hash"] == second["manifest_hash"]

    with db() as conn:
        findings = conn.execute(
            """
            SELECT *
            FROM scan_findings
            ORDER BY scan_id;
            """
        ).fetchall()

        assert len(findings) == 2
        assert findings[0]["cve_ids"] == ["CVE-2099-1000"]
        assert findings[1]["cve_ids"] == ["CVE-2099-1001"]
        assert findings[0]["risk_score"] is None
        assert findings[0]["is_kev"] is None

        assert get_tracked_cve_ids(conn) == ["CVE-2099-1001"]

def test_scan_persistence_rollback(db,monkeypatch,scan_result,project_id):
    monkeypatch.setattr(scan_service, "get_connection", db)
    monkeypatch.setattr(scan_service,"scan_dependencies",lambda *args, **kwargs: scan_result)

    def failing_insert(*args, **kwargs):
        raise RuntimeError("Simulated finding insertion failure")

    monkeypatch.setattr(scan_service,"insert_scan_findings",failing_insert)

    with pytest.raises(RuntimeError,match="Simulated finding insertion failure"):
        scan_service.run_scan(
            project_id,
            "requirements.txt",
            b"test-package==1.0.0",
            [
                {
                    "name": "test-package",
                    "version": "1.0.0"
                }
            ]
        )

    with db() as conn:

        scan = conn.execute(
            "SELECT * FROM scans;"
        ).fetchone()

        dependencies = conn.execute(
            "SELECT * FROM scan_dependencies;"
        ).fetchall()

        findings = conn.execute(
            "SELECT * FROM scan_findings;"
        ).fetchall()

        packages = conn.execute(
            "SELECT * FROM packages;"
        ).fetchall()

        assert scan["status"] == "failed"
        assert dependencies == []
        assert findings == []
        assert packages == []

def test_upload_to_report_workflow(db,monkeypatch,scan_result,project_id):

    monkeypatch.setattr(api_scans,"get_connection",db)
    monkeypatch.setattr(scan_service,"get_connection",db)
    monkeypatch.setattr(scan_service,"scan_dependencies",lambda *args, **kwargs: scan_result)

    def override_db():
        with db() as conn:
            yield conn

    app.dependency_overrides[get_db] = override_db

    try:
        with TestClient(app) as client:
            content = b"test-package==1.0.0"

            response = client.post(
                f"/projects/{project_id}/scans",
                files={
                    "file": (
                        "requirements.txt",
                        content,
                        "text/plain"
                    )
                }
            )

            assert response.status_code == 201

            result = response.json()

            assert result["status"] == "completed"

            assert result["manifest_hash"] == (
                hashlib.sha256(content).hexdigest()
            )

            scan_id = result["scan_id"]

            findings = client.get(f"/scans/{scan_id}/findings")

            assert findings.status_code == 200
            assert findings.json()["total"] == 1

            summary = client.get(f"/scans/{scan_id}/summary")

            assert summary.status_code == 200
            assert summary.json()["dependency_count"] == 1
            assert summary.json()["finding_count"] == 1
            assert summary.json()["incomplete_findings"] == 1

            trends = client.get(f"/projects/{project_id}/trends")

            assert trends.status_code == 200
            assert trends.json()[0]["scan_id"] == scan_id

    finally:
        app.dependency_overrides.pop(get_db, None)