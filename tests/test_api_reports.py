from decimal import Decimal
from unittest.mock import MagicMock

import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.api import scans
from app.api.dependencies import get_db

@pytest.fixture
def api_client(monkeypatch):

    conn = MagicMock()

    mock_get_scan = MagicMock(return_value={"scan_id": 1,"status": "completed"})

    mock_findings = MagicMock(
        return_value={
            "total": 0,
            "limit": 5,
            "offset": 0,
            "items": []
        }
    )

    mock_dependencies = MagicMock(return_value=[])

    monkeypatch.setattr(scans, "get_scan", mock_get_scan)
    monkeypatch.setattr(scans, "list_scan_findings", mock_findings)
    monkeypatch.setattr(scans, "list_scan_dependencies", mock_dependencies)

    app.dependency_overrides[get_db] = lambda: conn

    try:
        with TestClient(app) as client:
            yield (
                client,
                conn,
                mock_get_scan,
                mock_findings,
                mock_dependencies
            )
    finally:
        app.dependency_overrides.pop(get_db, None)

def test_findings_filters(api_client):
    client, conn, _, mock_findings, _ = api_client

    response = client.get(
        "/scans/1/findings",
        params={
            "risk_tier": "HIGH",
            "min_risk_score": 50,
            "is_kev": False,
            "package_name": "requests",
            "limit": 5
        }
    )

    assert response.status_code == 200

    mock_findings.assert_called_once_with(
        conn,
        1,
        risk_tier="HIGH",
        min_risk_score=Decimal("50"),
        is_kev=False,
        package_name="requests",
        sort_by="risk_score",
        sort_order="desc",
        limit=5,
        offset=0
    )

@pytest.mark.parametrize(
    "query",
    ["limit=0","sort_by=invalid_column","min_risk_score=101"]
)
def test_invalid_query(api_client, query):

    client, _, _, mock_findings, _ = api_client

    response = client.get(f"/scans/1/findings?{query}")

    assert response.status_code == 422

    mock_findings.assert_not_called()

def test_report_scan_not_found(api_client):

    client, _, mock_get_scan, mock_findings, _ = api_client

    mock_get_scan.return_value = None

    response = client.get("/scans/999/findings")

    assert response.status_code == 404

    mock_findings.assert_not_called()

def test_outdated_dependencies(api_client):

    client, conn, _, _, mock_dependencies = api_client

    response = client.get("/scans/1/dependencies?outdated_only=true")

    assert response.status_code == 200

    mock_dependencies.assert_called_once_with(conn,1,outdated_only=True)

@pytest.mark.parametrize("endpoint",["findings", "dependencies"])
def test_incomplete_scan_report(api_client,endpoint):

    client, _, mock_get_scan, mock_findings, mock_dependencies = api_client

    mock_get_scan.return_value = {"scan_id": 1,"status": "running"}

    response = client.get(f"/scans/1/{endpoint}")

    assert response.status_code == 409

    mock_findings.assert_not_called()
    mock_dependencies.assert_not_called()