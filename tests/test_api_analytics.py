from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.api import scans, projects
from app.api.dependencies import get_db


SUMMARY = {
    "scan_id": 1,
    "dependency_count": 2,
    "outdated_count": 1,
    "unknown_outdated_count": 0,
    "vulnerable_dependency_count": 0,
    "finding_count": 0,
    "kev_count": 0,
    "kev_unknown_count": 0,
    "high_risk_count": 0,
    "incomplete_findings": 0,
    "scored_findings": 0,
    "average_risk_score": None,
    "max_risk_score": None,
    "risk_distribution": []
}


TREND = {
    "scan_id": 1,
    "scanned_at": datetime.now(timezone.utc),
    "dependency_count": 2,
    "outdated_count": 1,
    "finding_count": 0,
    "high_risk_count": 0,
    "kev_count": 0,
    "average_risk_score": None
}


@pytest.fixture
def api_client(monkeypatch):

    conn = MagicMock()

    mock_scan = MagicMock(return_value={"scan_id": 1,"status": "completed"})

    mock_project = MagicMock(return_value={"id": 1})

    mock_summary = MagicMock(return_value=SUMMARY)

    mock_trends = MagicMock(return_value=[TREND])

    monkeypatch.setattr(scans, "get_scan", mock_scan)
    monkeypatch.setattr(scans, "get_scan_summary", mock_summary)
    monkeypatch.setattr(projects, "get_project", mock_project)
    monkeypatch.setattr(projects, "get_project_trends", mock_trends)

    app.dependency_overrides[get_db] = lambda: conn

    try:
        with TestClient(app) as client:
            yield (
                client,
                conn,
                mock_scan,
                mock_project,
                mock_summary,
                mock_trends
            )
    finally:
        app.dependency_overrides.pop(get_db, None)

def test_scan_summary(api_client):
    client, conn, _, _, mock_summary, _ = api_client

    response = client.get("/scans/1/summary")

    assert response.status_code == 200
    assert response.json() == SUMMARY

    mock_summary.assert_called_once_with(conn, 1)

def test_summary_scan_not_found(api_client):

    client, _, mock_scan, _, mock_summary, _ = api_client

    mock_scan.return_value = None

    response = client.get("/scans/999/summary")

    assert response.status_code == 404
    mock_summary.assert_not_called()

def test_summary_incomplete_scan(api_client):

    client, _, mock_scan, _, mock_summary, _ = api_client

    mock_scan.return_value = {"scan_id": 1,"status": "running"}

    response = client.get("/scans/1/summary")

    assert response.status_code == 409
    mock_summary.assert_not_called()


def test_project_trends(api_client):

    client, conn, _, _, _, mock_trends = api_client

    response = client.get("/projects/1/trends?limit=10")

    assert response.status_code == 200
    assert len(response.json()) == 1

    mock_trends.assert_called_once_with(conn, 1, limit=10)

def test_trends_project_not_found(api_client):

    client, _, _, mock_project, _, mock_trends = api_client

    mock_project.return_value = None

    response = client.get("/projects/999/trends")

    assert response.status_code == 404
    mock_trends.assert_not_called()

def test_invalid_trend_limit(api_client):

    client, _, _, _, _, mock_trends = api_client

    response = client.get("/projects/1/trends?limit=0")

    assert response.status_code == 422
    mock_trends.assert_not_called()