from datetime import datetime, timezone
from unittest.mock import MagicMock

import hashlib
import httpx
import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.api import scans
from app.api.dependencies import get_db

CONTENT = b"requests==2.31.0\n"

RESULT = {
    "scan_id": 1,
    "project_id": 1,
    "manifest_hash": hashlib.sha256(CONTENT).hexdigest(),
    "status": "completed",
    "dependency_count": 1,
    "finding_count": 3
}

DETAIL = {
    **RESULT,
    "manifest_filename": "requirements.txt",
    "scanned_at": datetime.now(timezone.utc),
    "finished_at": datetime.now(timezone.utc)
}


@pytest.fixture
def api_client(monkeypatch):

    conn = MagicMock()
    context = MagicMock()

    context.__enter__.return_value = conn

    conn.execute.return_value.fetchone.return_value = {"id": 1}

    mock_scan = MagicMock(return_value=RESULT)

    monkeypatch.setattr(scans,"get_connection",lambda: context)

    monkeypatch.setattr(scans,"run_scan",mock_scan)

    app.dependency_overrides[get_db] = lambda: conn

    try:
        with TestClient(app) as client:
            yield client, conn, mock_scan
    finally:
        app.dependency_overrides.pop(get_db, None)

def upload(client, content=CONTENT):
    return client.post(
        "/projects/1/scans",
        files={"file": ("requirements.txt",content,"text/plain")}
    )


def test_create_scan(api_client):
    client, conn, mock_scan = api_client

    response = upload(client)

    assert response.status_code == 201
    assert response.json() == RESULT

    mock_scan.assert_called_once_with(
        project_id=1,
        manifest_filename="requirements.txt",
        manifest_content=CONTENT,
        dependencies=[{"name": "requests","version": "2.31.0"}]
    )

@pytest.mark.parametrize(
    "content",
    [
        b"requests>=2.31.0",
        b"requests==2.31.0\nrequests==2.32.0",
        b"# Comments only"
    ]
)
def test_invalid_dependencies(api_client,content):
    client, conn, mock_scan = api_client

    response = upload(client, content)

    assert response.status_code == 422

    mock_scan.assert_not_called()
    conn.execute.assert_not_called()

def test_scan_project_not_found(api_client):
    client, conn, mock_scan = api_client

    conn.execute.return_value.fetchone.return_value = None

    response = upload(client)

    assert response.status_code == 404

    mock_scan.assert_not_called()

def test_external_service_failure(api_client):
    client, conn, mock_scan = api_client

    mock_scan.side_effect = httpx.HTTPError("Simulated API failure")

    response = upload(client)

    assert response.status_code == 502

def test_list_project_scans(api_client):
    client, conn, mock_scan = api_client

    conn.execute.return_value.fetchall.return_value = [DETAIL]

    response = client.get("/projects/1/scans")

    assert response.status_code == 200
    assert len(response.json()) == 1

def test_scan_history_project_not_found(api_client):
    client, conn, mock_scan = api_client

    conn.execute.return_value.fetchone.return_value = None

    response = client.get("/projects/999999/scans")

    assert response.status_code == 404

def test_get_scan(api_client):
    client, conn, mock_scan = api_client

    conn.execute.return_value.fetchone.return_value = DETAIL

    response = client.get("/scans/1")

    assert response.status_code == 200
    assert response.json()["scan_id"] == 1

def test_scan_not_found(api_client):
    client, conn, mock_scan = api_client

    conn.execute.return_value.fetchone.return_value = None

    response = client.get("/scans/999999")

    assert response.status_code == 404