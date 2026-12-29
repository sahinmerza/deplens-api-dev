from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.api.dependencies import get_db


PROJECT = {
    "id": 1,
    "name": "Test Project",
    "description": None,
    "created_at": datetime.now(timezone.utc)
}

@pytest.fixture
def api_client():

    conn = MagicMock()
    app.dependency_overrides[get_db] = lambda: conn

    try:
        with TestClient(app) as client:
            yield client, conn
    finally:
        app.dependency_overrides.pop(get_db, None)

def test_create_project(api_client):
    client, conn = api_client
    conn.execute.return_value.fetchone.return_value = PROJECT

    response = client.post("/projects",json={"name": "Test Project"})

    assert response.status_code == 201
    assert response.json()["name"] == "Test Project"

def test_duplicate_project(api_client):
    client, conn = api_client
    conn.execute.return_value.fetchone.return_value = None

    response = client.post("/projects",json={"name": "Test Project"})

    assert response.status_code == 409

def test_list_projects(api_client):
    client, conn = api_client

    conn.execute.return_value.fetchall.return_value = [PROJECT]

    response = client.get("/projects")

    assert response.status_code == 200
    assert len(response.json()) == 1

def test_get_project(api_client):
    client, conn = api_client

    conn.execute.return_value.fetchone.return_value = PROJECT

    response = client.get("/projects/1")

    assert response.status_code == 200
    assert response.json()["id"] == 1


def test_project_not_found(api_client):
    client, conn = api_client

    conn.execute.return_value.fetchone.return_value = None

    response = client.get("/projects/999999")

    assert response.status_code == 404


def test_invalid_project_name(api_client):
    client, conn = api_client

    response = client.post("/projects",json={"name": "   "})

    assert response.status_code == 422
    conn.execute.assert_not_called()