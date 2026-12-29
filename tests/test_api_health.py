from unittest.mock import MagicMock

import psycopg

from fastapi.testclient import TestClient

from app.main import app
from app.api import health

client = TestClient(app)

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_readiness_success(monkeypatch):
    mock_connection = MagicMock()
    conn = mock_connection.__enter__.return_value

    monkeypatch.setattr(health,"get_connection",lambda: mock_connection)

    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready","database": "connected"}

    conn.execute.assert_called_once_with("SELECT 1;")

def test_readiness_failure(monkeypatch):

    def failing_connection():
        raise psycopg.OperationalError("Simulated database failure")

    monkeypatch.setattr(health,"get_connection",failing_connection)

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}