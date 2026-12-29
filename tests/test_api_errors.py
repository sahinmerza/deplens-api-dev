import psycopg
import pytest

from fastapi.testclient import TestClient

from app.main import app
from app.api.dependencies import get_db


@pytest.mark.parametrize(
    "error, status_code, detail",
    [
        (
            psycopg.OperationalError("Simulated connection failure"),
            503,
            "Database unavailable"
        ),
        (
            psycopg.DatabaseError("Sensitive internal database details"),
            500,
            "Database operation failed"
        )
    ]
)
def test_database_error_handler(error,status_code,detail):

    def failing_db():
        raise error

    app.dependency_overrides[get_db] = failing_db

    try:
        with TestClient(app) as client:

            response = client.get("/projects")

            assert response.status_code == status_code
            assert response.json() == {"detail": detail}

    finally:
        app.dependency_overrides.pop(get_db, None)