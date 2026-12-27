import httpx
import pytest
from unittest.mock import patch

from app.clients.pypi import get_package_metadata, is_outdated

def test_get_package_metadata():
    #Arrange
    fake_data = {
        "info": {
            "name": "FastAPI",
            "version": "0.115.0",
            "summary": "A python web framework"

        }
    }

    fake_response = httpx.Response(
        status_code=200,
        json=fake_data,
        request=httpx.Request(
            "GET", "https://pypi.org/pypi/fastapi/json")
    )

    #Act
    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = fake_response
        result = get_package_metadata("FastAPI")

    #Assert
    assert result == {
        "ecosystem": "PyPI",
        "name": "fastapi",
        "latest_version": "0.115.0",
        "summary": "A python web framework"
    }   
    mock_get.assert_called_once_with(
    "GET",
    "https://pypi.org/pypi/fastapi/json",
    timeout=10.0)

def test_package_not_found():
    fake_response = httpx.Response(
        status_code=404,
        request=httpx.Request(
            "GET",
            "https://pypi.org/pypi/unknown-package/json"
        )
    )

    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = fake_response

        with pytest.raises(httpx.HTTPStatusError):
            get_package_metadata("unknown-package")

@pytest.mark.parametrize(
    "installed, latest, expected",
    [
        ("2.31.0", "2.32.0", True),
        ("2.32.0", "2.32.0", False),
        ("2.33.0", "2.32.0", False),
        ("1.9.0", "1.10.0", True),
        ("2.0.0rc1", "2.0.0", True),
    ],
)
def test_is_outdated(installed: str, latest: str, expected: bool) -> None:
    assert is_outdated(installed, latest) == expected

def test_missing_summary():
    # Arrange
    fake_data = {
        "info": {
            "name": "FastAPI",
            "version": "0.115.0",
        }
    }

    fake_response = httpx.Response(
        status_code=200,
        json=fake_data,
        request=httpx.Request(
            "GET", "https://pypi.org/pypi/fastapi/json")
    )

    # Act
    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = fake_response
        result = get_package_metadata("FastAPI")

    # Assert
    assert result == {
        "ecosystem": "PyPI",
        "name": "fastapi",
        "latest_version": "0.115.0",
        "summary": None,
    }
    