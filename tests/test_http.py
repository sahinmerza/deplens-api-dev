import httpx
import pytest
from unittest.mock import patch

from app.clients.http import request_with_retry

URL = "https://example.com"


def make_response(status_code):
    return httpx.Response(
        status_code=status_code,
        request=httpx.Request("GET", URL)
    )


def test_retry_then_success():

    with (
        patch("app.clients.http.httpx.request") as mock_request,
        patch("app.clients.http.time.sleep") as mock_sleep
    ):
        mock_request.side_effect = [
            make_response(503),
            make_response(200)
        ]

        result = request_with_retry("GET", URL)

    assert result.status_code == 200
    assert mock_request.call_count == 2
    mock_sleep.assert_called_once_with(1.0)


def test_no_retry_on_404():

    with patch(
        "app.clients.http.httpx.request"
    ) as mock_request:

        mock_request.return_value = make_response(404)

        with pytest.raises(httpx.HTTPStatusError):
            request_with_retry("GET", URL)

    assert mock_request.call_count == 1


def test_retry_exhaustion():

    with (
        patch("app.clients.http.httpx.request") as mock_request,
        patch("app.clients.http.time.sleep") as mock_sleep
    ):
        mock_request.side_effect = [
            httpx.ConnectError("Connection failed"),
            httpx.ConnectError("Connection failed"),
            httpx.ConnectError("Connection failed")
        ]

        with pytest.raises(httpx.ConnectError):
            request_with_retry("GET", URL)

    assert mock_request.call_count == 3
    assert mock_sleep.call_count == 2