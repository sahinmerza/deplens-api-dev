import httpx
import pytest
from decimal import Decimal
from datetime import date
from unittest.mock import patch

from app.clients.epss import get_epss_scores


def make_response(cve_id):
    return httpx.Response(
        status_code=200,
        json={
            "status": "OK",
            "total": 1,
            "data": [
                {
                    "cve": cve_id,
                    "epss": "0.025",
                    "percentile": "0.75",
                    "date": "2026-12-25"
                }
            ]
        },
        request=httpx.Request(
            "GET",
            "https://api.first.org/data/v1/epss"
        )
    )


def test_epss_transformation():
    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = make_response(
            "CVE-2024-35195"
        )

        result = get_epss_scores(["CVE-2024-35195"])

    assert result == [
        {
            "cve_id": "CVE-2024-35195",
            "epss": Decimal("0.025"),
            "percentile": Decimal("0.75"),
            "score_date": date(2026, 12, 25)
        }
    ]


def test_epss_chunking():
    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.side_effect = [
            make_response("CVE-2024-35195"),
            make_response("CVE-2023-32681")
        ]

        result = get_epss_scores(
            [
                "CVE-2024-35195",
                "CVE-2023-32681",
                "CVE-2024-35195"
            ],
            chunk_size=1
        )

    assert len(result) == 2
    assert mock_get.call_count == 2


def test_empty_cve_ids():
    with patch("app.clients.http.httpx.request") as mock_get:
        assert get_epss_scores([]) == []

    mock_get.assert_not_called()


def test_invalid_chunk_size():
    with pytest.raises(ValueError):
        get_epss_scores(
            ["CVE-2024-35195"],
            chunk_size=0
        )