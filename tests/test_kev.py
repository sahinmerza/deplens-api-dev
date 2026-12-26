import httpx
import pytest
from datetime import date
from unittest.mock import patch

from app.clients.kev import (
    get_kev_catalog,
    extract_kev_ids
)


def test_kev_transformation():

    response = httpx.Response(
        status_code=200,
        json={
            "count": 1,
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j",
                    "vulnerabilityName": "Log4Shell",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "requiredAction": "Apply updates"
                }
            ]
        },
        request=httpx.Request("GET", "https://example.com")
    )

    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = response
        result = get_kev_catalog()

    assert result == [
        {
            "cve_id": "CVE-2021-44228",
            "vendor_project": "Apache",
            "product": "Log4j",
            "vulnerability_name": "Log4Shell",
            "date_added": date(2021, 12, 10),
            "due_date": date(2021, 12, 24),
            "required_action": "Apply updates"
        }
    ]


def test_extract_kev_ids():
    catalog = [
        {"cve_id": "CVE-2021-44228"},
        {"cve_id": "CVE-2024-12345"},
        {"cve_id": "CVE-2021-44228"}
    ]

    assert extract_kev_ids(catalog) == {
        "CVE-2021-44228",
        "CVE-2024-12345"
    }


def test_incomplete_catalog():
    response = httpx.Response(
        status_code=200,
        json={
            "count": 10,
            "vulnerabilities": []
        },
        request=httpx.Request("GET", "https://example.com")
    )

    with patch("app.clients.http.httpx.request") as mock_get:
        mock_get.return_value = response

        with pytest.raises(RuntimeError, match="Incomplete"):
            get_kev_catalog()