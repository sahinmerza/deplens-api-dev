import httpx
import pytest
from unittest.mock import patch

from app.clients.osv import (
    query_vulnerabilities,
    query_vulnerabilities_batch,
    get_vulnerability_details,
    normalize_vulnerability,
    extract_aliases,
    extract_advisory_ids,
)

def make_response(data, status_code=200):
    return httpx.Response(
        status_code=status_code,
        json=data,
        request=httpx.Request(
            "POST",
            "https://api.osv.dev/v1/query"
        )
    )

def test_single_query_pagination():
    first_response = make_response({
        "vulns": [{"id": "GHSA-001"}],
        "next_page_token": "page-2"
    })

    second_response = make_response({
        "vulns": [{"id": "GHSA-002"}]
    })

    with patch("app.clients.http.httpx.request") as mock_post:
        mock_post.side_effect = [
            first_response,
            second_response
        ]

        result = query_vulnerabilities(
            "requests", "2.31.0"
        )

    assert result == [
        {"id": "GHSA-001"},
        {"id": "GHSA-002"}
    ]

    assert mock_post.call_count == 2

def test_batch_pagination():
    dependencies = [
        {"name": "requests", "version": "2.31.0"},
        {"name": "flask", "version": "2.0.0"}
    ]

    first_response = make_response({
        "results": [
            {
                "vulns": [{"id": "GHSA-001"}],
                "next_page_token": "page-2"
            },
            {
                "vulns": [{"id": "GHSA-003"}]
            }
        ]
    })

    second_response = make_response({
        "results": [
            {
                "vulns": [{"id": "GHSA-002"}]
            }
        ]
    })

    with patch("app.clients.http.httpx.request") as mock_post:
        mock_post.side_effect = [
            first_response,
            second_response
        ]

        result = query_vulnerabilities_batch(
            dependencies
        )

    assert result == [
        {
            "vulns": [
                {"id": "GHSA-001"},
                {"id": "GHSA-002"}
            ]
        },
        {
            "vulns": [{"id": "GHSA-003"}]
        }
    ]

    assert mock_post.call_count == 2

    second_payload = (
        mock_post.call_args_list[1].kwargs["json"]
    )

    assert len(second_payload["queries"]) == 1

    assert (
        second_payload["queries"][0]["page_token"]
        == "page-2"
    )

    assert (
        second_payload["queries"][0]["package"]["name"]
        == "requests"
    )

def test_empty_dependencies():
    with patch("app.clients.http.httpx.request") as mock_post:
        result = query_vulnerabilities_batch([])

    assert result == []
    mock_post.assert_not_called()

def test_invalid_chunk_size():
        with pytest.raises(ValueError):
            query_vulnerabilities_batch(
                [{"name": "requests", "version": "2.31.0"}],
                chunk_size=0
            )

def test_extract_advisory_ids():
    results = [
        {"vulns": [{"id": "GHSA-001"}]},
        {"vulns": [
            {"id": "GHSA-001"},
            {"id": "GHSA-002"}
        ]},
        {}
    ]

    expected = {"GHSA-001", "GHSA-002"}

    result = extract_advisory_ids(results)

    assert result == expected

def test_extract_aliases():
    sample_input = {
        "aliases": ["CVE-2024-12345"]
    }

    expected = [
        {
            "alias_id": "CVE-2024-12345",
            "alias_type": "CVE"
        }
    ]
    assert extract_aliases(sample_input) == expected

def test_missing_aliases():
    assert extract_aliases({}) == []

def test_repeated_single_query_token():
    response = make_response({
        "vulns": [],
        "next_page_token": "page-2"
    })

    with patch("app.clients.http.httpx.request") as mock_post:
        mock_post.side_effect = [response, response]

        with pytest.raises(RuntimeError, match="Repeated"):
            query_vulnerabilities("requests", "2.31.0")


def test_repeated_batch_query_token():
    response = make_response({
        "results": [{
            "vulns": [],
            "next_page_token": "page-2"
        }]
    })

    with patch("app.clients.http.httpx.request") as mock_post:
        mock_post.side_effect = [response, response]

        with pytest.raises(RuntimeError, match="Repeated"):
            query_vulnerabilities_batch([
                {"name": "requests", "version": "2.31.0"}
            ])