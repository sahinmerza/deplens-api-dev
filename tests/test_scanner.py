import pytest
from unittest.mock import patch

from app.services.scanner import scan_dependencies


def test_empty_scan():

    with patch(
        "app.services.scanner.query_vulnerabilities_batch"
    ) as mock_batch:

        result = scan_dependencies([])

    assert result == {"dependencies": [],"findings": []}

    mock_batch.assert_not_called()


def test_scan_with_vulnerability():

    dependencies = [
        {"name": "requests", "version": "2.31.0"}
    ]

    with (
        patch(
            "app.services.scanner.query_vulnerabilities_batch"
        ) as mock_batch,
        patch(
            "app.services.scanner.get_vulnerability_details"
        ) as mock_details,
        patch(
            "app.services.scanner.get_package_metadata"
        ) as mock_pypi,
        patch(
            "app.services.scanner.get_epss_scores"
        ) as mock_epss,
        patch(
            "app.services.scanner.get_kev_catalog"
        ) as mock_kev
    ):

        mock_batch.return_value = [{"vulns": [{"id": "GHSA-001"}]}]

        mock_details.return_value = {"id": "GHSA-001","aliases": ["CVE-001"]}

        mock_pypi.return_value = {"latest_version": "2.32.0"}

        mock_epss.return_value = []
        mock_kev.return_value = [{"cve_id": "CVE-001"}]

        result = scan_dependencies(dependencies)

    assert len(result["dependencies"]) == 1
    assert len(result["findings"]) == 1

    assert result["dependencies"][0]["is_outdated"] is True
    assert result["dependencies"][0]["vulnerability_count"] == 1

    assert result["findings"][0]["is_kev"] is True
    assert result["findings"][0]["risk_score"] == 80.0
    assert result["findings"][0]["risk_tier"] == "CRITICAL"

    mock_details.assert_called_once_with("GHSA-001")
    mock_epss.assert_called_once_with(["CVE-001"])


def test_scan_without_vulnerabilities():

    with (
        patch(
            "app.services.scanner.query_vulnerabilities_batch"
        ) as mock_batch,
        patch(
            "app.services.scanner.get_package_metadata"
        ) as mock_pypi,
        patch(
            "app.services.scanner.get_epss_scores"
        ) as mock_epss,
        patch(
            "app.services.scanner.get_kev_catalog"
        ) as mock_kev
    ):

        mock_batch.return_value = [{"vulns": []}]

        mock_pypi.return_value = {"latest_version": "2.32.0"}

        result = scan_dependencies([{"name": "requests", "version": "2.32.0"}])

    assert result["findings"] == []
    assert result["dependencies"][0]["vulnerability_count"] == 0
    assert result["dependencies"][0]["is_outdated"] is False

    mock_epss.assert_not_called()
    mock_kev.assert_not_called()


def test_api_failure_propagates():

    with patch(
        "app.services.scanner.query_vulnerabilities_batch"
    ) as mock_batch:

        mock_batch.side_effect = RuntimeError("API failure")

        with pytest.raises(RuntimeError, match="API failure"):

            scan_dependencies([{"name": "requests", "version": "2.31.0"}])