from app.services.deduplication import (deduplicate_vulnerabilities)

def test_shared_alias():

    vulnerabilities = [
        {"id": "GHSA-001", "aliases": ["CVE-001"]},
        {"id": "PYSEC-001", "aliases": ["CVE-001"]}
    ]

    result = deduplicate_vulnerabilities(vulnerabilities)

    assert len(result) == 1
    assert result[0]["cve_ids"] == ["CVE-001"]
    assert len(result[0]["records"]) == 2


def test_transitive_aliases():

    vulnerabilities = [
        {"id": "GHSA-001", "aliases": ["CVE-001"]},
        {"id": "PYSEC-001", "aliases": ["CVE-002"]},
        {
            "id": "OSV-001",
            "aliases": ["CVE-001", "CVE-002"]
        }
    ]

    result = deduplicate_vulnerabilities(vulnerabilities)

    assert len(result) == 1
    assert len(result[0]["records"]) == 3
    assert result[0]["cve_ids"] == ["CVE-001", "CVE-002"]


def test_unrelated_vulnerabilities():
    vulnerabilities = [
        {"id": "GHSA-001"},
        {"id": "GHSA-002"}
    ]
    result = deduplicate_vulnerabilities(vulnerabilities)
    assert len(result) == 2


def test_related_is_not_alias():
    vulnerabilities = [
        {"id": "GHSA-001", "related": ["GHSA-002"]},
        {"id": "GHSA-002"}
    ]
    result = deduplicate_vulnerabilities(vulnerabilities)
    assert len(result) == 2


def test_duplicate_id():
    vulnerabilities = [
        {"id": "GHSA-001"},
        {"id": "GHSA-001"}
    ]
    assert len(deduplicate_vulnerabilities(vulnerabilities)) == 1


def test_cve_as_primary_id():
    result = deduplicate_vulnerabilities([
        {"id": "CVE-001"}
    ])
    assert result[0]["cve_ids"] == ["CVE-001"]


def test_empty_input():
    assert deduplicate_vulnerabilities([]) == []