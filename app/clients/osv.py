from packaging.utils import canonicalize_name
from app.clients.http import request_with_retry

from app.services.severity import (extract_cvss_score,classify_cvss)

OSV_BASE_URL = "https://api.osv.dev/v1"


def query_vulnerabilities(
    package_name: str,
    version: str
) -> list:
    url = f"{OSV_BASE_URL}/query"

    payload = {
        "version": version,
        "package": {
            "name": canonicalize_name(package_name),
            "ecosystem": "PyPI"
        }
    }

    response = request_with_retry("POST", url, json=payload, timeout=15.0)

    data = response.json()

    return data.get("vulns", [])

import requests


def query_vulnerabilities_batch(
    dependencies: list,
    chunk_size: int = 100
) -> list:

    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive")

    all_results = []

    for i in range(0, len(dependencies), chunk_size):

        chunk = dependencies[i:i + chunk_size]

        queries = [
            {
                "version": dep["version"],
                "package": {
                    "name": canonicalize_name(dep["name"]),
                    "ecosystem": "PyPI"
                }
            }
            for dep in chunk
        ]

        response = request_with_retry(
            "POST",
            f"{OSV_BASE_URL}/querybatch",
            json={"queries": queries},
            timeout=30.0
        )
        results = response.json()["results"]

        for query, result in zip(
            queries, results, strict=True
        ):
            vulns = list(result.get("vulns", []))
            token = result.get("next_page_token")
            seen_tokens = set()

            while token:
                if token in seen_tokens:
                    raise RuntimeError("Repeated OSV Pagination Token")
                seen_tokens.add(token)
                
                next_query = {
                    **query,
                    "page_token": token
                }

                response = request_with_retry(
                    "POST",
                    f"{OSV_BASE_URL}/querybatch",
                    json={"queries": [next_query]},
                    timeout=30.0
                )

                pages = response.json()["results"]

                if(len(pages) != 1):
                    raise ValueError("Unexpected OSV pagination response")
                page=pages[0]
                vulns.extend(page.get("vulns", []))
                token = page.get("next_page_token")

            all_results.append({"vulns": vulns})

    return all_results

def get_vulnerability_details(advisory_id: str) -> dict:
    url = f"{OSV_BASE_URL}/vulns/{advisory_id}"

    response = request_with_retry("GET", url, timeout=15.0)
    return response.json()

def normalize_vulnerability(vulnerability: dict) -> dict:

    cvss_score = extract_cvss_score(vulnerability)

    return {
        "advisory_id": vulnerability["id"],
        "source": "OSV",
        "summary": vulnerability.get("summary"),
        "details": vulnerability.get("details"),
        "published_at": vulnerability.get("published"),
        "severity": classify_cvss(cvss_score),
        "cvss_score": cvss_score,
    }

def extract_aliases(vulnerability: dict) -> list:
    aliases = vulnerability.get("aliases") or []
    return [
        {
            "alias_id": alias,
            "alias_type": alias.split("-", 1)[0],
        }
        for alias in aliases
    ]

def query_vulnerabilities(
    package_name: str,
    version: str
) -> list:

    url = f"{OSV_BASE_URL}/query"

    payload = {
        "version": version,
        "package": {
            "name": canonicalize_name(package_name),
            "ecosystem": "PyPI"
        }
    }

    vulnerabilities = []
    seen_tokens = set()

    while True:
        response = request_with_retry("POST", url, json=payload, timeout=15.0)
        data = response.json()

        vulnerabilities.extend(data.get("vulns", []))

        token = data.get("next_page_token")

        if not token:
            break

        if token in seen_tokens:
            raise RuntimeError("Repeated OSV Pagination Token")
        
        seen_tokens.add(token)

        payload["page_token"] = token

    return vulnerabilities

def extract_advisory_ids(results: list) -> set:
    advisory_ids = set()

    for result in results:
        vulns = result.get("vulns", [])
        for vuln in vulns:
            advisory_ids.add(vuln["id"])

    return advisory_ids